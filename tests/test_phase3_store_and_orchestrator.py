"""Invariant & anti-bypass tests for Swamp Fence Phase 3 (Hard State Gate, Prompts, OMP Config, & Orchestrator)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sf.errors import InvariantViolationError
from sf.lab.config import LabConfig
from sf.oracle.evaluator import OracleResult, VerificationSpec
from sf.orchestrator.config import SwampFenceConfig, TokenBudgetPolicy
from sf.orchestrator.discovery import OMPModel, select_default_role_models
from sf.orchestrator.launcher import repair_session_tail
from sf.orchestrator.omp_bridge import LLMResponse, extract_first_json_object
from sf.orchestrator.prompts import SpecValidationError, normalize_verification_spec_dict
from sf.orchestrator.runner import SwampFenceOrchestrator
from sf.store.ledger import (
    STATUS_CONFIRMED,
    STATUS_PENDING,
    STATUS_SKEPTIC_REJECTED,
    EngagementStore,
    LLMCallRecord,
)
from sf.wp_slicer.models import CompactSlice, SliceReport, SymbolLookupStore


def _write_verified_evidence_bundle(evidence_root: Path, hyp_id: str) -> OracleResult:
    """Write real SHA-256 hashed verification artifacts on disk matching DeterministicOracle's layout."""
    hdir = evidence_root / hyp_id
    hdir.mkdir(parents=True, exist_ok=True)
    refs: list[dict[str, str]] = []

    for role, fname, content in (
        ("verification_spec", "verification_spec.json", {"hypothesis_id": hyp_id}),
        ("replay_01", "replay_01.json", {"replay_index": 1, "violated": True, "signature": "a1b2c3d4"}),
        ("replay_02", "replay_02.json", {"replay_index": 2, "violated": True, "signature": "a1b2c3d4"}),
    ):
        raw = json.dumps(content, sort_keys=True).encode("utf-8")
        (hdir / fname).write_bytes(raw)
        refs.append({"role": role, "file": fname, "sha256": hashlib.sha256(raw).hexdigest()})

    manifest_bytes = json.dumps({"hypothesis_id": hyp_id, "artifacts": refs}, sort_keys=True).encode("utf-8")
    (hdir / "manifest.json").write_bytes(manifest_bytes)
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

    return OracleResult(
        hypothesis_id=hyp_id,
        plugin_slug="target-plugin",
        invariant_class="unauthorized_state_mutation",
        actor="unauthenticated",
        passed=True,
        verdict="CONFIRMED_VIOLATION",
        replay_count=2,
        replay_consistent=True,
        violation_signatures=["a1b2c3d4", "a1b2c3d4"],
        signals=["option_modified:sf_canary_option", "telemetry:zero_plugin_capability_checks"],
        evidence_dir=str(hdir),
        manifest_sha256=manifest_sha,
        evidence_refs=refs,
    )


class _DeterministicTestTransport:
    """In-memory deterministic LLMTransport exercising multi-turn Analyst -> Expand -> Skeptic orchestration."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def ask_structured(
        self,
        *,
        role: str,
        model: str,
        system_prompt: str,
        user_prompt: str,
        use_cache: bool = True,
    ) -> LLMResponse:
        self.calls.append((role, model))
        payload = json.loads(user_prompt)
        slice_id = payload["slice"]["slice_id"]

        if role == "analyst" and slice_id.startswith("SL-001"):
            out = {
                "decision": "EXPAND_SYMBOL",
                "symbol": "OptionRepo::write_key",
                "reason": "Confirm no capability guard inside OptionRepo::write_key",
            }
        elif role == "analyst_expand" and slice_id.startswith("SL-001"):
            assert payload.get("expanded_helper_symbol") is not None
            out = {
                "decision": "PROPOSE_HYPOTHESIS",
                "title": "Target Plugin <= 1.0 - Unauthenticated Arbitrary Option Update",
                "severity_tier": "CRITICAL",
                "violated_invariant": "unauthorized_state_mutation",
                "root_cause_summary": "REST route uses __return_true and calls update_option with arbitrary keys.",
                "verification_spec": {
                    "actor": "unauthenticated",
                    "probe_request": {
                        "method": "POST",
                        "path": "/wp-json/vuln/v1/config",
                        "json_body": {"sf_canary_option": "mutated_by_test"},
                    },
                    "assertions": {"expected_mutated_options": ["sf_canary_option"]},
                },
            }
        elif role == "skeptic" and slice_id.startswith("SL-001"):
            out = {
                "decision": "APPROVE_FOR_ORACLE",
                "reasons": ["Verified __return_true permission_callback and zero capability guard in expanded helper."],
                "refined_verification_spec": None,
            }
        elif role == "analyst" and slice_id.startswith("SL-002"):
            out = {
                "decision": "PROPOSE_HYPOTHESIS",
                "title": "Weak Spec Rejected By Skeptic",
                "severity_tier": "HIGH",
                "violated_invariant": "unauthorized_state_mutation",
                "root_cause_summary": "Suspected missing check.",
                "verification_spec": {
                    "actor": "subscriber",
                    "probe_request": {"method": "POST", "path": "admin-ajax.php", "form": {"action": "fp_act"}},
                },
            }
        else:
            out = {
                "decision": "REJECT_FALSE_POSITIVE",
                "reasons": ["Constructor already enforces current_user_can('manage_options')."],
            }

        raw_txt = json.dumps(out)
        return LLMResponse(
            call_id=f"testcall_{len(self.calls)}_{role}",
            role=role,
            model=model,
            gateway=model.split("/")[0],
            parsed_json=out,
            raw_text=raw_txt,
            prompt_sha256=hashlib.sha256(user_prompt.encode()).hexdigest(),
            response_sha256=hashlib.sha256(raw_txt.encode()).hexdigest(),
            input_tokens=400,
            output_tokens=120,
            total_tokens=520,
            latency_ms=15,
            cached=False,
        )


class _DeterministicFileOracle:
    """Executes real disk SHA-256 evidence persistence for orchestrator state-gate testing."""

    def verify(self, spec: VerificationSpec, *, evidence_root: Path) -> OracleResult:
        return _write_verified_evidence_bundle(evidence_root, spec.hypothesis_id)


class Phase3StoreAndOrchestratorTests(unittest.TestCase):
    def test_sqlite_check_constraint_and_sha256_tamper_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EngagementStore(Path(tmp) / "eng")
            run_id = store.start_run(
                plugin_slug="target-plugin",
                plugin_version="1.0.0",
                require_independent_skeptic=True,
                distinct_models_configured=2,
            )
            c1 = store.record_llm_call(
                LLMCallRecord(
                    call_id="c_analyst_1",
                    run_id=run_id,
                    slice_id="SL-001",
                    hypothesis_id=None,
                    agent_role="analyst",
                    model_selector="gw1/claude-sonnet",
                    gateway="gw1",
                    prompt_sha256="a" * 64,
                    response_sha256="b" * 64,
                    input_tokens=300,
                    output_tokens=100,
                    total_tokens=400,
                    latency_ms=20,
                    cached=False,
                    decision="PROPOSE_HYPOTHESIS",
                )
            )
            store.create_hypothesis(
                hypothesis_id="H-001",
                run_id=run_id,
                slice_id="SL-001",
                plugin_slug="target-plugin",
                plugin_version="1.0.0",
                track="auth_priv_esc",
                severity_tier="CRITICAL",
                priority_score=95.0,
                title="Unauth Option Update",
                violated_invariant="unauthorized_state_mutation",
                root_cause_summary="Missing auth",
                entrypoint={"kind": "rest_route", "hook_or_route": "/wp-json/v1/cfg"},
                call_chain=["Ctrl::cfg"],
                verification_spec={"actor": "unauthenticated", "probe_request": {"path": "/wp-json/v1/cfg"}},
                analyst_call_id=c1.call_id,
                analyst_model="gw1/claude-sonnet",
                initial_status=STATUS_PENDING,
            )

            # 1. Direct raw SQL bypass attempt MUST fail SQLite's built-in CHECK constraint!
            conn = sqlite3.connect(str(store.db_path))
            try:
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("UPDATE hypotheses SET status = 'CONFIRMED_FINDING' WHERE hypothesis_id = 'H-001'")
            finally:
                conn.close()

            # 2. Attempting promote_confirmed BEFORE independent @skeptic approval MUST fail!
            valid_ores = _write_verified_evidence_bundle(store.evidence_dir, "H-001")
            with self.assertRaises(InvariantViolationError):
                store.promote_confirmed("H-001", valid_ores)

            # 3. Same-model skeptic when >=2 models configured MUST fail independence check!
            c_same = store.record_llm_call(
                LLMCallRecord(
                    call_id="c_sk_same",
                    run_id=run_id,
                    slice_id="SL-001",
                    hypothesis_id="H-001",
                    agent_role="skeptic",
                    model_selector="gw1/claude-sonnet",
                    gateway="gw1",
                    prompt_sha256="c" * 64,
                    response_sha256="d" * 64,
                    input_tokens=250,
                    output_tokens=60,
                    total_tokens=310,
                    latency_ms=10,
                    cached=False,
                    decision="APPROVE_FOR_ORACLE",
                )
            )
            store.record_skeptic_review(
                "H-001",
                skeptic_call_id=c_same.call_id,
                skeptic_model="gw1/claude-sonnet",
                decision="APPROVE_FOR_ORACLE",
                reasons=["Same model test"],
            )
            with self.assertRaises(InvariantViolationError):
                store.promote_confirmed("H-001", valid_ores)

            # 4. Record genuinely independent @skeptic review, then tamper 1 byte in replay_01.json -> MUST fail!
            c_indep = store.record_llm_call(
                LLMCallRecord(
                    call_id="c_sk_indep",
                    run_id=run_id,
                    slice_id="SL-001",
                    hypothesis_id="H-001",
                    agent_role="skeptic",
                    model_selector="gw2/gemini-pro",
                    gateway="gw2",
                    prompt_sha256="e" * 64,
                    response_sha256="f" * 64,
                    input_tokens=250,
                    output_tokens=60,
                    total_tokens=310,
                    latency_ms=12,
                    cached=False,
                    decision="APPROVE_FOR_ORACLE",
                )
            )
            store.record_skeptic_review(
                "H-001",
                skeptic_call_id=c_indep.call_id,
                skeptic_model="gw2/gemini-pro",
                decision="APPROVE_FOR_ORACLE",
                reasons=["Independent gateway verified"],
            )

            replay_file = Path(valid_ores.evidence_dir) / "replay_01.json"
            orig_bytes = replay_file.read_bytes()
            replay_file.write_bytes(orig_bytes + b" ")
            with self.assertRaises(InvariantViolationError):
                store.promote_confirmed("H-001", valid_ores)

            # 5. Restore untampered artifact -> promote_confirmed SUCCEEDS cleanly!
            replay_file.write_bytes(orig_bytes)
            promoted = store.promote_confirmed("H-001", valid_ores)
            self.assertEqual(promoted["status"], STATUS_CONFIRMED)
            self.assertTrue(promoted["attribution"]["independent_skeptic"])
            self.assertEqual(promoted["oracle"]["replay_count"], 2)

    def test_benign_probe_firewall_blocks_weaponized_strings_and_php_uploads(self) -> None:
        for bad_spec in (
            {
                "actor": "unauthenticated",
                "probe_request": {"method": "GET", "path": "/", "query": {"id": "1 UNION SELECT user_pass FROM wp_users"}},
            },
            {
                "actor": "unauthenticated",
                "probe_request": {"method": "GET", "path": "/", "query": {"q": "<script>alert(1)</script>"}},
            },
            {
                "actor": "subscriber",
                "probe_request": {
                    "method": "POST",
                    "path": "admin-ajax.php",
                    "benign_upload_files": {"file": {"filename": "shell.php", "content_text": "test"}},
                },
            },
        ):
            with self.assertRaises(SpecValidationError):
                normalize_verification_spec_dict(
                    bad_spec,
                    hypothesis_id="H-BAD",
                    plugin_slug="demo",
                    violated_invariant="unauthorized_state_mutation",
                )

    def test_cross_gateway_role_selection_json_extractor_and_session_repair(self) -> None:
        models = [
            OMPModel(provider="anthropic", selector="anthropic/claude-sonnet-4", name="Claude Sonnet"),
            OMPModel(provider="google", selector="google/gemini-2.5-pro", name="Gemini Pro"),
            OMPModel(provider="google", selector="google/gemini-2.5-flash", name="Gemini Flash"),
        ]
        defaults = select_default_role_models(models)
        self.assertNotEqual(defaults["analyst"], defaults["skeptic"])
        self.assertNotEqual(defaults["analyst"].split("/")[0], defaults["skeptic"].split("/")[0])

        extracted = extract_first_json_object("Analysis complete:\n```json\n{\"decision\": \"DISMISS_SAFE\",}\n```")
        self.assertEqual(extracted, {"decision": "DISMISS_SAFE"})

        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "sessions"
            sdir.mkdir()
            sfile = sdir / "sess1.jsonl"
            sfile.write_text(
                '{"message":{"role":"user","content":"hi"}}\n'
                '{"message":{"role":"assistant","stopReason":"end_turn"}}\n'
                '{"message":{"role":"assistant","stopReason":"error"}}\n',
                encoding="utf-8",
            )
            trimmed = repair_session_tail(sfile)
            self.assertEqual(trimmed, 1)
            self.assertEqual(len(sfile.read_text(encoding="utf-8").splitlines()), 2)

    def test_end_to_end_orchestrator_loop_with_expand_skeptic_and_hard_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lab").mkdir()
            lab_cfg = LabConfig(repo_root=root)

            sf_cfg = SwampFenceConfig(
                roles={
                    "orchestrator": "gwA/model-orch",
                    "analyst": "gwA/model-analyst",
                    "skeptic": "gwB/model-skeptic",
                    "verifier": "gwA/model-fast",
                    "collector": "gwA/model-fast",
                },
                require_independent_skeptic=True,
                budget=TokenBudgetPolicy(max_tokens_per_run=50_000, max_llm_calls_per_run=15),
            )

            sl1 = CompactSlice(
                slice_id="SL-001-deadbeef",
                plugin_slug="target-plugin",
                track="auth_priv_esc",
                severity_tier="CRITICAL",
                priority_score=96.0,
                entrypoint={"kind": "rest_route", "hook_or_route": "/wp-json/vuln/v1/config", "action_name": "config"},
                call_chain=["RestCtrl::update_cfg", "OptionRepo::write_key"],
                reachable_sinks=[{"track": "auth_priv_esc", "sink": "update_option"}],
                reachable_sources=[{"kind": "rest_request", "source": "get_params"}],
                effective_guards={"has_strong_capability": False, "has_enforced_nonce": False},
                static_risk_flags=["UNAUTH_ENTRYPOINT", "REST_PERMISSION_RETURN_TRUE"],
                code_blocks=[{"symbol": "RestCtrl::update_cfg", "role": "entrypoint", "file": "rest.php", "start_line": 1, "end_line": 5, "code": "1 | code"}],
                total_code_lines=5,
                expandable_callees=["OptionRepo::write_key"],
            )
            sl2 = CompactSlice(
                slice_id="SL-002-cafebabe",
                plugin_slug="target-plugin",
                track="auth_priv_esc",
                severity_tier="HIGH",
                priority_score=74.0,
                entrypoint={"kind": "wp_ajax", "hook_or_route": "wp_ajax_fp_act", "action_name": "fp_act"},
                call_chain=["AdminCtrl::fp_act"],
                reachable_sinks=[{"track": "auth_priv_esc", "sink": "update_option"}],
                reachable_sources=[],
                effective_guards={"has_strong_capability": False, "has_enforced_nonce": False},
                static_risk_flags=["NO_CAPABILITY_CHECK"],
                code_blocks=[{"symbol": "AdminCtrl::fp_act", "role": "entrypoint", "file": "adm.php", "start_line": 1, "end_line": 5, "code": "1 | code"}],
                total_code_lines=5,
            )

            report = SliceReport(
                plugin_slug="target-plugin",
                php_files_scanned=8,
                php_files_parsed=8,
                parse_error_count=0,
                total_symbols=12,
                total_entrypoints_found=10,
                safe_pruned_count=6,
                no_sink_or_input_pruned_count=2,
                candidate_slice_count=2,
                static_reduction_pct=80.0,
                pruned_entrypoints=[],
                slices=[sl1, sl2],
            )
            sym_store = SymbolLookupStore(
                {
                    "OptionRepo::write_key": {
                        "file": "repo.php",
                        "start_line": 5,
                        "end_line": 9,
                        "guards": [],
                        "sinks": [{"track": "auth_priv_esc", "sink": "update_option"}],
                        "code": "5 | public static function write_key($k, $v) { update_option($k, $v); }",
                    }
                }
            )

            # Minimal stub lab_manager so verify_in_lab=True loads fixtures without invoking Docker CLI
            class _StubLabMgr:
                config = lab_cfg

                def install_plugin(self, *a: Any, **kw: Any) -> dict[str, Any]:
                    return {"ok": True}

            (lab_cfg.runtime_dir).mkdir(parents=True, exist_ok=True)
            lab_cfg.actors_file.write_text(
                json.dumps(
                    {
                        "fixtures": {"canary_option": "sf_canary_option"},
                        "actors": {
                            r: {"id": idx, "login": f"u_{idx}", "password": "pw", "role": r}
                            for idx, r in enumerate(
                                ("unauthenticated", "subscriber", "contributor", "author", "editor", "administrator")
                            )
                        },
                    }
                ),
                encoding="utf-8",
            )

            transport = _DeterministicTestTransport()
            orch = SwampFenceOrchestrator(
                lab_config=lab_cfg,
                sf_config=sf_cfg,
                transport=transport,
                oracle=_DeterministicFileOracle(),  # type: ignore[arg-type]
                lab_manager=_StubLabMgr(),  # type: ignore[arg-type]
            )

            res = orch.run_target(
                "target-plugin",
                plugin_slug="target-plugin",
                plugin_version="1.0.0",
                verify_in_lab=True,
                precomputed_slices=(report, sym_store),
            )

            self.assertEqual(res.run_status, "COMPLETED")
            self.assertEqual(len(res.confirmed_findings), 1)
            finding = res.confirmed_findings[0]
            self.assertEqual(finding["status"], STATUS_CONFIRMED)
            self.assertEqual(finding["attribution"]["analyst_model"], "gwA/model-analyst")
            self.assertEqual(finding["attribution"]["skeptic_model"], "gwB/model-skeptic")
            self.assertTrue(finding["attribution"]["independent_skeptic"])
            self.assertEqual(finding["oracle"]["replay_count"], 2)
            self.assertEqual(len(finding["attribution"]["llm_calls"]), 3)  # analyst + analyst_expand + skeptic linked

            # Verify second hypothesis was cleanly stopped by @skeptic before touching Oracle
            store = EngagementStore.for_project(root, "target-plugin")
            rejected = store.list_hypotheses(run_id=res.run_id, status=STATUS_SKEPTIC_REJECTED)
            self.assertEqual(len(rejected), 1)
            self.assertEqual(rejected[0]["oracle"]["attempts"], 0)
            self.assertEqual(res.summary["budget_usage"]["llm_calls_made"], 5)
            self.assertEqual(res.summary["budget_usage"]["tokens_used"], 5 * 520)


if __name__ == "__main__":
    unittest.main()
