"""Invariant tests for Swamp Fence Phase 4 (FIRST.org CVSS v3.1, Proof-Gated Dossiers, & Academic Ablation)."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sf.eval.ablation import AblationEvaluator
from sf.eval.corpus import BlindTarget, CorpusError, CorpusManifest
from sf.lab.config import LabConfig
from sf.oracle.evaluator import OracleResult, VerificationSpec
from sf.orchestrator.config import SwampFenceConfig, TokenBudgetPolicy
from sf.orchestrator.omp_bridge import LLMResponse
from sf.orchestrator.runner import SwampFenceOrchestrator
from sf.report.cvss import calculate_cvss31, cvss31_roundup
from sf.report.dossier import WordfenceDossierGenerator
from sf.store.ledger import STATUS_PENDING, EngagementStore, LLMCallRecord
from sf.wp_slicer.models import CompactSlice, SliceReport, SymbolLookupStore


def _create_disk_oracle_bundle(
    evidence_root: Path,
    hyp_id: str,
    *,
    passed: bool,
) -> OracleResult:
    hdir = evidence_root / hyp_id
    hdir.mkdir(parents=True, exist_ok=True)
    refs: list[dict[str, str]] = []
    sig = "deadbeef12345678" if passed else "SAFE"

    for role, fname, payload in (
        ("verification_spec", "verification_spec.json", {"hypothesis_id": hyp_id}),
        (
            "replay_01",
            "replay_01.json",
            {
                "replay_index": 1,
                "violated": passed,
                "signature": sig,
                "http_probe": {"actor": "unauthenticated", "method": "POST", "url": "http://127.0.0.1:8088/wp-json/v1/cfg", "status_code": 200},
                "telemetry_trace": {"capability_checks": [], "nonce_checks": []},
                "state_diff": {"structural_signature": sig, "options_modified": {"sf_canary_option": {"before_preview": "a", "after_preview": "b"}} if passed else {}},
            },
        ),
        ("replay_02", "replay_02.json", {"replay_index": 2, "violated": passed, "signature": sig}),
    ):
        raw = json.dumps(payload, sort_keys=True).encode("utf-8")
        (hdir / fname).write_bytes(raw)
        refs.append({"role": role, "file": fname, "sha256": hashlib.sha256(raw).hexdigest()})

    m_bytes = json.dumps({"hypothesis_id": hyp_id, "artifacts": refs}, sort_keys=True).encode("utf-8")
    (hdir / "manifest.json").write_bytes(m_bytes)
    m_sha = hashlib.sha256(m_bytes).hexdigest()

    return OracleResult(
        hypothesis_id=hyp_id,
        plugin_slug="example-plugin",
        invariant_class="unauthorized_state_mutation",
        actor="unauthenticated",
        passed=passed,
        verdict="CONFIRMED_VIOLATION" if passed else "SAFE_OR_BLOCKED",
        replay_count=2,
        replay_consistent=True,
        violation_signatures=[sig, sig],
        signals=["option_modified:sf_canary_option"] if passed else [],
        evidence_dir=str(hdir),
        manifest_sha256=m_sha,
        evidence_refs=refs,
    )


class Phase4ReportAndEvalTests(unittest.TestCase):
    def test_first_org_cvss31_reference_vectors_and_roundup(self) -> None:
        self.assertEqual(cvss31_roundup(4.02), 4.1)
        self.assertEqual(cvss31_roundup(4.000000000000001), 4.0)

        vectors = [
            (dict(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="H", a="H"), 9.8, "Critical"),
            (dict(av="N", ac="L", pr="L", ui="N", s="U", c="H", i="H", a="H"), 8.8, "High"),
            (dict(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="N", a="N"), 7.5, "High"),
            (dict(av="N", ac="L", pr="L", ui="N", s="C", c="L", i="L", a="N"), 6.4, "Medium"),
            (dict(av="N", ac="L", pr="N", ui="R", s="C", c="L", i="L", a="N"), 6.1, "Medium"),
            (dict(av="N", ac="L", pr="N", ui="R", s="U", c="N", i="L", a="N"), 4.3, "Medium"),
            (dict(av="N", ac="L", pr="N", ui="N", s="U", c="N", i="N", a="N"), 0.0, "None"),
        ]
        for params, expected_score, expected_rating in vectors:
            with self.subTest(params=params):
                res = calculate_cvss31(**params)
                self.assertEqual(res.base_score, expected_score)
                self.assertEqual(res.rating, expected_rating)

    def test_dossier_proof_gate_ready_vs_draft_and_tamper_downgrade(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EngagementStore(Path(tmp) / "eng")
            rid = store.start_run(
                plugin_slug="example-plugin",
                plugin_version="1.2.0",
                require_independent_skeptic=False,
            )
            call = store.record_llm_call(
                LLMCallRecord(
                    call_id="c_a1",
                    run_id=rid,
                    slice_id="SL-001",
                    hypothesis_id=None,
                    agent_role="analyst",
                    model_selector="gw1/claude-sonnet",
                    gateway="gw1",
                    prompt_sha256="1" * 64,
                    response_sha256="2" * 64,
                    input_tokens=200,
                    output_tokens=80,
                    total_tokens=280,
                    latency_ms=10,
                    cached=False,
                    decision="PROPOSE_HYPOTHESIS",
                )
            )
            pending_doc = store.create_hypothesis(
                hypothesis_id="H-001",
                run_id=rid,
                slice_id="SL-001",
                plugin_slug="example-plugin",
                plugin_version="1.2.0",
                track="auth_priv_esc",
                severity_tier="CRITICAL",
                priority_score=95.0,
                title="Example Plugin <= 1.2.0 - Unauthenticated Arbitrary Option Update",
                violated_invariant="unauthorized_state_mutation",
                root_cause_summary="REST permission_callback uses __return_true before update_option.",
                entrypoint={"kind": "rest_route", "hook_or_route": "/wp-json/v1/cfg", "callback": "Rest::cfg"},
                call_chain=["Rest::cfg"],
                verification_spec={"actor": "unauthenticated", "probe_request": {"path": "/wp-json/v1/cfg"}},
                analyst_call_id=call.call_id,
                analyst_model="gw1/claude-sonnet",
                initial_status=STATUS_PENDING,
            )

            gen = WordfenceDossierGenerator()

            # 1. Pending hypothesis MUST emit DRAFT_BLOCKED in top 10 lines
            draft_art = gen.write_dossier(pending_doc, store.reports_dir)
            self.assertEqual(draft_art.report_status, "DRAFT_BLOCKED")
            self.assertTrue(len(draft_art.blockers) >= 2)
            first_10 = "\n".join(Path(draft_art.markdown_path).read_text(encoding="utf-8").splitlines()[:10])
            self.assertIn("DRAFT_BLOCKED", first_10)

            # 2. Promote via Hard State Gate -> MUST emit READY_FOR_HUMAN_REVIEW with 9.8 Critical CVSS
            ores = _create_disk_oracle_bundle(store.evidence_dir, "H-001", passed=True)
            confirmed_doc = store.promote_confirmed("H-001", ores)
            ready_art = gen.write_dossier(confirmed_doc, store.reports_dir)
            self.assertEqual(ready_art.report_status, "READY_FOR_HUMAN_REVIEW")
            self.assertEqual(ready_art.blockers, [])
            self.assertEqual(ready_art.cvss.base_score, 9.8)
            self.assertEqual(ready_art.cwe_id, "CWE-862")
            ready_top_10 = "\n".join(Path(ready_art.markdown_path).read_text(encoding="utf-8").splitlines()[:10])
            self.assertIn("READY_FOR_HUMAN_REVIEW", ready_top_10)

            # 3. Tamper 1 byte in replay_02.json -> dossier re-verification MUST block READY immediately!
            r2_file = Path(ores.evidence_dir) / "replay_02.json"
            r2_file.write_bytes(r2_file.read_bytes() + b"\n")
            tampered_art = gen.write_dossier(confirmed_doc, store.reports_dir)
            self.assertEqual(tampered_art.report_status, "DRAFT_BLOCKED")
            self.assertTrue(any("replay_02.json" in b for b in tampered_art.blockers))

    def test_blind_corpus_isolation_and_three_variant_ablation_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lab").mkdir()
            (root / "corpus").mkdir()

            # Negative control mistakenly given ground_truth MUST be rejected by CorpusManifest
            bad_manifest = root / "corpus" / "bad.json"
            bad_manifest.write_text(
                json.dumps(
                    {
                        "name": "bad",
                        "frozen_date": "2026-12-14",
                        "entries": [
                            {
                                "case_id": "NEG-1",
                                "split": "held_out_test",
                                "pair_group_id": "P1",
                                "plugin_slug": "p",
                                "plugin_version": "1.1",
                                "source": "p.1.1.zip",
                                "is_vulnerable": False,
                                "ground_truth": {"invariant_class": "sqli", "vulnerable_file": "a.php"},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(CorpusError):
                CorpusManifest.from_file(bad_manifest)

            # Valid paired vulnerable (1.0) + patched hard-negative (1.1) corpus
            good_manifest_path = root / "corpus" / "paired.json"
            good_manifest_path.write_text(
                json.dumps(
                    {
                        "name": "paired-study",
                        "frozen_date": "2026-12-14",
                        "entries": [
                            {
                                "case_id": "C01-VULN",
                                "split": "held_out_test",
                                "pair_group_id": "PAIR-A",
                                "plugin_slug": "example-plugin",
                                "plugin_version": "1.0",
                                "source": "example.1.0.zip",
                                "is_vulnerable": True,
                                "ground_truth": {
                                    "cve_id": "CVE-2026-0001",
                                    "cwe_id": 862,
                                    "invariant_class": "unauthorized_state_mutation",
                                    "vulnerable_file": "inc/rest.php",
                                    "vulnerable_symbol": "Rest::cfg",
                                    "vulnerable_hook_or_route": "/wp-json/v1/cfg",
                                },
                            },
                            {
                                "case_id": "C01-PATCHED",
                                "split": "held_out_test",
                                "pair_group_id": "PAIR-A",
                                "plugin_slug": "example-plugin",
                                "plugin_version": "1.1",
                                "source": "example.1.1.zip",
                                "is_vulnerable": False,
                                "ground_truth": None,
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            manifest = CorpusManifest.from_file(good_manifest_path)

            # Verify BlindTarget physically lacks ground_truth / is_vulnerable fields
            blind_0 = manifest.entries[0].to_blind_target(manifest.manifest_dir)
            self.assertFalse(hasattr(blind_0, "ground_truth"))
            self.assertFalse(hasattr(blind_0, "is_vulnerable"))

            def _slice_provider(bt: BlindTarget) -> tuple[SliceReport, SymbolLookupStore]:
                # Verify slice provider ONLY receives BlindTarget
                self.assertIsInstance(bt, BlindTarget)
                sl_main = CompactSlice(
                    slice_id=f"SL-001-{bt.plugin_version.replace('.', '')}",
                    plugin_slug=bt.plugin_slug,
                    track="auth_priv_esc",
                    severity_tier="CRITICAL",
                    priority_score=92.0,
                    entrypoint={
                        "kind": "rest_route",
                        "hook_or_route": "/wp-json/v1/cfg",
                        "action_name": "cfg",
                        "callback": "Rest::cfg",
                        "registered_file": "inc/rest.php",
                    },
                    call_chain=["Rest::cfg"],
                    reachable_sinks=[{"track": "auth_priv_esc", "sink": "update_option"}],
                    reachable_sources=[],
                    effective_guards={"has_strong_capability": False, "has_enforced_nonce": False},
                    static_risk_flags=["NO_CAPABILITY_CHECK"],
                    code_blocks=[{"symbol": "Rest::cfg", "role": "entrypoint", "file": "inc/rest.php", "start_line": 1, "end_line": 4, "code": "1 | code"}],
                    total_code_lines=4,
                )
                sl_fp = CompactSlice(
                    slice_id=f"SL-002-fp{bt.plugin_version.replace('.', '')}",
                    plugin_slug=bt.plugin_slug,
                    track="auth_priv_esc",
                    severity_tier="HIGH",
                    priority_score=70.0,
                    entrypoint={
                        "kind": "wp_ajax",
                        "hook_or_route": "wp_ajax_noise",
                        "action_name": "noise",
                        "callback": "Noise::run",
                        "registered_file": "inc/noise.php",
                    },
                    call_chain=["Noise::run"],
                    reachable_sinks=[{"track": "auth_priv_esc", "sink": "update_option"}],
                    reachable_sources=[],
                    effective_guards={"has_strong_capability": False, "has_enforced_nonce": False},
                    static_risk_flags=[],
                    code_blocks=[{"symbol": "Noise::run", "role": "entrypoint", "file": "inc/noise.php", "start_line": 1, "end_line": 4, "code": "1 | code"}],
                    total_code_lines=4,
                )
                return (
                    SliceReport(
                        plugin_slug=bt.plugin_slug,
                        php_files_scanned=3,
                        php_files_parsed=3,
                        parse_error_count=0,
                        total_symbols=6,
                        total_entrypoints_found=8,
                        safe_pruned_count=6,
                        no_sink_or_input_pruned_count=0,
                        candidate_slice_count=2,
                        static_reduction_pct=75.0,
                        pruned_entrypoints=[],
                        slices=[sl_main, sl_fp],
                    ),
                    SymbolLookupStore({}),
                )

            class _AblationTransport:
                def ask_structured(
                    self,
                    *,
                    role: str,
                    model: str,
                    system_prompt: str,
                    user_prompt: str,
                    use_cache: bool = True,
                ) -> LLMResponse:
                    doc = json.loads(user_prompt)
                    sid = doc["slice"]["slice_id"]
                    if role == "analyst":
                        path = "/wp-json/v1/cfg" if "SL-001" in sid else "/wp-admin/admin-ajax.php"
                        out = {
                            "decision": "PROPOSE_HYPOTHESIS",
                            "title": f"Candidate {sid}",
                            "severity_tier": "CRITICAL",
                            "violated_invariant": "unauthorized_state_mutation",
                            "root_cause_summary": "Candidate seam",
                            "verification_spec": {
                                "actor": "unauthenticated",
                                "probe_request": {"method": "POST", "path": path, "query": {"sid": sid}},
                            },
                        }
                    else:
                        # Independent @skeptic catches SL-002 false positive and v1.1 patched guard!
                        if "SL-002" in sid or sid.endswith("11"):
                            out = {"decision": "REJECT_FALSE_POSITIVE", "reasons": ["Guarded in v1.1 / noise helper"]}
                        else:
                            out = {"decision": "APPROVE_FOR_ORACLE", "reasons": ["Unprotected v1.0 REST route"]}
                    txt = json.dumps(out)
                    return LLMResponse(
                        call_id=f"c_{role}_{sid}",
                        role=role,
                        model=model,
                        gateway=model.split("/")[0],
                        parsed_json=out,
                        raw_text=txt,
                        prompt_sha256="a" * 64,
                        response_sha256="b" * 64,
                        input_tokens=200,
                        output_tokens=50,
                        total_tokens=250,
                        latency_ms=5,
                        cached=False,
                    )

            class _AblationOracle:
                def verify(self, spec: VerificationSpec, *, evidence_root: Path) -> OracleResult:
                    sid = str((spec.probe_request.get("query") or {}).get("sid") or "")
                    # Only SL-001 on vulnerable v1.0 ("SL-001-10") actually violates the lab invariant!
                    is_real_vuln = (sid == "SL-001-10")
                    return _create_disk_oracle_bundle(evidence_root, spec.hypothesis_id, passed=is_real_vuln)

            class _StubLab:
                def __init__(self, cfg: LabConfig) -> None:
                    self.config = cfg

                def install_plugin(self, *a: Any, **kw: Any) -> dict[str, Any]:
                    return {"ok": True}

            lab_cfg = LabConfig(repo_root=root)
            lab_cfg.runtime_dir.mkdir(parents=True, exist_ok=True)
            lab_cfg.actors_file.write_text(
                json.dumps(
                    {
                        "fixtures": {},
                        "actors": {
                            r: {"id": i, "login": f"u{i}", "password": "p", "role": r}
                            for i, r in enumerate(
                                ("unauthenticated", "subscriber", "contributor", "author", "editor", "administrator")
                            )
                        },
                    }
                ),
                encoding="utf-8",
            )

            sf_cfg = SwampFenceConfig(
                roles={
                    "orchestrator": "gw1/orch",
                    "analyst": "gw1/analyst",
                    "skeptic": "gw2/skeptic",
                    "verifier": "gw1/fast",
                    "collector": "gw1/fast",
                },
                require_independent_skeptic=True,
                budget=TokenBudgetPolicy(),
            )
            orch = SwampFenceOrchestrator(
                lab_config=lab_cfg,
                sf_config=sf_cfg,
                transport=_AblationTransport(),
                oracle=_AblationOracle(),  # type: ignore[arg-type]
                lab_manager=_StubLab(lab_cfg),  # type: ignore[arg-type]
            )

            eval_out = root / "reports" / "eval"
            evaluator = AblationEvaluator(orch, slice_provider=_slice_provider)
            summary = evaluator.evaluate_manifest(manifest, out_dir=eval_out, split="held_out_test", repeats=1)

            by_var = {v["variant"]: v for v in summary["variants"]}

            # Static-only has Recall 1.0, but FPR 1.0 on patched hard-negative without Oracle
            self.assertEqual(by_var["static_only"]["recall"], 1.0)
            self.assertEqual(by_var["static_only"]["false_positive_rate"], 1.0)
            self.assertEqual(by_var["static_only"]["total_tokens"], 0)

            # Single-agent + Oracle achieves Precision 1.0, Recall 1.0, FPR 0.0
            self.assertEqual(by_var["slicer_single_agent_oracle"]["precision"], 1.0)
            self.assertEqual(by_var["slicer_single_agent_oracle"]["recall"], 1.0)
            self.assertEqual(by_var["slicer_single_agent_oracle"]["false_positive_rate"], 0.0)
            self.assertEqual(by_var["slicer_single_agent_oracle"]["patch_pair_pass_rate"], 1.0)

            # Multi-agent + Skeptic + Oracle also achieves 1.0 F1 while recording Skeptic saved 3 FPs & damaged 0 TPs!
            self.assertEqual(by_var["slicer_multi_agent_skeptic_oracle"]["f1_score"], 1.0)
            self.assertEqual(by_var["slicer_multi_agent_skeptic_oracle"]["skeptic_true_rejections"], 3)
            self.assertEqual(by_var["slicer_multi_agent_skeptic_oracle"]["skeptic_false_rejections"], 0)

            self.assertTrue((eval_out / "eval_summary.json").is_file())
            self.assertTrue((eval_out / "eval_case_runs.csv").is_file())
            self.assertTrue((eval_out / "eval_report.md").is_file())


if __name__ == "__main__":
    unittest.main()
