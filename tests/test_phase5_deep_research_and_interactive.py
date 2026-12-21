"""End-to-end tests for Swamp Fence v3 Deep Multi-Turn Research Engine, Interactive Q&A, & Extended Oracle."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sf.lab.config import LabConfig
from sf.novelty.blind_guard import BlindModeViolationError
from sf.oracle.client import HttpProbeResponse
from sf.oracle.evaluator import DeterministicOracle, VerificationSpec
from sf.oracle.telemetry import RequestTrace
from sf.orchestrator.config import SwampFenceConfig, TokenBudgetPolicy
from sf.orchestrator.deep_research import DeepResearchConfig, DeepResearchEngine
from sf.orchestrator.launcher import build_engagement_chat_command
from sf.orchestrator.omp_bridge import (
    LLMResponse,
    _check_tool_args_blind_sandbox,
    _parse_omp_json_stream_rich,
)
from sf.orchestrator.prompts import normalize_verification_spec_dict
from sf.store.ledger import STATUS_CONFIRMED, EngagementStore
from sf.wp_slicer.analyzer import StaticSliceAnalyzer


class _DummyLab:
    """Minimal in-memory lab implementing snapshot reset, state capture, & integrity verification."""

    def __init__(self, lab_cfg: LabConfig, plugin_slug: str) -> None:
        self.config = lab_cfg
        self.plugin_slug = plugin_slug
        self.admin_enabled_feature = False
        self.attacker_step_planted = False
        self.mutated_on_probe = False
        self.step_calls: list[str] = []

    def reset(self, snapshot_name: str = "active") -> dict[str, Any]:
        self.admin_enabled_feature = False
        self.attacker_step_planted = False
        self.mutated_on_probe = False
        self.step_calls.append(f"reset:{snapshot_name}")
        return {"ok": True}

    def capture_state(self) -> dict[str, Any]:
        opt_val = "mutated" if self.mutated_on_probe else "baseline"
        return {
            "users": {},
            "options": {
                "watched": {"sf_canary_option": opt_val},
                "digests": {"sf_canary_option": {"sha256": hashlib.sha256(opt_val.encode()).hexdigest(), "preview": opt_val}},
            },
            "posts": {},
            "custom_tables": {},
            "files": {"uploads": {}, "wp_content_exec": {}},
        }

    def assert_plugin_unmodified(self, plugin_slug: str) -> dict[str, Any]:
        return {
            "ok": True,
            "plugin_slug": plugin_slug,
            "plugin_unmodified_verified": True,
            "tree_sha256": "f" * 64,
        }


class _DummyHTTPClient:
    """Simulates multi-step WordPress endpoint responses + telemetry trace writing."""

    def __init__(self, lab: _DummyLab, traces_dir: Path) -> None:
        self.lab = lab
        self.traces_dir = traces_dir
        self.traces_dir.mkdir(parents=True, exist_ok=True)
        self._cnt = 0

    def invalidate_sessions(self) -> None:
        return None

    def ensure_authenticated(self, actor: str) -> None:
        return None

    def harvest_actor_nonce(self, *, actor: str, page_path: str, extract_regex: str) -> str:
        return "nonce_subscriber_123"

    def send_probe(
        self,
        *,
        actor: str,
        method: str,
        path: str,
        query: dict[str, Any] | None = None,
        form: dict[str, Any] | None = None,
        json_body: Any = None,
        multipart_files: Any = None,
        headers: dict[str, str] | None = None,
        traced: bool = True,
    ) -> HttpProbeResponse:
        self._cnt += 1
        trace_id = f"tr_{self._cnt:04d}" if traced else None

        redirects: list[dict[str, Any]] = []
        resp_headers: dict[str, str] = {"Content-Type": "text/html"}
        status_code = 200
        body = "ok"
        cap_checks: list[dict[str, Any]] = []
        nonce_checks: list[dict[str, Any]] = []

        if "step_enable" in path and actor == "administrator":
            self.lab.admin_enabled_feature = True
        elif "plant_draft" in path and actor == "contributor":
            self.lab.attacker_step_planted = True
        elif "vuln_action" in path:
            if actor == "unauthenticated":
                status_code = 403
                body = "forbidden"
                cap_checks = [{"requested_cap": "edit_posts", "granted": False, "caller": {"origin": "plugin", "slug": self.lab.plugin_slug, "file": "main.php", "line": 42}}]
            elif not self.lab.admin_enabled_feature:
                status_code = 400
                body = "feature disabled"
            else:
                self.lab.mutated_on_probe = True
                body = "mutated_ok"
                nonce_checks = [{"source": "check_ajax_referer", "action": "sub_nonce", "nonce_present": True, "valid": True}]
        elif "redir_endpoint" in path and query and query.get("next"):
            status_code = 302
            resp_headers["Location"] = str(query["next"])
            redirects.append({"location": str(query["next"]), "status": 302, "caller": {"file": "main.php", "line": 88}})

        if trace_id:
            trace_doc = {
                "trace_id": trace_id,
                "elapsed_ms": 12,
                "http": {"method": method, "uri": path, "status_code": status_code},
                "actor_init": {"id": 2 if actor != "unauthenticated" else 0, "login": actor, "roles": [actor]},
                "actor_shutdown": {"id": 2 if actor != "unauthenticated" else 0, "login": actor, "roles": [actor]},
                "route": {"is_ajax": "admin-ajax.php" in path},
                "capability_checks": cap_checks,
                "nonce_checks": nonce_checks,
                "sql_queries": [],
                "db_last_error": "",
                "mutations": [],
                "auth_events": [],
                "outbound_http": [],
                "redirects": redirects,
                "emails": [],
                "php_errors": [],
                "fatal_error": None,
            }
            (self.traces_dir / f"{trace_id}.json").write_text(json.dumps(trace_doc), encoding="utf-8")

        return HttpProbeResponse(
            trace_id=trace_id,
            actor=actor,
            method=method,
            url=f"http://127.0.0.1:8088{path}",
            status_code=status_code,
            elapsed_ms=12,
            request_headers_redacted={},
            response_headers_redacted=resp_headers,
            body_text=body,
            body_sha256=hashlib.sha256(body.encode()).hexdigest(),
        )


class _IterativeDeepTransport:
    """Simulates multi-round tool-using investigation learning from Round 1 403 telemetry feedback."""

    def __init__(self, sess_dir: Path) -> None:
        self.sess_dir = sess_dir
        self.rounds_seen = 0
        self.feedback_seen: list[Any] = []

    def ask_agentic(
        self,
        *,
        role: str,
        model: str,
        system_prompt: str,
        user_prompt: str,
        cwd: Path,
        tools: tuple[str, ...] = ("read", "grep", "glob"),
        session_dir: Path | None = None,
        resume_session: Path | None = None,
        thinking_level: str = "high",
        timeout_sec: int = 420,
        blind_root: Path | None = None,
        require_json: bool = True,
        stream_callback: Any = None,
    ) -> LLMResponse:
        if role == "skeptic":
            sk_json = {
                "decision": "APPROVE_FOR_ORACLE",
                "reasons": ["Confirmed capability check missing when contributor reaches vuln_action with admin feature active."],
                "refined_verification_spec": None,
            }
            return LLMResponse(
                call_id="sk_call_1",
                role="skeptic",
                model=model,
                gateway="jono-gateway",
                parsed_json=sk_json,
                raw_text=json.dumps(sk_json),
                prompt_sha256=hashlib.sha256(user_prompt.encode()).hexdigest(),
                response_sha256=hashlib.sha256(json.dumps(sk_json).encode()).hexdigest(),
                input_tokens=600,
                output_tokens=200,
                total_tokens=800,
                latency_ms=40,
                thinking_text="Checked main.php directly: no current_user_can on vuln_action.",
                tool_calls=({"tool": "read", "args": {"path": "main.php"}},),
            )

        self.rounds_seen += 1
        prompt_obj = json.loads(user_prompt)
        if prompt_obj.get("lab_experiment_observations"):
            self.feedback_seen.append(prompt_obj["lab_experiment_observations"])

        sess_file = self.sess_dir / "deep_iter.jsonl"
        sess_file.parent.mkdir(parents=True, exist_ok=True)
        sess_file.write_text('{"type":"session","id":"deep_iter"}\n', encoding="utf-8")

        if self.rounds_seen == 1:
            # Round 1: unauthenticated attempt (will receive 403 + cap_check feedback!)
            out = {
                "track": "surface_and_nonces",
                "track_status": "IN_PROGRESS",
                "analysis_summary": "Found vuln_action route; testing unauthenticated reachability first.",
                "files_examined": ["main.php"],
                "dismissed_safely": [],
                "experiments": [
                    {
                        "lead_id": "L-01",
                        "title": "Unauthenticated test on vuln_action",
                        "severity_tier": "HIGH",
                        "violated_invariant": "unauthorized_state_mutation",
                        "root_cause_summary": "Testing reachability of vuln_action.",
                        "target_symbol": "vuln_action",
                        "verification_spec": {
                            "actor": "unauthenticated",
                            "probe_request": {"method": "POST", "path": "/vuln_action"},
                            "assertions": {"expected_mutated_options": ["sf_canary_option"]},
                        },
                    }
                ],
                "next_plan": "Check lab feedback and inspect contributor + admin feature preconditions.",
            }
        elif self.rounds_seen == 2:
            # Round 2: uses Round 1 403 telemetry feedback -> escalates using contributor + admin setup_requests!
            assert self.feedback_seen
            first_obs = self.feedback_seen[0][0]
            assert first_obs["http_probe"]["status_code"] == 403
            assert first_obs["telemetry_summary"]["capability_checks"][0]["cap"] == "edit_posts"
            out = {
                "track": "auth_caps_idor_priv_esc",
                "track_status": "COMPLETE",
                "analysis_summary": "Adapted after 403 edit_posts telemetry: contributor holds edit_posts and can trigger mutation once admin enables plugin option.",
                "files_examined": ["main.php"],
                "dismissed_safely": [{"component": "safe_hook", "evidence": "main.php:10 uses manage_options"}],
                "experiments": [
                    {
                        "lead_id": "L-01-REFINED",
                        "title": "Contributor Privilege Escalation on vuln_action",
                        "severity_tier": "HIGH",
                        "violated_invariant": "unauthorized_state_mutation",
                        "root_cause_summary": "main.php:42 lacks manage_options check; contributor bypasses intended restriction.",
                        "target_symbol": "vuln_action",
                        "verification_spec": {
                            "actor": "contributor",
                            "setup_requests": [
                                {"actor": "administrator", "method": "POST", "path": "/step_enable"},
                                {"actor": "contributor", "method": "POST", "path": "/plant_draft"},
                            ],
                            "probe_request": {"method": "POST", "path": "/vuln_action"},
                            "assertions": {"expected_mutated_options": ["sf_canary_option"]},
                        },
                    }
                ],
                "next_plan": "EXHAUSTED",
            }
        else:
            out = {
                "track": "adversarial_deep_recheck",
                "track_status": "COMPLETE",
                "analysis_summary": "Finished remaining coverage.",
                "files_examined": ["main.php"],
                "dismissed_safely": [],
                "experiments": [],
                "next_plan": "EXHAUSTED",
            }

        raw = json.dumps(out)
        if stream_callback:
            stream_callback({"kind": "tool_start", "tool": "read", "args": {"path": "main.php"}})
            stream_callback({"kind": "thinking", "text": f"Deep reasoning round {self.rounds_seen}"})

        return LLMResponse(
            call_id=f"deep_call_{self.rounds_seen}",
            role="analyst",
            model=model,
            gateway="openrouter",
            parsed_json=out,
            raw_text=raw,
            prompt_sha256=hashlib.sha256(user_prompt.encode()).hexdigest(),
            response_sha256=hashlib.sha256(raw.encode()).hexdigest(),
            input_tokens=1500,
            output_tokens=450,
            total_tokens=1950,
            latency_ms=50,
            thinking_text=f"Deep internal thought round {self.rounds_seen}",
            tool_calls=({"tool": "read", "args": {"path": "main.php"}},),
            session_path=str(sess_file),
        )

    def ask_structured(self, **kwargs: Any) -> LLMResponse:
        raise AssertionError("ask_structured should not be used in deep agentic mode")


class Phase5DeepResearchTests(unittest.TestCase):
    def test_rich_stream_parser_and_blind_tool_sandbox(self) -> None:
        ndjson = "\n".join(
            [
                json.dumps({"type": "session", "id": "abc-123"}),
                json.dumps({"type": "tool_execution_start", "toolName": "read", "args": {"path": "classes/import.php"}}),
                json.dumps(
                    {
                        "type": "turn_end",
                        "message": {
                            "role": "assistant",
                            "content": [
                                {"type": "thinking", "thinking": "Check capability guard first."},
                                {"type": "text", "text": '{"decision": "DISMISS_SAFE"}'},
                            ],
                            "usage": {"inputTokens": 120, "outputTokens": 45, "totalTokens": 165},
                        },
                    }
                ),
            ]
        )
        txt, thinking, tools, usage, sid = _parse_omp_json_stream_rich(ndjson)
        self.assertEqual(txt, '{"decision": "DISMISS_SAFE"}')
        self.assertIn("Check capability guard first.", thinking)
        self.assertEqual(len(tools), 1)
        self.assertEqual(tools[0]["tool"], "read")
        self.assertEqual(sid, "abc-123")
        self.assertEqual(usage["total_tokens"], 165)

        with tempfile.TemporaryDirectory() as td:
            plug_dir = Path(td) / "source"
            plug_dir.mkdir()
            _check_tool_args_blind_sandbox({"path": "classes/import.php"}, plug_dir)
            with self.assertRaises(BlindModeViolationError):
                _check_tool_args_blind_sandbox({"path": "../../cache/wordfence_index.sqlite3"}, plug_dir)

    def test_slicer_downranks_ui_notice_dismiss_below_business_handlers(self) -> None:
        inv = {
            "php_files_scanned": 2,
            "php_files_parsed": 2,
            "parse_error_count": 0,
            "entrypoints": [
                {
                    "kind": "admin_post",
                    "hook_or_route": "admin_post_dismiss_black_friday_notice",
                    "default_auth": "authenticated",
                    "callback": "dismiss_notice",
                    "registered_file": "notice.php",
                    "registered_line": 5,
                },
                {
                    "kind": "wp_ajax",
                    "hook_or_route": "wp_ajax_import_users_batch",
                    "default_auth": "authenticated",
                    "callback": "import_batch",
                    "registered_file": "import.php",
                    "registered_line": 10,
                },
            ],
            "symbols": {
                "dismiss_notice": {
                    "id": "dismiss_notice",
                    "kind": "function",
                    "file": "notice.php",
                    "start_line": 5,
                    "end_line": 12,
                    "guards": [],
                    "sources": [{"source": "$_POST", "param": "hide"}],
                    "sinks": [{"track": "auth_priv_esc", "sink": "update_option", "line": 9}],
                    "calls": [],
                    "flags": [],
                    "code": "function dismiss_notice() { update_option('hide', 1); }",
                },
                "import_batch": {
                    "id": "import_batch",
                    "kind": "function",
                    "file": "import.php",
                    "start_line": 10,
                    "end_line": 22,
                    "guards": [],
                    "sources": [{"source": "$_POST", "param": "row"}],
                    "sinks": [{"track": "auth_priv_esc", "sink": "wp_update_user", "line": 18}],
                    "calls": [],
                    "flags": [],
                    "code": "function import_batch() { wp_update_user($_POST['row']); }",
                },
            },
        }
        rep = StaticSliceAnalyzer().analyze_inventory(inv, plugin_slug="test-plugin")
        self.assertEqual(len(rep.slices), 2)
        self.assertEqual(rep.slices[0].entrypoint["hook_or_route"], "wp_ajax_import_users_batch")
        self.assertIn("LOW_VALUE_UI_NOTICE_DISMISS", rep.slices[1].static_risk_flags)
        self.assertGreater(rep.slices[0].priority_score, rep.slices[1].priority_score)

    def test_open_redirect_invariant_and_multistep_oracle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = LabConfig(repo_root=root)
            cfg.ensure_directories()
            lab = _DummyLab(cfg, "redir-plugin")
            client = _DummyHTTPClient(lab, cfg.traces_dir)
            oracle = DeterministicOracle(lab, client=client)  # type: ignore[arg-type]

            raw_spec = {
                "actor": "subscriber",
                "probe_request": {
                    "method": "GET",
                    "path": "/redir_endpoint",
                    "query": {"next": "http://sf-redirect-canary.invalid/hit"},
                },
                "assertions": {"redirect_canary": "http://sf-redirect-canary.invalid/hit"},
            }
            vspec = normalize_verification_spec_dict(
                raw_spec,
                hypothesis_id="H-REDIR-1",
                plugin_slug="redir-plugin",
                violated_invariant="open_redirect_or_ssrf",
            )
            res = oracle.verify(vspec, evidence_root=root / "evidence")
            self.assertTrue(res.passed)
            self.assertTrue(any("redirect" in s for s in res.signals))

    def test_deep_research_iterative_feedback_confirmation_and_chat_launcher(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = LabConfig(repo_root=root)
            cfg.ensure_directories()
            pdir = root / "sample-plugin"
            pdir.mkdir(parents=True)
            (pdir / "main.php").write_text(
                "<?php\nadd_action('wp_ajax_vuln_action', 'vuln_action');\nfunction vuln_action() { update_option('sf_canary_option', 'x'); }\n",
                encoding="utf-8",
            )

            store = EngagementStore.for_project(root, "sample-plugin")
            lab = _DummyLab(cfg, "sample-plugin")
            client = _DummyHTTPClient(lab, cfg.traces_dir)
            oracle = DeterministicOracle(lab, client=client)  # type: ignore[arg-type]
            transport = _IterativeDeepTransport(store.sessions_dir)

            engine = DeepResearchEngine(
                transport=transport,  # type: ignore[arg-type]
                oracle=oracle,
                wp_root_repo=root,
                analyst_model="openrouter/deepseek/deepseek-v4.1-flash-1214",
                skeptic_model="jono-gateway/harbor/deepseek-v4.1-flash:free",
                require_independent_skeptic=True,
                config=DeepResearchConfig(research_depth="deep", max_rounds=8, live_stream=False),
            )
            out = engine.investigate(
                primary_source=pdir,
                resolved_slug="sample-plugin",
                resolved_ver="1.0.0",
                store=store,
                verify_in_lab=True,
                enable_skeptic=True,
                enable_patch_diff=False,
                blind_discovery_mode=True,
                ast_slicer=None,
            )

            self.assertGreaterEqual(transport.rounds_seen, 2)
            self.assertEqual(len(out["confirmed_findings"]), 1)
            self.assertEqual(out["confirmed_findings"][0]["status"], STATUS_CONFIRMED)
            self.assertTrue(Path(out["summary_path"]).is_file())
            self.assertTrue(Path(out["journal_path"]).is_file())

            # Verify ledger migration stored thinking & tool traces and chat builder links to source & session
            calls = store.list_llm_calls(run_id=out["run_id"])
            self.assertTrue(any("Deep internal thought" in str(c.get("reasoning_text")) for c in calls))

            sf_cfg = SwampFenceConfig(
                active_project="sample-plugin",
                roles={"orchestrator": "openrouter/deepseek/deepseek-v4.1-flash-1214"},
            )
            argv, env, chat_cwd = build_engagement_chat_command(
                cfg,
                sf_cfg,
                project="sample-plugin",
            )
            self.assertIn("--resume", argv)
            self.assertTrue((chat_cwd / "main.php").is_file())
            self.assertEqual(env["SF_PROJECT"], "sample-plugin")

    def test_token_budget_depth_presets(self) -> None:
        p2h = TokenBudgetPolicy.for_depth("deep_2h")
        self.assertEqual(p2h.min_duration_minutes, 120)
        self.assertGreaterEqual(p2h.max_tokens_per_run, 6_000_000)
        pdef = TokenBudgetPolicy()
        self.assertEqual(pdef.research_depth, "deep")
        self.assertGreaterEqual(pdef.max_tokens_per_run, 2_000_000)

    def test_interactive_probe_feedback_and_stage_source_tree(self) -> None:
        from sf.orchestrator.deep_research import collect_plugin_file_inventory, stage_blind_plugin_source

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = LabConfig(repo_root=root)
            cfg.ensure_directories()
            pdir = root / "mini-wp"
            pdir.mkdir(parents=True)
            (pdir / "mini-wp.php").write_text("<?php\n/* Plugin Name: Mini WP */\n", encoding="utf-8")
            (pdir / "helper.js").write_text("console.log('ok');\n", encoding="utf-8")

            staged = stage_blind_plugin_source(pdir, root / "engagements" / "mini-wp" / "source")
            inv = collect_plugin_file_inventory(staged)
            self.assertEqual({f["file"] for f in inv}, {"mini-wp.php", "helper.js"})

            lab = _DummyLab(cfg, "mini-wp")
            client = _DummyHTTPClient(lab, cfg.traces_dir)
            oracle = DeterministicOracle(lab, client=client)  # type: ignore[arg-type]

            blocked_spec = normalize_verification_spec_dict(
                {
                    "actor": "unauthenticated",
                    "probe_request": {"method": "POST", "path": "/vuln_action"},
                    "assertions": {"expected_mutated_options": ["sf_canary_option"]},
                },
                hypothesis_id="PRB-1",
                plugin_slug="mini-wp",
                violated_invariant="unauthorized_state_mutation",
            )
            obs_blocked = oracle.run_single_experiment(blocked_spec)
            self.assertFalse(obs_blocked["violated"])
            self.assertEqual(obs_blocked["http_probe"]["status_code"], 403)
            self.assertEqual(obs_blocked["telemetry_summary"]["capability_checks"][0]["cap"], "edit_posts")

            unblocked_spec = normalize_verification_spec_dict(
                {
                    "actor": "contributor",
                    "setup_requests": [
                        {"actor": "administrator", "method": "POST", "path": "/step_enable"},
                    ],
                    "probe_request": {"method": "POST", "path": "/vuln_action"},
                    "workflow_variants": [
                        {
                            "name": "expected_order",
                            "setup_requests": [{"actor": "administrator", "method": "POST", "path": "/step_enable"}],
                            "probe_request": {"method": "POST", "path": "/vuln_action"},
                        },
                        {
                            "name": "out_of_order",
                            "setup_requests": [{"actor": "contributor", "method": "POST", "path": "/plant_draft"}],
                            "probe_request": {"method": "POST", "path": "/vuln_action"},
                        },
                    ],
                    "assertions": {"expected_mutated_options": ["sf_canary_option"]},
                },
                hypothesis_id="PRB-2",
                plugin_slug="mini-wp",
                violated_invariant="unauthorized_state_mutation",
            )
            obs_hit = oracle.run_single_experiment(unblocked_spec)
            self.assertTrue(obs_hit["violated"])
            self.assertEqual(obs_hit["http_probe"]["status_code"], 200)
            self.assertEqual(len(obs_hit["workflow_variants"]), 2)
            self.assertEqual(obs_hit["workflow_variants"][0]["name"], "expected_order")


if __name__ == "__main__":
    unittest.main()
