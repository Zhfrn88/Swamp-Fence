"""Regression tests for Swamp Fence Dec 21 bug fixes (transport, coverage, novelty, oracle, eval)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from sf.eval.ablation import compute_variant_metrics
from sf.lab.config import LabConfig
from sf.novelty.engine import derive_novelty_missions
from sf.novelty.scheduler import NoveltyScheduler
from sf.novelty.workflow_planner import derive_workflow_plans
from sf.oracle.client import HttpProbeResponse
from sf.oracle.evaluator import DeterministicOracle, VerificationSpec
from sf.oracle.telemetry import RequestTrace, compute_state_diff
from sf.orchestrator.deep_research import DeepResearchEngine
from sf.orchestrator.omp_bridge import OMPHeadlessBridge, _strip_line_range_suffix
from sf.orchestrator.prompts import normalize_verification_spec_dict
from sf.orchestrator.supervisor import SupervisorControl
from sf.scope.wordfence_eligibility import ADMIN_EQUIVALENT_CAPS, WordfenceEligibilityGate


class Dec21BugfixRegressionTests(unittest.TestCase):
    def test_omp_bridge_cache_hit_does_not_raise_unbound_local(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bridge = OMPHeadlessBridge(Path(td))
            system_prompt = "sys"
            user_prompt = "usr"
            model = "gateway/test-model:free"
            import hashlib

            prompt_hash = hashlib.sha256(
                json.dumps([model, system_prompt, user_prompt], sort_keys=True).encode("utf-8")
            ).hexdigest()
            cache_file = bridge.cache_dir / f"{prompt_hash[:36]}.json"
            cache_file.write_text(
                json.dumps(
                    {
                        "parsed_json": {"ok": True},
                        "raw_text": '{"ok": true}',
                        "thinking_text": "cached",
                        "input_tokens": 10,
                        "output_tokens": 5,
                        "total_tokens": 15,
                    }
                ),
                encoding="utf-8",
            )
            resp = bridge.ask_structured(
                role="analyst",
                model=model,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                use_cache=True,
            )
            self.assertTrue(resp.cached)
            self.assertEqual(resp.model, model)
            self.assertEqual(resp.parsed_json, {"ok": True})

    def test_extract_read_files_strips_omp_line_ranges_and_preserves_windows_drive(self) -> None:
        self.assertEqual(
            _strip_line_range_suffix(r"C:\plugin\includes\class-ur-admin.php:1-180"),
            r"C:\plugin\includes\class-ur-admin.php",
        )
        self.assertEqual(
            _strip_line_range_suffix("includes/a.php#L10-L40"),
            "includes/a.php",
        )
        self.assertEqual(
            _strip_line_range_suffix("includes/api-wp/class-api-base.php:60-109:raw"),
            "includes/api-wp/class-api-base.php",
        )
        extracted = DeepResearchEngine._extract_read_files(
            (
                {"tool": "read", "args": {"path": "includes/admin/class-ur-admin.php:1-180"}},
                {"tool": "read", "args": {"path": "./includes/class-ur-ajax.php:200-400"}},
                {"tool": "grep", "args": {"pattern": "wp_ajax_"}},
            )
        )
        self.assertEqual(
            extracted,
            {"includes/admin/class-ur-admin.php", "includes/class-ur-ajax.php"},
        )

    def test_supervisor_cursor_persists_and_resets_stale_commands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            traces = Path(td)
            s1 = SupervisorControl(traces)
            s1.publish("stop")
            self.assertEqual([e["command"] for e in s1.poll()], ["stop"])
            # New instance (restart/resume) must NOT replay already-consumed stop.
            s2 = SupervisorControl(traces)
            self.assertEqual(s2.poll(), [])
            # Publish stale command while runner is offline; reset_cursor_to_end skips it for a brand-new run.
            s2.publish("pause")
            s3 = SupervisorControl(traces)
            s3.reset_cursor_to_end()
            self.assertEqual(s3.poll(), [])
            s3.publish("steer", text="check dynamic dispatch")
            self.assertEqual([e["command"] for e in s3.poll()], ["steer"])

    def test_workflow_planner_and_novelty_engine_deprioritize_housekeeping(self) -> None:
        unauth_writer = SimpleNamespace(
            symbol_id="Ajax::save_role_cfg",
            file="ajax.php",
            line_start=10,
            entrypoint_route="wp_ajax_nopriv_save_cfg",
            default_auth="unauthenticated",
            entrypoint_protocol="WP_AJAX",
            kind="rpc_handler",
        )
        sec_reader = SimpleNamespace(
            symbol_id="Worker::apply_role_cfg",
            file="worker.php",
            line_start=20,
            entrypoint_route="apply_role_hook",
            default_auth="administrator",
            entrypoint_protocol="RECONCILE_LOOP",
            kind="reconciler",
        )
        admin_writer = SimpleNamespace(
            symbol_id="Install::flush",
            file="install.php",
            line_start=5,
            entrypoint_route="init",
            default_auth="administrator",
            entrypoint_protocol="WP_HOOK",
            kind="rpc_handler",
        )
        hk_reader = SimpleNamespace(
            symbol_id="PostTypes::flush_rewrite_rules",
            file="pt.php",
            line_start=12,
            entrypoint_route="demo_flush_rewrite_rules",
            default_auth="unknown",
            entrypoint_protocol="RECONCILE_LOOP",
            kind="reconciler",
        )
        ent_sec = SimpleNamespace(entity_id="kv_or_option:role_config", identifier="role_config", lifecycle_states=["draft", "active"])
        ent_hk = SimpleNamespace(entity_id="message_queue:async_hook:demo_flush_rewrite_rules", identifier="demo_flush_rewrite_rules", lifecycle_states=["queued", "done"])
        pkg = SimpleNamespace(
            symbols={s.symbol_id: s for s in (unauth_writer, sec_reader, admin_writer, hk_reader)},
            state_entities={ent_sec.entity_id: ent_sec, ent_hk.entity_id: ent_hk},
        )
        accesses = [
            SimpleNamespace(entity_id=ent_hk.entity_id, root_symbol_id=admin_writer.symbol_id, operations=["UPDATE"], guard_categories_present=frozenset(), lifecycle_transitions=[]),
            SimpleNamespace(entity_id=ent_hk.entity_id, root_symbol_id=hk_reader.symbol_id, operations=["READ"], guard_categories_present=frozenset(), lifecycle_transitions=[]),
            SimpleNamespace(entity_id=ent_sec.entity_id, root_symbol_id=unauth_writer.symbol_id, operations=["UPDATE"], guard_categories_present=frozenset(), lifecycle_transitions=[("draft", "active")]),
            SimpleNamespace(entity_id=ent_sec.entity_id, root_symbol_id=sec_reader.symbol_id, operations=["READ"], guard_categories_present=frozenset(), lifecycle_transitions=[]),
        ]
        plans = derive_workflow_plans(pkg, accesses)
        self.assertEqual(plans[0]["entity_id"], ent_sec.entity_id)
        self.assertGreater(plans[0]["priority"], plans[-1]["priority"] + 40.0)

        missions = derive_novelty_missions(
            pkg,
            [],
            cross_component_flows=[
                {"state_entity_id": ent_hk.entity_id, "producer_entrypoint": admin_writer.symbol_id, "consumer_reconciler": hk_reader.symbol_id, "producer_guard_categories": []},
                {"state_entity_id": ent_sec.entity_id, "producer_entrypoint": unauth_writer.symbol_id, "consumer_reconciler": sec_reader.symbol_id, "producer_guard_categories": []},
            ],
        )
        self.assertEqual(missions[0]["evidence"][0]["symbol_id"], unauth_writer.symbol_id)
        self.assertGreater(missions[0]["priority"], missions[1]["priority"] + 40.0)

    def test_novelty_scheduler_dismisses_falsified_and_diversifies_axes(self) -> None:
        sched = NoveltyScheduler(
            [
                {"mission_id": "M-WF-1", "axis": "multi_step_workflow", "priority": 98},
                {"mission_id": "M-WF-2", "axis": "multi_step_workflow", "priority": 97},
                {"mission_id": "M-DYN-1", "axis": "dynamic_boundary_reconstruction", "priority": 96},
            ]
        )
        first = sched.choose()
        self.assertEqual(first["mission_id"], "M-WF-1")
        sched.observe(mission_id="M-WF-1", track_status="COMPLETE", experiment_count=0, outcome="falsified", acknowledged=True)
        self.assertIn("M-WF-1", sched.dismissed)
        # After one multi_step_workflow attempt, axis diversity shifts next turn to dynamic_boundary_reconstruction.
        second = sched.choose()
        self.assertEqual(second["mission_id"], "M-DYN-1")
        sched.observe(mission_id="M-DYN-1", track_status="IN_PROGRESS", experiment_count=0, outcome="no_signal")
        sched.observe(mission_id="M-DYN-1", track_status="IN_PROGRESS", experiment_count=0, outcome="no_signal")
        self.assertNotIn("M-DYN-1", sched.dismissed)
        sched.observe(mission_id="M-DYN-1", track_status="IN_PROGRESS", experiment_count=0, outcome="no_signal")
        self.assertIn("M-DYN-1", sched.dismissed)

    def test_json_body_nonce_harvest_normalizes_and_injects_into_json_body(self) -> None:
        spec = normalize_verification_spec_dict(
            {
                "actor": "subscriber",
                "nonce_harvest": {
                    "page_path": "/wp-admin/profile.php",
                    "extract_regex": r'"nonce":"([a-f0-9]+)"',
                    "inject_into": "json_body",
                    "param_name": "_wpnonce",
                },
                "probe_request": {"method": "POST", "path": "/wp-json/demo/v1/x", "json_body": {"k": "v"}},
                "assertions": {"expected_mutated_options": ["demo_opt"]},
            },
            hypothesis_id="H-JSON-NH",
            plugin_slug="demo",
            violated_invariant="unauthorized_state_mutation",
        )
        self.assertEqual(spec.nonce_harvest["inject_into"], "json")

        captured: dict = {}

        class _CaptureClient:
            def send_probe(self, **kwargs):
                captured.update(kwargs)
                return HttpProbeResponse("t", "subscriber", "POST", "http://127.0.0.1:8088/x", 200, 1, {}, {}, "ok", "aa")

        oracle = DeterministicOracle(SimpleNamespace(config=LabConfig()), client=_CaptureClient())  # type: ignore[arg-type]
        oracle._dispatch_request_dict("subscriber", spec.probe_request, harvested_nonce="abc123", nonce_cfg=spec.nonce_harvest)
        self.assertEqual(captured["json_body"].get("_wpnonce"), "abc123")
        self.assertIsNone(captured["form"])

    def test_file_read_rejects_error_status_and_self_echo(self) -> None:
        empty_state = {"users": {}, "options": {"watched": {}, "digests": {}}, "posts": {}, "files": {"uploads": {}, "wp_content_exec": {}}}
        diff = compute_state_diff(empty_state, empty_state)
        trace = RequestTrace.from_dict({"trace_id": "t1", "capability_checks": []})
        spec = VerificationSpec(
            hypothesis_id="H-LFI",
            plugin_slug="demo",
            invariant_class="arbitrary_file_operation",
            actor="unauthenticated",
            probe_request={"method": "GET", "path": "/x", "query": {"f": "SF_LFI_CANARY_8E3D_TEST_FILE"}},
            assertions={"file_read_markers": ["SF_LFI_CANARY_8E3D_TEST_FILE"]},
        )
        r_echo = HttpProbeResponse("t1", "unauthenticated", "GET", "http://127.0.0.1:8088/x", 200, 1, {}, {}, "SF_LFI_CANARY_8E3D_TEST_FILE", "aa")
        violated, _, _ = DeterministicOracle.evaluate_single_cycle(spec, r_echo, trace, diff)
        self.assertFalse(violated)

        spec_clean = VerificationSpec(
            hypothesis_id="H-LFI-2",
            plugin_slug="demo",
            invariant_class="arbitrary_file_operation",
            actor="unauthenticated",
            probe_request={"method": "GET", "path": "/x", "query": {"f": "wp-content/sf-runtime/sf_lfi_canary.txt"}},
            assertions={"file_read_markers": ["SF_LFI_CANARY_8E3D_TEST_FILE"]},
        )
        r_404 = HttpProbeResponse("t1", "unauthenticated", "GET", "http://127.0.0.1:8088/x", 404, 1, {}, {}, "SF_LFI_CANARY_8E3D_TEST_FILE", "aa")
        violated404, _, _ = DeterministicOracle.evaluate_single_cycle(spec_clean, r_404, trace, diff)
        self.assertFalse(violated404)

    def test_authorization_bypass_ignores_html_200_permission_denied_text(self) -> None:
        empty_state = {"users": {}, "options": {"watched": {}, "digests": {}}, "posts": {}, "files": {"uploads": {}, "wp_content_exec": {}}}
        diff = compute_state_diff(empty_state, empty_state)
        trace = RequestTrace.from_dict({"trace_id": "t1", "capability_checks": []})
        spec = VerificationSpec(
            hypothesis_id="H-AZ-TXT",
            plugin_slug="demo",
            invariant_class="authorization_bypass",
            actor="subscriber",
            probe_request={"method": "GET", "path": "/wp-admin/admin.php?page=demo"},
            assertions={"required_capability": "manage_options"},
        )
        r_denied = HttpProbeResponse("t1", "subscriber", "GET", "http://127.0.0.1:8088/x", 200, 1, {}, {}, "<p>Sorry, you are not allowed to access this page.</p>", "aa")
        violated, _, _ = DeterministicOracle.evaluate_single_cycle(spec, r_denied, trace, diff)
        self.assertFalse(violated)

    def test_counterfactual_control_rejects_non_mutation_exposure_when_control_also_leaks(self) -> None:
        empty_state = {"users": {}, "options": {"watched": {}, "digests": {}}, "posts": {}, "custom_tables": {}, "files": {"uploads": {}, "wp_content_exec": {}}}

        class _StubLab:
            def __init__(self) -> None:
                self.config = LabConfig()

            def reset(self, _snap: str) -> None:
                return None

            def capture_state(self):
                return empty_state

        class _LeakClient:
            def invalidate_sessions(self) -> None:
                return None

            def ensure_authenticated(self, _actor: str) -> None:
                return None

            def send_probe(self, **kwargs):
                return HttpProbeResponse(
                    "tr_leak",
                    kwargs["actor"],
                    "GET",
                    "http://127.0.0.1:8088/leak",
                    200,
                    1,
                    {},
                    {"Content-Type": "text/plain"},
                    "CONFIDENTIAL_MARKER_ADMIN_ONLY_9F4A",
                    "aa",
                )

        class _StubTel:
            def read_trace(self, _tid: str):
                return RequestTrace.from_dict({"trace_id": _tid, "capability_checks": []})

        spec = VerificationSpec(
            hypothesis_id="H-CF-LEAK",
            plugin_slug="demo",
            invariant_class="unauthorized_data_exposure",
            actor="subscriber",
            probe_request={"method": "GET", "path": "/leak"},
            counterfactual_control={"actor": "unauthenticated", "request": {"method": "GET", "path": "/leak"}, "expect_blocked": True},
            assertions={"forbidden_data_markers": ["CONFIDENTIAL_MARKER_ADMIN_ONLY_9F4A"]},
        )
        oracle = DeterministicOracle(_StubLab(), client=_LeakClient(), telemetry=_StubTel())  # type: ignore[arg-type]
        with tempfile.TemporaryDirectory() as td:
            res = oracle.verify(spec, evidence_root=Path(td))
            self.assertFalse(res.passed)
            self.assertEqual(res.verdict, "BENIGN_INTENDED_BEHAVIOR")

    def test_workflow_variant_probe_rejects_full_credential_header_set(self) -> None:
        with self.assertRaises(ValueError):
            VerificationSpec(
                hypothesis_id="H-WHDR",
                plugin_slug="demo",
                invariant_class="authorization_bypass",
                actor="unauthenticated",
                probe_request={"method": "GET", "path": "/a"},
                workflow_variants=[
                    {
                        "name": "v1",
                        "setup_requests": [{"actor": "subscriber", "path": "/s1"}],
                        "probe_request": {"method": "GET", "path": "/a", "headers": {"X-API-Key": "secret"}},
                    },
                    {
                        "name": "v2",
                        "setup_requests": [{"actor": "subscriber", "path": "/s2"}],
                        "probe_request": {"method": "GET", "path": "/a"},
                    },
                ],
                assertions={"required_capability": "manage_options"},
            )

    def test_admin_equivalent_caps_exclude_editor_caps(self) -> None:
        for non_admin in ("edit_others_posts", "moderate_comments", "list_users", "export", "import"):
            self.assertNotIn(non_admin, ADMIN_EQUIVALENT_CAPS)
        for admin_cap in ("manage_options", "install_plugins", "promote_users", "edit_users"):
            self.assertIn(admin_cap, ADMIN_EQUIVALENT_CAPS)


if __name__ == "__main__":
    unittest.main()
