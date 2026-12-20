"""Regression & architecture tests for Wordfence Eligibility Gate, CVSS fixes, noise filtering, & PR:H pruning."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sf.errors import InvariantViolationError
from sf.intake.wp_org import classify_bounty_viability, detect_plugin_version_from_source
from sf.oracle.client import HttpProbeResponse
from sf.oracle.evaluator import DeterministicOracle, OracleResult, PROBE_ACTORS, VerificationSpec
from sf.oracle.telemetry import RequestTrace, StateDiff
from sf.orchestrator.prompts import SpecValidationError, normalize_verification_spec_dict
from sf.report.cvss import derive_cvss31_for_finding
from sf.report.dossier import WordfenceDossierGenerator
from sf.scope.wordfence_eligibility import WordfenceEligibilityGate, is_cosmetic_notice_option, is_noise_option
from sf.store.ledger import STATUS_CONFIRMED, STATUS_OUT_OF_SCOPE, STATUS_PENDING, EngagementStore, LLMCallRecord
from sf.wp_slicer.analyzer import StaticSliceAnalyzer
from sf.wp_slicer.deep_surface import (
    correlate_hook_trust_boundaries,
    extract_js_surface_contracts,
    extract_telemetry_blocking_excerpts,
    rank_files_by_risk,
)
from sf.lab.config import LabConfig
from sf.orchestrator.deep_research import DeepResearchConfig, DeepResearchEngine
from sf.orchestrator.omp_bridge import LLMResponse, OMPHeadlessBridge


class WordfenceOverhaulRegressionTests(unittest.TestCase):
    def test_cvss_exact_option_matching_blocks_template_substring_inflation(self) -> None:
        # Prior bug: "template" matched substring in "acui_enable_email_templates" -> inflated 2.7 to 7.2
        editor_toggle = {
            "violated_invariant": "unauthorized_state_mutation",
            "verification_spec": {"actor": "editor", "assertions": {"expected_mutated_options": ["acui_enable_email_templates"]}},
            "oracle": {"detail": {"signals": ["option_mutated:acui_enable_email_templates"]}},
        }
        res_toggle = derive_cvss31_for_finding(editor_toggle)
        self.assertEqual(res_toggle.base_score, 2.7)
        self.assertEqual(res_toggle.rating, "Low")

        # Exact site takeover option "template" MUST still score 9.8 Critical when unauthenticated
        unauth_theme_takeover = {
            "violated_invariant": "unauthorized_state_mutation",
            "verification_spec": {"actor": "unauthenticated", "assertions": {"expected_mutated_options": ["template"]}},
            "oracle": {"detail": {"signals": ["option_mutated:template"]}},
        }
        res_takeover = derive_cvss31_for_finding(unauth_theme_takeover)
        self.assertEqual(res_takeover.base_score, 9.8)
        self.assertEqual(res_takeover.rating, "Critical")

    def test_probe_actors_excludes_editor_and_create_users_and_strict_assertions_blocks_empty(self) -> None:
        self.assertNotIn("editor", PROBE_ACTORS)
        self.assertNotIn("create_users", PROBE_ACTORS)

        for bad_actor in ("editor", "create_users", "administrator"):
            with self.assertRaises(ValueError):
                VerificationSpec.from_dict(
                    {
                        "hypothesis_id": f"H-BAD-{bad_actor}",
                        "plugin_slug": "demo-plugin",
                        "invariant_class": "unauthorized_state_mutation",
                        "actor": bad_actor,
                        "probe_request": {"method": "POST", "path": "/wp-admin/admin-ajax.php"},
                    }
                )

        # Strict assertion enforcement blocks vacuous {} on unauthorized_state_mutation
        with self.assertRaises(SpecValidationError):
            normalize_verification_spec_dict(
                {
                    "actor": "subscriber",
                    "probe_request": {"method": "POST", "path": "/wp-admin/admin-ajax.php", "form": {"action": "x"}},
                    "assertions": {},
                },
                hypothesis_id="H-VACUOUS",
                plugin_slug="demo-plugin",
                violated_invariant="unauthorized_state_mutation",
                strict_assertions=True,
            )

        # "customer" alias maps cleanly to "subscriber"
        cust_spec = normalize_verification_spec_dict(
            {
                "actor": "customer",
                "probe_request": {"method": "POST", "path": "/wp-admin/admin-ajax.php", "form": {"action": "x"}},
                "assertions": {"expected_mutated_options": ["sf_canary_option"]},
            },
            hypothesis_id="H-CUST",
            plugin_slug="demo-plugin",
            violated_invariant="unauthorized_state_mutation",
            strict_assertions=True,
        )
        self.assertEqual(cust_spec.actor, "subscriber")

    def test_oracle_ignores_timestamp_and_transient_noise_on_control(self) -> None:
        self.assertTrue(is_noise_option("pmpro_addons_timestamp"))
        self.assertTrue(is_noise_option("acui_last_import_log"))
        self.assertTrue(is_noise_option("_transient_timeout_x"))
        self.assertFalse(is_noise_option("sf_canary_option"))
        self.assertTrue(is_cosmetic_notice_option("my_dismiss_notice"))

        spec = VerificationSpec.from_dict(
            {
                "hypothesis_id": "H-CTRL-NOISE",
                "plugin_slug": "import-users-from-csv-with-meta",
                "invariant_class": "unauthorized_state_mutation",
                "actor": "subscriber",
                "probe_request": {"method": "POST", "path": "/wp-admin/admin-ajax.php"},
                "assertions": {},
            }
        )
        resp = HttpProbeResponse(
            actor="subscriber",
            method="POST",
            url="http://127.0.0.1:8088/wp-admin/admin-ajax.php",
            status_code=200,
            request_headers_redacted={},
            response_headers_redacted={},
            body_text="ok",
            body_sha256="a" * 64,
            elapsed_ms=5,
            trace_id="t1",
        )
        trace = RequestTrace(
            trace_id="t1",
            elapsed_ms=5,
            http_method="POST",
            http_uri="/wp-admin/admin-ajax.php",
            http_status=200,
            actor_init={"id": 5, "login": "sf_sub", "roles": ["subscriber"]},
            actor_shutdown={"id": 5, "login": "sf_sub", "roles": ["subscriber"]},
            route={},
            capability_checks=[],
            nonce_checks=[],
            sql_queries=[],
            db_last_error="",
            mutations=[],
            auth_events=[],
            php_errors=[],
            fatal_error=None,
            raw={},
        )
        diff = StateDiff(
            users_added=[],
            users_deleted=[],
            user_privilege_changes=[],
            options_added={"acui_history": "[]", "_transient_abc": "1"},
            options_modified={"pmpro_addons_timestamp": {"before_preview": "1", "after_preview": "2"}},
            options_deleted=[],
            watched_options_changed={},
            posts_added=[],
            posts_modified=[],
            posts_deleted=[],
            uploads_added=[],
            uploads_modified=[],
            uploads_deleted=[],
            exec_files_added=[],
            exec_files_modified=[],
            exec_files_deleted=[],
            custom_tables_mutated=[],
        )
        violated, sig, signals = DeterministicOracle.evaluate_single_cycle(spec, resp, trace, diff)
        self.assertFalse(violated)
        self.assertEqual(sig, "SAFE")
        self.assertEqual(signals, [])

    def test_wordfence_eligibility_gate_blocks_out_of_scope_and_accepts_real_bounties(self) -> None:
        # 1. Editor / create_users -> OUT_OF_SCOPE_PR_H
        for bad_actor in ("editor", "create_users", "administrator"):
            res = WordfenceEligibilityGate.evaluate(
                {
                    "violated_invariant": "unauthorized_state_mutation",
                    "verification_spec": {"actor": bad_actor, "assertions": {"expected_mutated_options": ["some_opt"]}},
                    "oracle": {"passed": True, "detail": {"signals": ["option_mutated:some_opt"]}},
                }
            )
            self.assertFalse(res.eligible)
            self.assertEqual(res.rejection_code, "OUT_OF_SCOPE_PR_H")

        # 2. Contributor XSS / routine option without >=50k install stored context -> OUT_OF_SCOPE_MID_PRIV_LOW_IMPACT
        res_contrib_xss = WordfenceEligibilityGate.evaluate(
            {
                "violated_invariant": "unescaped_output_reflection",
                "verification_spec": {
                    "actor": "contributor",
                    "assertions": {"html_reflection_canary": "sf_canary_\"'><7f3a"},
                },
                "oracle": {"passed": True, "detail": {"signals": ["unescaped_html_canary_reflected"]}},
            }
        )
        self.assertFalse(res_contrib_xss.eligible)
        self.assertEqual(res_contrib_xss.rejection_code, "OUT_OF_SCOPE_MID_PRIV_LOW_IMPACT")

        # 2b. Contributor Stored XSS (readback_request) IS eligible on >=50,000 Standard Paid Tier plugins
        res_contrib_stored_50k = WordfenceEligibilityGate.evaluate(
            {
                "violated_invariant": "unescaped_output_reflection",
                "verification_spec": {
                    "actor": "contributor",
                    "readback_request": {"actor": "unauthenticated", "method": "GET", "path": "/?p=1"},
                    "assertions": {"html_reflection_canary": "sf_canary_\"'><7f3a"},
                },
                "oracle": {"passed": True, "detail": {"signals": ["unescaped_html_canary_reflected"]}},
            },
            cvss_base_score=5.4,
            active_installs=60_000,
        )
        self.assertTrue(res_contrib_stored_50k.eligible)
        self.assertEqual(res_contrib_stored_50k.eligibility_tier, "TIER2_CONDITIONAL")

        # 2c. Same Contributor Stored XSS on <50,000 plugins remains OUT_OF_SCOPE_MID_PRIV_LOW_IMPACT
        res_contrib_stored_small = WordfenceEligibilityGate.evaluate(
            {
                "violated_invariant": "unescaped_output_reflection",
                "verification_spec": {
                    "actor": "contributor",
                    "readback_request": {"actor": "unauthenticated", "method": "GET", "path": "/?p=1"},
                    "assertions": {"html_reflection_canary": "sf_canary_\"'><7f3a"},
                },
                "oracle": {"passed": True, "detail": {"signals": ["unescaped_html_canary_reflected"]}},
            },
            cvss_base_score=5.4,
            active_installs=10_000,
        )
        self.assertFalse(res_contrib_stored_small.eligible)
        self.assertEqual(res_contrib_stored_small.rejection_code, "OUT_OF_SCOPE_MID_PRIV_LOW_IMPACT")

        # 2d. Evaluator detects entity-encoded JS event handler breakout without false-triggering on esc_html body text
        ev_spec = VerificationSpec(
            hypothesis_id="H-EV-ENTITY",
            plugin_slug="dummy-plugin",
            invariant_class="unescaped_output_reflection",
            actor="contributor",
            probe_request={"method": "POST", "path": "/wp-admin/admin-ajax.php"},
            assertions={"html_reflection_canary": "sf_canary_\"'><7f3a"},
        )
        safe_trace = RequestTrace(
            trace_id="t_ev1",
            elapsed_ms=2,
            http_method="GET",
            http_uri="/",
            http_status=200,
            actor_init={"id": 0, "login": "", "roles": []},
            actor_shutdown={"id": 0, "login": "", "roles": []},
            route={},
            capability_checks=[],
            nonce_checks=[],
            sql_queries=[],
            db_last_error="",
            mutations=[],
            auth_events=[],
            php_errors=[],
            fatal_error=None,
            raw={},
        )
        empty_diff = StateDiff(
            users_added=[],
            users_deleted=[],
            user_privilege_changes=[],
            options_added={},
            options_modified={},
            options_deleted=[],
            watched_options_changed={},
            posts_added=[],
            posts_modified=[],
            posts_deleted=[],
            uploads_added=[],
            uploads_modified=[],
            uploads_deleted=[],
            exec_files_added=[],
            exec_files_modified=[],
            exec_files_deleted=[],
            custom_tables_mutated=[],
        )
        safe_body_resp = HttpProbeResponse(
            actor="unauthenticated",
            method="GET",
            url="http://127.0.0.1:8088/",
            status_code=200,
            request_headers_redacted={},
            response_headers_redacted={"content-type": "text/html"},
            body_text="<html><div>sf_canary_&quot;&#039;&gt;&lt;7f3a</div></html>",
            body_sha256="0" * 64,
            elapsed_ms=1,
            trace_id="t_ev1",
        )
        viol_safe, _, _ = DeterministicOracle.evaluate_single_cycle(ev_spec, safe_body_resp, safe_trace, empty_diff)
        self.assertFalse(viol_safe)

        onclick_resp = HttpProbeResponse(
            actor="unauthenticated",
            method="GET",
            url="http://127.0.0.1:8088/",
            status_code=200,
            request_headers_redacted={},
            response_headers_redacted={"content-type": "text/html"},
            body_text='<html><button onClick="window.open(\'http://sf_canary_&quot;&#039;><7f3a\')">go</button></html>',
            body_sha256="1" * 64,
            elapsed_ms=1,
            trace_id="t_ev2",
        )
        viol_onclick, _, sig_onclick = DeterministicOracle.evaluate_single_cycle(ev_spec, onclick_resp, safe_trace, empty_diff)
        self.assertTrue(viol_onclick)
        self.assertIn("event_handler_entity_breakout", sig_onclick)

        # 3. Cosmetic notice CSRF -> COSMETIC_CSRF
        res_cosmetic_csrf = WordfenceEligibilityGate.evaluate(
            {
                "violated_invariant": "csrf_state_mutation",
                "verification_spec": {
                    "actor": "unauthenticated",
                    "probe_request": {"form": {"action": "my_dismiss_notice"}},
                    "assertions": {"expected_mutated_options": ["my_dismiss_notice"]},
                },
                "oracle": {"passed": True, "detail": {"signals": ["state_mutated_without_valid_nonce:abc", "option_modified:my_dismiss_notice"]}},
            }
        )
        self.assertFalse(res_cosmetic_csrf.eligible)
        self.assertEqual(res_cosmetic_csrf.rejection_code, "COSMETIC_CSRF")

        # 4. Subscriber SQLi on >= 500 install plugin -> TIER1_WORDFENCE_BOUNTY
        res_sub_sqli = WordfenceEligibilityGate.evaluate(
            {
                "violated_invariant": "sql_structure_anomaly",
                "verification_spec": {"actor": "subscriber", "assertions": {"canary_tokens": ["1'SF_SQL_CANARY"]}},
                "oracle": {"passed": True, "detail": {"signals": ["unescaped_single_quote_in_sql@ajax.php:22"]}},
            },
            cvss_base_score=6.5,
            active_installs=2500,
        )
        self.assertTrue(res_sub_sqli.eligible)
        self.assertEqual(res_sub_sqli.eligibility_tier, "TIER1_WORDFENCE_BOUNTY")

        # 5. Below 500 installs with Medium 5.3 -> BELOW_INSTALL_THRESHOLD
        res_small = WordfenceEligibilityGate.evaluate(
            {
                "violated_invariant": "unauthorized_state_mutation",
                "verification_spec": {"actor": "unauthenticated", "assertions": {"expected_mutated_options": ["foo_setting"]}},
                "oracle": {"passed": True, "detail": {"signals": ["option_mutated:foo_setting"]}},
            },
            cvss_base_score=5.3,
            active_installs=200,
        )
        self.assertFalse(res_small.eligible)
        self.assertEqual(res_small.rejection_code, "BELOW_INSTALL_THRESHOLD")

    def test_ledger_migrates_legacy_check_and_blocks_out_of_scope_promotion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = Path(tmp) / "legacy-eng"
            eng.mkdir()
            db_path = eng / "ledger.sqlite3"

            # Create legacy DB schema WITHOUT 'OUT_OF_SCOPE' in CHECK constraint
            conn = sqlite3.connect(str(db_path))
            conn.executescript(
                """
                CREATE TABLE runs (
                    run_id TEXT PRIMARY KEY, plugin_slug TEXT NOT NULL, plugin_version TEXT NOT NULL,
                    mode TEXT NOT NULL, require_independent_skeptic INTEGER NOT NULL DEFAULT 1,
                    distinct_models_configured INTEGER NOT NULL DEFAULT 1, config_json TEXT NOT NULL,
                    started_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL,
                    entrypoints_total INTEGER NOT NULL DEFAULT 0, slices_candidate INTEGER NOT NULL DEFAULT 0,
                    static_reduction_pct REAL NOT NULL DEFAULT 0.0, slices_processed INTEGER NOT NULL DEFAULT 0,
                    llm_calls_made INTEGER NOT NULL DEFAULT 0, tokens_used INTEGER NOT NULL DEFAULT 0,
                    confirmed_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE processed_slices (
                    run_id TEXT NOT NULL, slice_id TEXT NOT NULL, outcome TEXT NOT NULL, updated_at TEXT NOT NULL,
                    PRIMARY KEY (run_id, slice_id)
                );
                CREATE TABLE llm_calls (
                    call_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, slice_id TEXT, hypothesis_id TEXT,
                    agent_role TEXT NOT NULL, model_selector TEXT NOT NULL, gateway TEXT NOT NULL,
                    prompt_sha256 TEXT NOT NULL, response_sha256 TEXT NOT NULL,
                    input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0,
                    total_tokens INTEGER NOT NULL DEFAULT 0, latency_ms INTEGER NOT NULL DEFAULT 0,
                    cached INTEGER NOT NULL DEFAULT 0, decision TEXT NOT NULL, error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE hypotheses (
                    hypothesis_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, slice_id TEXT NOT NULL,
                    plugin_slug TEXT NOT NULL, plugin_version TEXT NOT NULL, track TEXT NOT NULL,
                    severity_tier TEXT NOT NULL, priority_score REAL NOT NULL, title TEXT NOT NULL,
                    violated_invariant TEXT NOT NULL, root_cause_summary TEXT NOT NULL,
                    entrypoint_json TEXT NOT NULL, call_chain_json TEXT NOT NULL,
                    verification_spec_json TEXT, analyst_call_id TEXT NOT NULL, analyst_model TEXT NOT NULL,
                    skeptic_call_id TEXT, skeptic_model TEXT, independent_skeptic INTEGER NOT NULL DEFAULT 0,
                    skeptic_decision TEXT, skeptic_reasons_json TEXT NOT NULL DEFAULT '[]',
                    is_known_duplicate INTEGER NOT NULL DEFAULT 0, duplicate_advisories_json TEXT NOT NULL DEFAULT '[]',
                    attempts INTEGER NOT NULL DEFAULT 0, oracle_passed INTEGER NOT NULL DEFAULT 0,
                    oracle_verdict TEXT, replay_count INTEGER NOT NULL DEFAULT 0,
                    replay_consistent INTEGER NOT NULL DEFAULT 0, manifest_sha256 TEXT NOT NULL DEFAULT '',
                    evidence_dir TEXT NOT NULL DEFAULT '', oracle_result_json TEXT,
                    status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    CHECK (status IN ('PENDING', 'SKEPTIC_REJECTED', 'DUPLICATE_SKIPPED', 'SPEC_INVALID', 'VERIFYING', 'CONFIRMED_FINDING', 'SAFE_OR_BLOCKED', 'INCONSISTENT_REPLAY', 'ERROR'))
                );
                """
            )
            conn.close()

            store = EngagementStore(eng)
            rid = store.start_run(plugin_slug="demo-plugin", plugin_version="1.0.0", require_independent_skeptic=False)
            c = store.record_llm_call(
                LLMCallRecord(
                    call_id="c1",
                    run_id=rid,
                    slice_id="S1",
                    hypothesis_id=None,
                    agent_role="analyst",
                    model_selector="m1",
                    gateway="g1",
                    prompt_sha256="a" * 64,
                    response_sha256="b" * 64,
                    input_tokens=1,
                    output_tokens=1,
                    total_tokens=2,
                    latency_ms=1,
                    cached=False,
                    decision="PROPOSE_HYPOTHESIS",
                )
            )
            # Hypothesis with vacuous/cosmetic option mutation -> MUST fail promote_confirmed and become OUT_OF_SCOPE
            store.create_hypothesis(
                hypothesis_id="H-NOISE-01",
                run_id=rid,
                slice_id="S1",
                plugin_slug="demo-plugin",
                plugin_version="1.0.0",
                track="unauthorized_state_mutation",
                severity_tier="MEDIUM",
                priority_score=50.0,
                title="Cosmetic Notice Toggle",
                violated_invariant="unauthorized_state_mutation",
                root_cause_summary="dismiss notice",
                entrypoint={"kind": "wp_ajax", "hook_or_route": "wp_ajax_dismiss"},
                call_chain=["dismiss"],
                verification_spec={"actor": "subscriber", "assertions": {"expected_mutated_options": ["demo_dismiss_notice"]}},
                analyst_call_id=c.call_id,
                analyst_model="m1",
                initial_status=STATUS_PENDING,
            )

            hdir = store.evidence_dir / "H-NOISE-01"
            hdir.mkdir(parents=True, exist_ok=True)
            refs = []
            for role, fname in (("verification_spec", "verification_spec.json"), ("replay_01", "replay_01.json"), ("replay_02", "replay_02.json")):
                raw = json.dumps({"ok": True}).encode("utf-8")
                (hdir / fname).write_bytes(raw)
                refs.append({"role": role, "file": fname, "sha256": hashlib.sha256(raw).hexdigest()})
            m_bytes = json.dumps({"artifacts": refs}).encode("utf-8")
            (hdir / "manifest.json").write_bytes(m_bytes)
            m_sha = hashlib.sha256(m_bytes).hexdigest()

            ores = OracleResult(
                hypothesis_id="H-NOISE-01",
                plugin_slug="demo-plugin",
                invariant_class="unauthorized_state_mutation",
                actor="subscriber",
                passed=True,
                verdict="CONFIRMED_VIOLATION",
                replay_count=2,
                replay_consistent=True,
                violation_signatures=["sig1", "sig1"],
                signals=["option_mutated:demo_dismiss_notice"],
                evidence_dir=str(hdir),
                manifest_sha256=m_sha,
                evidence_refs=refs,
            )
            with self.assertRaises(InvariantViolationError):
                store.promote_confirmed("H-NOISE-01", ores)
            hyp_after = store.get_hypothesis("H-NOISE-01")
            self.assertEqual(hyp_after["status"], STATUS_OUT_OF_SCOPE)

            dos = WordfenceDossierGenerator().write_dossier(hyp_after, store.reports_dir)
            self.assertEqual(dos.report_status, "DRAFT_BLOCKED")
            self.assertNotEqual(hyp_after["status"], STATUS_CONFIRMED)

    def test_slicer_prunes_editor_and_wp_org_recovers_version_and_viability(self) -> None:
        ast_inv = {
            "php_files_scanned": 2,
            "php_files_parsed": 2,
            "parse_error_count": 0,
            "symbols": {
                "EditorHandler": {
                    "file": "email.php",
                    "start_line": 10,
                    "end_line": 20,
                    "code": "function EditorHandler(){ check_ajax_referer('n'); if(!current_user_can('edit_others_posts')) wp_die(); update_option('k','v'); }",
                    "sources": [{"kind": "post"}],
                    "guards": [
                        {"kind": "nonce", "enforced": True, "line": 11},
                        {"kind": "capability", "capability": "edit_others_posts", "is_strong": False, "is_pr_high": True, "enforced": True, "line": 12},
                    ],
                    "sinks": [{"track": "auth_priv_esc", "sink": "update_option"}],
                    "calls": [],
                    "flags": [],
                },
                "UnauthSql": {
                    "file": "api.php",
                    "start_line": 10,
                    "end_line": 20,
                    "code": "function UnauthSql(){ global $wpdb; $wpdb->query('SELECT * FROM t WHERE id=' . $_GET['id']); }",
                    "sources": [{"kind": "get"}],
                    "guards": [],
                    "sinks": [{"track": "sqli", "is_prepared": False, "direct_input": True}],
                    "calls": [],
                    "flags": ["RAW_WPDB_QUERY"],
                },
            },
            "entrypoints": [
                {"kind": "wp_ajax", "hook_or_route": "wp_ajax_editor_opt", "callback": "EditorHandler", "default_auth": "authenticated"},
                {"kind": "wp_ajax_nopriv", "hook_or_route": "wp_ajax_nopriv_bad_sql", "callback": "UnauthSql", "default_auth": "unauthenticated"},
            ],
        }
        rep = StaticSliceAnalyzer().analyze_inventory(ast_inv, plugin_slug="demo")
        self.assertEqual(rep.safe_pruned_count, 1)
        self.assertEqual(len(rep.slices), 1)
        self.assertEqual(rep.slices[0].entrypoint["callback"], "UnauthSql")

        with tempfile.TemporaryDirectory() as tmp:
            pdir = Path(tmp)
            (pdir / "demo.php").write_text("<?php\n/**\n * Plugin Name: Demo\n * Version: 3.3.3\n */\n", encoding="utf-8")
            self.assertEqual(detect_plugin_version_from_source(pdir), "3.3.3")

        v_sweet = classify_bounty_viability(12_000, known_advisories_count=1)
        self.assertEqual(v_sweet["recommendation"], "PRIME_SWEET_SPOT")
        v_saturated = classify_bounty_viability(30_000, known_advisories_count=35)
        self.assertEqual(v_saturated["recommendation"], "HIGH_COMPETITION_OVER_AUDITED")

    def test_deep_surface_js_contracts_hook_graph_and_telemetry_excerpts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = Path(tmp) / "plugin"
            pdir.mkdir()
            (pdir / "assets").mkdir()
            (pdir / "assets" / "app.js").write_text(
                "jQuery.post(ajaxurl, { action: 'my_secret_save', security: obj.nonce, value: '1' });\n"
                "wp.apiFetch({ path: '/wp-json/demo/v1/settings' });\n",
                encoding="utf-8",
            )
            (pdir / "main.php").write_text(
                "\n".join(f"// line {i}" for i in range(1, 25))
                + "\nif ( ! current_user_can( 'edit_posts' ) ) { wp_die('nope'); }\n",
                encoding="utf-8",
            )

            js_c = extract_js_surface_contracts(pdir)
            self.assertEqual(len(js_c), 1)
            self.assertIn("my_secret_save", js_c[0]["ajax_actions"])
            self.assertIn("/wp-json/demo/v1/settings", js_c[0]["rest_routes"])
            self.assertIn("security", js_c[0]["nonce_param_hints"])

            hook_bounds = correlate_hook_trust_boundaries(
                {
                    "hook_graph": {
                        "demo_after_save": {
                            "kind": "action",
                            "emitters": [{"hook": "demo_after_save", "kind": "action", "emitter": "save_row", "file": "save.php", "line": 44}],
                            "listeners": [{"hook": "demo_after_save", "kind": "action", "callback": "addon_promote", "file": "addon.php", "line": 12}],
                        }
                    },
                    "symbols": {
                        "save_row": {"guards": [{"kind": "capability", "capability": "read", "enforced": True}], "sinks": []},
                        "addon_promote": {"guards": [], "sinks": [{"track": "auth_priv_esc", "sink": "update_option", "line": 15}]},
                    },
                }
            )
            self.assertEqual(len(hook_bounds), 1)
            self.assertEqual(hook_bounds[0]["hook"], "demo_after_save")
            self.assertEqual(hook_bounds[0]["listener_capabilities"], [])

            excerpts = extract_telemetry_blocking_excerpts(
                pdir,
                "plugin",
                {"capability_checks": [{"cap": "edit_posts", "granted": False, "where": "wp-content/plugins/plugin/main.php:25"}]},
            )
            self.assertEqual(len(excerpts), 1)
            self.assertIn("current_user_can", excerpts[0]["snippet"])

            ranked = rank_files_by_risk(
                [{"file": "readme.php", "ext": ".php", "lines": 10}, {"file": "assets/app.js", "ext": ".js", "lines": 5}],
                None,
                js_c,
            )
            self.assertEqual(ranked[0]["file"], "assets/app.js")

    def test_deep_research_coverage_gate_holds_early_exit_and_bridge_fallback(self) -> None:
        bridge = OMPHeadlessBridge(Path(tempfile.gettempdir()) / "sf_test_bridge", fallback_models=("gw2/mimo", "gw3/sonnet"))
        self.assertEqual(bridge._model_candidates("gw1/ds"), ["gw1/ds", "gw2/mimo", "gw3/sonnet"])
        self.assertTrue(bridge._is_transient_gateway_failure("HTTP 429 rate limit exceeded", 1))
        self.assertTrue(bridge._is_transient_gateway_failure("timeout", 124))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = LabConfig(repo_root=root)
            cfg.ensure_directories()
            pdir = root / "multi-wp"
            pdir.mkdir()
            for fname in ("a.php", "b.php", "c.php", "d.php"):
                (pdir / fname).write_text("<?php\nfunction fn_" + fname[0] + "() { update_option('k','v'); }\n", encoding="utf-8")

            class _GreedyExitTransport:
                def __init__(self, sdir: Path) -> None:
                    self.sdir = sdir
                    self.calls = 0

                def ask_agentic(self, **kwargs: Any) -> LLMResponse:
                    self.calls += 1
                    sess = self.sdir / "s.jsonl"
                    sess.parent.mkdir(parents=True, exist_ok=True)
                    sess.write_text('{"type":"session","id":"s"}\n', encoding="utf-8")
                    # Always prematurely claim COMPLETE + EXHAUSTED while reading 1 file at a time
                    target_file = ("a.php", "b.php", "c.php", "d.php")[min(self.calls - 1, 3)]
                    payload = {
                        "track": "adversarial_deep_recheck",
                        "track_status": "COMPLETE",
                        "analysis_summary": f"Read {target_file}",
                        "files_examined": [target_file],
                        "dismissed_safely": [],
                        "experiments": [],
                        "next_plan": "EXHAUSTED",
                    }
                    return LLMResponse(
                        call_id=f"c{self.calls}",
                        role="analyst",
                        model="m",
                        gateway="g",
                        parsed_json=payload,
                        raw_text=json.dumps(payload),
                        prompt_sha256="a" * 64,
                        response_sha256="b" * 64,
                        input_tokens=100,
                        output_tokens=50,
                        total_tokens=150,
                        latency_ms=5,
                        tool_calls=({"tool": "read", "args": {"path": target_file}},),
                        session_path=str(sess),
                    )

                def ask_structured(self, **kwargs: Any) -> LLMResponse:
                    raise AssertionError("not used")

            store = EngagementStore.for_project(root, "multi-wp")
            tr = _GreedyExitTransport(store.sessions_dir)
            oracle = DeterministicOracle(type("_StubLab", (), {"config": cfg})())  # type: ignore[arg-type]
            engine = DeepResearchEngine(
                transport=tr,  # type: ignore[arg-type]
                oracle=oracle,
                wp_root_repo=root,
                analyst_model="g/m",
                skeptic_model="g2/s",
                config=DeepResearchConfig(research_depth="deep", max_rounds=8, min_code_coverage_ratio=0.75, live_stream=False),
            )
            out = engine.investigate(
                primary_source=pdir,
                resolved_slug="multi-wp",
                resolved_ver="1.0.0",
                store=store,
                verify_in_lab=False,
                enable_patch_diff=False,
            )
            # Coverage gate MUST have forced >= 3 rounds (>= 75% of 4 files) instead of exiting after Round 1!
            self.assertGreaterEqual(tr.calls, 3)
            self.assertEqual(out["run_status"], "COMPLETED")

    def test_cli_oracle_verify_and_report_never_force_pr_h_or_empty_reports(self) -> None:
        import contextlib
        import io
        from unittest.mock import patch
        from sf.cli import main as sf_cli_main
        from sf.orchestrator.config import SwampFenceConfig
        from sf.orchestrator.launcher import build_omp_cockpit_command

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = LabConfig(repo_root=root)
            cfg.ensure_directories()
            store = EngagementStore.for_project(root, "clean-plugin")
            spec_path = store.evidence_dir / "bad_editor.spec.json"
            spec_path.write_text(
                json.dumps(
                    {
                        "plugin_slug": "clean-plugin",
                        "violated_invariant": "unauthorized_state_mutation",
                        "actor": "editor",
                        "probe_request": {"method": "POST", "path": "/wp-admin/admin-ajax.php", "data": {"action": "dismiss_notice"}},
                        "assertions": {"expected_mutated_options": ["clean_dismiss_notice"]},
                    }
                ),
                encoding="utf-8",
            )

            class _FakeOracle:
                def __init__(self, _lab: Any) -> None:
                    pass

                def verify(self, spec: Any, *, evidence_root: Path) -> OracleResult:
                    return OracleResult(
                        hypothesis_id=spec.hypothesis_id,
                        plugin_slug=spec.plugin_slug,
                        invariant_class=spec.invariant_class,
                        actor=spec.actor,
                        passed=True,
                        verdict="INVARIANT_VIOLATED",
                        replay_count=2,
                        replay_consistent=True,
                        violation_signatures=["option_mutated:clean_dismiss_notice"],
                        signals=["option_mutated:clean_dismiss_notice"],
                        evidence_dir=str(evidence_root),
                        manifest_sha256="a" * 64,
                        evidence_refs=[],
                    )

            err_buf = io.StringIO()
            with (
                patch("sf.cli.LabConfig", return_value=cfg),
                patch("sf.cli.DockerLabManager"),
                patch("sf.cli.DeterministicOracle", _FakeOracle),
                contextlib.redirect_stderr(err_buf),
            ):
                rc_ed = sf_cli_main(["oracle", "verify", str(spec_path), "--evidence-dir", str(store.evidence_dir)])
            self.assertNotEqual(rc_ed, 0)
            self.assertIn("SpecValidationError", err_buf.getvalue())

            contrib_spec = store.evidence_dir / "bad_contrib_notice.spec.json"
            contrib_spec.write_text(
                json.dumps(
                    {
                        "plugin_slug": "clean-plugin",
                        "violated_invariant": "unauthorized_state_mutation",
                        "actor": "contributor",
                        "probe_request": {"method": "POST", "path": "/wp-admin/admin-ajax.php", "data": {"action": "dismiss_notice"}},
                        "assertions": {"expected_mutated_options": ["clean_dismiss_notice"]},
                    }
                ),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with (
                patch("sf.cli.LabConfig", return_value=cfg),
                patch("sf.cli.DockerLabManager"),
                patch("sf.cli.DeterministicOracle", _FakeOracle),
                contextlib.redirect_stdout(buf),
            ):
                rc = sf_cli_main(["oracle", "verify", str(contrib_spec), "--evidence-dir", str(store.evidence_dir)])
            self.assertEqual(rc, 1)
            verify_out = json.loads(buf.getvalue())
            self.assertFalse(verify_out["wordfence_eligibility"]["eligible"])

            buf_rep = io.StringIO()
            with (
                patch("sf.cli.LabConfig", return_value=cfg),
                contextlib.redirect_stdout(buf_rep),
            ):
                rc_rep = sf_cli_main(["report", "generate", "clean-plugin"])
            self.assertEqual(rc_rep, 0)
            rep_out = json.loads(buf_rep.getvalue())
            self.assertEqual(rep_out["count"], 0)
            self.assertEqual(list(store.reports_dir.glob("*.md")), [])

            argv, env, _ = build_omp_cockpit_command(cfg, SwampFenceConfig(active_project="clean-plugin"), project="clean-plugin")
            self.assertIn("clean-plugin", " ".join(argv))
            self.assertEqual(env["SF_PROJECT"], "clean-plugin")

    def test_hunt_targets_file_and_50k_standard_tier_defaults(self) -> None:
        import contextlib
        import io
        from unittest.mock import patch
        from sf.cli import _build_parser, main as sf_cli_main
        from sf.orchestrator.runner import CampaignRunResult

        parser = _build_parser()
        hunt_args = parser.parse_args(["hunt"])
        self.assertEqual(hunt_args.min_installs, 50000)
        self.assertEqual(hunt_args.max_installs, 0)
        self.assertEqual(hunt_args.max_plugins, 10)
        intake_args = parser.parse_args(["intake", "search"])
        self.assertEqual(intake_args.min_installs, 50000)

        queue_file = Path(__file__).resolve().parent.parent / "targets_50k_paid.txt"
        self.assertTrue(queue_file.is_file())
        slugs = [ln.strip() for ln in queue_file.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.strip().startswith("#")]
        self.assertEqual(len(slugs), 10)

        captured: dict[str, Any] = {}

        class _FakeOrch:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

            def run_campaign(self, **kwargs: Any) -> CampaignRunResult:
                captured.update(kwargs)
                return CampaignRunResult(
                    campaign_status="EXHAUSTED_CANDIDATES_NO_HIT",
                    plugins_audited=len(kwargs.get("candidate_targets") or []),
                    total_tokens_spent=0,
                    winning_plugin_slug=None,
                    winning_plugin_version=None,
                    novel_confirmed_findings=[],
                    winning_dossiers=[],
                    plugin_runs=[],
                )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = LabConfig(repo_root=root)
            cfg.ensure_directories()
            buf = io.StringIO()
            with (
                patch("sf.cli.LabConfig", return_value=cfg),
                patch("sf.cli.SwampFenceOrchestrator", _FakeOrch),
                patch("sf.cli.DockerLabManager"),
                contextlib.redirect_stdout(buf),
            ):
                rc = sf_cli_main(["hunt", "--targets-file", str(queue_file), "--continue-after-hit", "--no-verify-lab"])
            self.assertEqual(rc, 0)
            self.assertEqual(captured["candidate_targets"], slugs)
            self.assertEqual(captured["max_plugins"], 10)
            self.assertFalse(captured["stop_on_first_novel_confirmed"])
            self.assertGreaterEqual(captured["max_campaign_tokens"], 25_000_000)

    def test_holiday_slowdown_mode_blocks_xss_author_csrf_and_accepts_high_threat_unauth_sub(self) -> None:
        from sf.scope.wordfence_eligibility import is_holiday_slowdown_window
        from datetime import date

        self.assertTrue(is_holiday_slowdown_window(date(2026, 12, 15)))
        self.assertTrue(is_holiday_slowdown_window(date(2027, 1, 15)))
        self.assertFalse(is_holiday_slowdown_window(date(2027, 1, 16)))

        # Author Stored XSS on 100k plugin -> blocked under Holiday Slow-Down!
        author_xss = {
            "violated_invariant": "unescaped_output_reflection",
            "verification_spec": {
                "actor": "author",
                "assertions": {"html_reflection_canary": "sf_canary"},
                "readback_request": {"actor": "unauthenticated", "method": "GET", "path": "/"},
            },
            "oracle": {"passed": True, "detail": {"signals": ["unescaped_html_canary_reflected"]}},
        }
        r_xss = WordfenceEligibilityGate.evaluate(author_xss, cvss_base_score=6.4, active_installs=100_000, holiday_slowdown=True)
        self.assertFalse(r_xss.eligible)
        self.assertEqual(r_xss.rejection_code, "OUT_OF_SCOPE_HOLIDAY_ACTOR")

        # Subscriber XSS -> blocked under Holiday Slow-Down (XSS class excluded)!
        sub_xss = {
            "violated_invariant": "unescaped_output_reflection",
            "verification_spec": {"actor": "subscriber", "assertions": {"html_reflection_canary": "sf_canary"}},
            "oracle": {"passed": True, "detail": {"signals": ["unescaped_html_canary_reflected"]}},
        }
        r_sxss = WordfenceEligibilityGate.evaluate(sub_xss, cvss_base_score=6.4, active_installs=100_000, holiday_slowdown=True)
        self.assertFalse(r_sxss.eligible)
        self.assertEqual(r_sxss.rejection_code, "OUT_OF_SCOPE_HOLIDAY_CLASS")

        # CSRF is not one of the six accepted classes in the published Holiday Slow-Down notice, and it
        # needs a victim session, so even a takeover-grade CSRF is not directly exploitable by an
        # unauthenticated or Subscriber/Customer attacker during the window.
        csrf_opt = {
            "violated_invariant": "csrf_state_mutation",
            "verification_spec": {"actor": "unauthenticated", "assertions": {"expected_mutated_options": ["users_can_register"]}},
            "oracle": {"passed": True, "detail": {"signals": ["option_mutated:users_can_register"]}},
        }
        r_csrf = WordfenceEligibilityGate.evaluate(csrf_opt, cvss_base_score=8.8, active_installs=5_000, holiday_slowdown=True)
        self.assertFalse(r_csrf.eligible)
        self.assertEqual(r_csrf.rejection_code, "OUT_OF_SCOPE_HOLIDAY_CLASS")

        # ...but a low-impact CSRF (no takeover/file/user impact) stays rejected during the window.
        csrf_ui = {
            "violated_invariant": "csrf_state_mutation",
            "verification_spec": {"actor": "unauthenticated", "assertions": {"expected_mutated_options": ["myplugin_layout_mode"]}},
            "oracle": {"passed": True, "detail": {"signals": ["option_mutated:myplugin_layout_mode"]}},
        }
        r_csrf_ui = WordfenceEligibilityGate.evaluate(csrf_ui, cvss_base_score=4.3, active_installs=5_000, holiday_slowdown=True)
        self.assertFalse(r_csrf_ui.eligible)
        self.assertEqual(r_csrf_ui.rejection_code, "OUT_OF_SCOPE_HOLIDAY_CLASS")

        # Unauthenticated Arbitrary Options Update on 2,000 installs -> ELIGIBLE!
        unauth_opt = {
            "violated_invariant": "unauthorized_state_mutation",
            "verification_spec": {"actor": "unauthenticated", "assertions": {"expected_mutated_options": ["users_can_register"]}},
            "oracle": {"passed": True, "detail": {"signals": ["option_mutated:users_can_register"]}},
        }
        r_ok1 = WordfenceEligibilityGate.evaluate(unauth_opt, cvss_base_score=9.8, active_installs=2_000, holiday_slowdown=True)
        self.assertTrue(r_ok1.eligible)
        self.assertEqual(r_ok1.eligibility_tier, "HOLIDAY_SLOWDOWN_HIGH_THREAT")

        # Subscriber Arbitrary File Deletion on 2,500 installs -> ELIGIBLE!
        sub_file = {
            "violated_invariant": "arbitrary_file_operation",
            "verification_spec": {"actor": "subscriber", "assertions": {"expected_deleted_uploads": ["sf_marker.txt"]}},
            "oracle": {"passed": True, "detail": {"signals": ["upload_deleted:sf_marker.txt"]}},
        }
        r_ok2 = WordfenceEligibilityGate.evaluate(sub_file, cvss_base_score=8.1, active_installs=2_500, holiday_slowdown=True)
        self.assertTrue(r_ok2.eligible)

        # Below 1,000 installs -> blocked!
        r_small = WordfenceEligibilityGate.evaluate(sub_file, cvss_base_score=8.1, active_installs=800, holiday_slowdown=True)
        self.assertFalse(r_small.eligible)
        self.assertEqual(r_small.rejection_code, "BELOW_INSTALL_THRESHOLD")


class TargetDerivedDiscoveryTests(unittest.TestCase):
    """The audit surface must not be defined by a fixed class list or a fixed sink vocabulary."""

    @staticmethod
    def _inventory() -> dict[str, Any]:
        return {
            "php_files_scanned": 3,
            "php_files_parsed": 3,
            "parse_error_count": 0,
            "cron_hooks": {"demo_sync_cron": "wp_schedule_event"},
            "entrypoints": [
                {
                    "kind": "cron_hook",
                    "hook_or_route": "demo_sync_cron",
                    "action_name": "demo_sync_cron",
                    "default_auth": "unauthenticated",
                    "callback": "Sync::run",
                    "reachability": "cron",
                    "registered_file": "sync.php",
                    "registered_line": 12,
                },
                {
                    "kind": "admin_post",
                    "hook_or_route": "admin_post_demo_import",
                    "action_name": "demo_import",
                    "default_auth": "unauthenticated",
                    "callback": None,
                    "resolution": "unresolved_callback",
                    "registered_file": "import.php",
                    "registered_line": 30,
                },
                {
                    "kind": "admin_page",
                    "hook_or_route": "admin.php?page=demo",
                    "action_name": "demo",
                    "default_auth": "authenticated",
                    "callback": "Demo::page",
                    "permission_callback": "read",
                    "registered_file": "menu.php",
                    "registered_line": 8,
                },
                {
                    "kind": "wp_ajax_nopriv",
                    "hook_or_route": "wp_ajax_nopriv_demo_sinkless",
                    "action_name": "demo_sinkless",
                    "default_auth": "unauthenticated",
                    "callback": "Demo::sinkless",
                    "registered_file": "ajax.php",
                    "registered_line": 4,
                },
                {
                    "kind": "wp_ajax",
                    "hook_or_route": "wp_ajax_demo_guarded",
                    "action_name": "demo_guarded",
                    "default_auth": "authenticated",
                    "callback": "Demo::guarded",
                    "registered_file": "ajax.php",
                    "registered_line": 40,
                },
            ],
            "symbols": {
                "Sync::run": {
                    "file": "sync.php",
                    "start_line": 12,
                    "end_line": 20,
                    "guards": [],
                    "sources": [],
                    "sinks": [{"track": "auth_priv_esc", "sink": "update_option", "target_key": "<dynamic>", "dynamic_key": True}],
                    "flags": ["ARBITRARY_OPTION_KEY"],
                    "code": "function run() { update_option($_GET['k'], 'v'); }",
                },
                "Demo::page": {
                    "file": "menu.php",
                    "start_line": 8,
                    "end_line": 18,
                    "guards": [],
                    "sources": [{"kind": "superglobal", "source": "$_POST", "param": "role"}],
                    "sinks": [{"track": "auth_priv_esc", "sink": "wp_update_user"}],
                    "flags": [],
                    "code": "function page() { wp_update_user($_POST['role']); }",
                },
                "Demo::sinkless": {
                    "file": "ajax.php",
                    "start_line": 4,
                    "end_line": 14,
                    # Reads attacker input, reaches NO modelled sink.
                    "guards": [],
                    "sources": [{"kind": "superglobal", "source": "$_POST", "param": "payload"}],
                    "sinks": [],
                    "flags": [],
                    "code": "function sinkless() { Custom_Api::dispatch($_POST['payload']); }",
                },
                "Demo::guarded": {
                    "file": "ajax.php",
                    "start_line": 40,
                    "end_line": 52,
                    "guards": [
                        {"kind": "capability", "capability": "manage_options", "is_strong": True, "enforced": True, "line": 41},
                        {"kind": "nonce", "function": "check_ajax_referer", "enforced": True, "line": 42},
                    ],
                    "sources": [{"kind": "superglobal", "source": "$_POST", "param": "opt"}],
                    "sinks": [{"track": "auth_priv_esc", "sink": "update_option", "target_key": "safe_key", "dynamic_key": False}],
                    "flags": [],
                    "code": "function guarded() { check_ajax_referer('n'); if (!current_user_can('manage_options')) wp_die(); update_option('safe_key', $_POST['opt']); }",
                },
            },
        }

    def test_analyzer_keeps_unmodelled_surfaces_instead_of_dropping_them(self) -> None:
        report = StaticSliceAnalyzer().analyze_inventory(self._inventory(), plugin_slug="demo-plugin")
        kinds = {s.entrypoint.get("kind") for s in report.slices}
        self.assertIn("cron_hook", kinds)
        self.assertIn("admin_page", kinds)
        self.assertIn("admin_post", kinds)
        self.assertIn("wp_ajax_nopriv", kinds)
        # The genuinely guarded PR:H + nonce endpoint still prunes.
        self.assertNotIn("wp_ajax_demo_guarded", {s.entrypoint.get("hook_or_route") for s in report.slices})
        lead_slices = [s for s in report.slices if s.track == "surface_lead"]
        self.assertTrue(lead_slices, "surfaces with input but no modelled sink must survive as leads")
        self.assertGreater(report.surface_lead_kept_count, 0)

    def test_lead_factory_derives_evidence_cited_leads_from_the_target(self) -> None:
        from sf.novelty.lead_factory import derive_attack_leads

        inv = self._inventory()
        report = StaticSliceAnalyzer().analyze_inventory(inv, plugin_slug="demo-plugin")
        leads = derive_attack_leads(
            inv,
            plugin_slug="demo-plugin",
            analyzer_slices=[s.to_dict() for s in report.slices],
            js_ajax_actions=["demo_js_only_action"],
        )
        kinds = {ld["kind"] for ld in leads}
        self.assertIn("cron_async_entrypoint", kinds)
        self.assertIn("unresolved_callback", kinds)
        self.assertIn("weak_admin_page_capability", kinds)
        self.assertIn("unmodeled_surface", kinds)
        self.assertIn("js_contract_without_php_handler", kinds)
        for lead in leads:
            self.assertTrue(lead["evidence"], "every lead must cite file:line evidence")
            self.assertTrue(lead["statement"])

    def test_admin_page_declared_capability_is_treated_as_a_guard(self) -> None:
        inv = self._inventory()
        # Swap the weak `read` page for a manage_options page: it must no longer be a weak-capability lead.
        for ep in inv["entrypoints"]:
            if ep["kind"] == "admin_page":
                ep["permission_callback"] = "manage_options"
        report = StaticSliceAnalyzer().analyze_inventory(inv, plugin_slug="demo-plugin")
        page = [s for s in report.slices if s.entrypoint.get("kind") == "admin_page"]
        for sl in page:
            self.assertIn("manage_options", sl.effective_guards.get("capabilities_seen") or [])

    def test_authorization_bypass_oracle_fires_without_any_state_change(self) -> None:
        spec = VerificationSpec(
            hypothesis_id="H-AUTHZ-01",
            plugin_slug="demo-plugin",
            invariant_class="authorization_bypass",
            actor="subscriber",
            probe_request={"method": "GET", "path": "/wp-admin/admin.php?page=demo"},
            assertions={"required_capability": "manage_options"},
        )
        resp = HttpProbeResponse(
            trace_id="sf_trace_authz",
            actor="subscriber",
            method="GET",
            url="http://127.0.0.1:8088/wp-admin/admin.php?page=demo",
            status_code=200,
            elapsed_ms=9,
            request_headers_redacted={},
            response_headers_redacted={"Content-Type": "text/html"},
            body_text="<html>admin settings</html>",
            body_sha256="cafe",
        )
        trace = RequestTrace.from_dict({"trace_id": "sf_trace_authz", "capability_checks": []})
        from sf.oracle.telemetry import compute_state_diff

        empty_state = {"users": {}, "options": {"watched": {}, "digests": {}}, "posts": {}, "files": {"uploads": {}, "wp_content_exec": {}}}
        diff = compute_state_diff(empty_state, empty_state)
        violated, _sig, signals = DeterministicOracle.evaluate_single_cycle(spec, resp, trace, diff)
        self.assertTrue(violated)
        self.assertIn("capability_never_enforced:manage_options", signals)

        # ...and when the capability really was enforced (and denied) nothing fires.
        trace_ok = RequestTrace.from_dict(
            {
                "trace_id": "sf_trace_authz_ok",
                "capability_checks": [
                    {"requested_cap": "manage_options", "granted": True, "caller": {"origin": "plugin", "slug": "demo-plugin"}}
                ],
            }
        )
        violated_ok, _s, _si = DeterministicOracle.evaluate_single_cycle(spec, resp, trace_ok, diff)
        self.assertFalse(violated_ok)

    def test_holiday_window_matches_published_wordfence_scope(self) -> None:
        """The window accepts exactly the six published classes at 1,000+ installs, PR:N/PR:L only."""
        # SQL Injection is NOT one of the six published classes -> rejected during the window.
        sqli = {
            "violated_invariant": "sql_structure_anomaly",
            "verification_spec": {"actor": "unauthenticated", "assertions": {"canary_tokens": ["1'SF_SQL_CANARY"]}},
            "oracle": {"passed": True, "detail": {"signals": ["unescaped_single_quote_in_sql@api.php:41"]}},
        }
        r_sqli = WordfenceEligibilityGate.evaluate(sqli, cvss_base_score=7.5, active_installs=3_000, holiday_slowdown=True)
        self.assertFalse(r_sqli.eligible)
        self.assertEqual(r_sqli.rejection_code, "OUT_OF_SCOPE_HOLIDAY_CLASS")

        # Privilege Escalation to Admin, bypassing an administrator-equivalent capability -> accepted.
        authz = {
            "violated_invariant": "authorization_bypass",
            "verification_spec": {
                "actor": "subscriber",
                "assertions": {"required_capability": "manage_options"},
            },
            "oracle": {"passed": True, "detail": {"signals": ["capability_never_enforced:manage_options"]}},
        }
        r_authz = WordfenceEligibilityGate.evaluate(authz, cvss_base_score=6.5, active_installs=3_000, holiday_slowdown=True)
        self.assertTrue(r_authz.eligible)

        # A missing check on a NON-admin capability is not "Privilege Escalation to Admin" -> rejected.
        weak_authz = {
            "violated_invariant": "authorization_bypass",
            "verification_spec": {
                "actor": "subscriber",
                "assertions": {"required_capability": "edit_posts"},
            },
            "oracle": {"passed": True, "detail": {"signals": ["capability_never_enforced:edit_posts"]}},
        }
        r_weak = WordfenceEligibilityGate.evaluate(weak_authz, cvss_base_score=5.3, active_installs=3_000, holiday_slowdown=True)
        self.assertFalse(r_weak.eligible)
        self.assertEqual(r_weak.rejection_code, "OUT_OF_SCOPE_HOLIDAY_CLASS")

        # Arbitrary File Deletion (PR:N) -> accepted.
        file_del = {
            "violated_invariant": "arbitrary_file_operation",
            "verification_spec": {"actor": "unauthenticated", "assertions": {"expected_deleted_uploads": ["sf_marker.txt"]}},
            "oracle": {"passed": True, "detail": {"signals": ["upload_deleted:sf_marker.txt"]}},
        }
        r_file = WordfenceEligibilityGate.evaluate(file_del, cvss_base_score=8.1, active_installs=3_000, holiday_slowdown=True)
        self.assertTrue(r_file.eligible)

        # Below the 1,000-install floor -> rejected.
        r_small = WordfenceEligibilityGate.evaluate(file_del, cvss_base_score=8.1, active_installs=999, holiday_slowdown=True)
        self.assertFalse(r_small.eligible)
        self.assertEqual(r_small.rejection_code, "BELOW_INSTALL_THRESHOLD")

        custom_table_write = {
            "violated_invariant": "unauthorized_state_mutation",
            "verification_spec": {
                "actor": "subscriber",
                "assertions": {"expected_custom_tables": ["wp_sensitive_table"]},
            },
            "oracle": {
                "passed": True,
                "detail": {"signals": ["custom_table_mutated:wp_sensitive_table"]},
            },
        }
        r_custom = WordfenceEligibilityGate.evaluate(
            custom_table_write,
            cvss_base_score=8.1,
            active_installs=3_000,
            holiday_slowdown=True,
        )
        self.assertFalse(r_custom.eligible)
        self.assertEqual(r_custom.rejection_code, "OUT_OF_SCOPE_HOLIDAY_CLASS")

    def test_security_relevant_options_survive_the_noise_filter(self) -> None:
        for name in ("demo_waf_rules_cache", "demo_security_version", "demo_role_history", "demo_allow_list_cache"):
            self.assertFalse(is_noise_option(name), f"{name} is security-relevant and must not be noise")
        for name in ("demo_sync_timestamp", "demo_last_run", "_transient_demo"):
            self.assertTrue(is_noise_option(name), f"{name} is bookkeeping and must stay noise")

    def test_oracle_reports_mutated_options_beyond_the_asserted_ones(self) -> None:
        """An arbitrary option write must not hide behind the one option the analyst happened to name."""
        spec = VerificationSpec(
            hypothesis_id="H-ARB-01",
            plugin_slug="demo-plugin",
            invariant_class="unauthorized_state_mutation",
            actor="unauthenticated",
            probe_request={"method": "POST", "path": "/wp-admin/admin-ajax.php"},
            assertions={"expected_mutated_options": ["demo_expected_key"]},
        )
        resp = HttpProbeResponse(
            trace_id="sf_trace_arb",
            actor="unauthenticated",
            method="POST",
            url="http://127.0.0.1:8088/wp-admin/admin-ajax.php",
            status_code=200,
            elapsed_ms=7,
            request_headers_redacted={},
            response_headers_redacted={"Content-Type": "text/plain"},
            body_text="ok",
            body_sha256="beef",
        )
        before = {"users": {}, "options": {"watched": {}, "digests": {}}, "posts": {}, "files": {"uploads": {}, "wp_content_exec": {}}}
        after = {
            "users": {},
            "options": {"watched": {}, "digests": {"demo_attacker_chosen_key": {"sha256": "zzz", "preview": "1"}}},
            "posts": {},
            "files": {"uploads": {}, "wp_content_exec": {}},
        }
        from sf.oracle.telemetry import compute_state_diff

        diff = compute_state_diff(before, after)
        trace = RequestTrace.from_dict({"trace_id": "sf_trace_arb", "capability_checks": []})
        violated, _sig, signals = DeterministicOracle.evaluate_single_cycle(spec, resp, trace, diff)
        self.assertTrue(violated)
        self.assertTrue(
            any(s.endswith("demo_attacker_chosen_key") for s in signals),
            f"an option write outside the asserted set must still be reported: {signals}",
        )

    def test_authorization_bypass_ignores_wordpress_200_error_envelopes(self) -> None:
        """`wp_send_json_error()` answers HTTP 200 with {"success":false}: that is NOT a bypass."""
        from sf.oracle.telemetry import compute_state_diff

        spec = VerificationSpec(
            hypothesis_id="H-AZ-02",
            plugin_slug="demo-plugin",
            invariant_class="authorization_bypass",
            actor="subscriber",
            probe_request={"method": "POST", "path": "/wp-admin/admin-ajax.php", "form": {"action": "x"}},
            assertions={"required_capability": "edit_events"},
        )

        def _resp(body: str, status: int = 200) -> HttpProbeResponse:
            return HttpProbeResponse(
                trace_id="sf_trace_az",
                actor="subscriber",
                method="POST",
                url="http://127.0.0.1:8088/wp-admin/admin-ajax.php",
                status_code=status,
                elapsed_ms=8,
                request_headers_redacted={},
                response_headers_redacted={"Content-Type": "application/json"},
                body_text=body,
                body_sha256="aa",
            )

        state = {"users": {}, "options": {"watched": {}, "digests": {}}, "posts": {}, "files": {"uploads": {}, "wp_content_exec": {}}}
        diff = compute_state_diff(state, state)
        trace = RequestTrace.from_dict({"trace_id": "sf_trace_az", "capability_checks": []})

        # Bail-out envelope (handler returned early) -> no bypass signal.
        violated, _s, _si = DeterministicOracle.evaluate_single_cycle(spec, _resp('{"success":false}'), trace, diff)
        self.assertFalse(violated)
        violated2, _s2, _si2 = DeterministicOracle.evaluate_single_cycle(spec, _resp("0"), trace, diff)
        self.assertFalse(violated2)
        violated3, _s3, _si3 = DeterministicOracle.evaluate_single_cycle(spec, _resp(""), trace, diff)
        self.assertFalse(violated3)

        # A genuine success payload with no capability check anywhere -> signal fires.
        violated4, _s4, signals4 = DeterministicOracle.evaluate_single_cycle(
            spec, _resp('{"success":true,"data":{"events":[]}}'), trace, diff
        )
        self.assertTrue(violated4)
        self.assertIn("capability_never_enforced:edit_events", signals4)

    def test_malformed_nonce_harvest_is_rejected_not_crashing(self) -> None:
        from sf.orchestrator.prompts import SpecValidationError as SFSpecError

        base = {
            "actor": "subscriber",
            "probe_request": {"method": "POST", "path": "/wp-admin/admin-ajax.php", "form": {"action": "x"}},
            "assertions": {"expected_mutated_options": ["x"]},
        }
        # Missing page_path/extract_regex -> explicit spec error instead of KeyError in the oracle.
        with self.assertRaises(SFSpecError):
            normalize_verification_spec_dict(
                {**base, "nonce_harvest": {"inject_into": "form", "param_name": "security"}},
                hypothesis_id="H-NH-01",
                plugin_slug="demo",
                violated_invariant="unauthorized_state_mutation",
            )
        # Alias keys are accepted and normalized.
        spec = normalize_verification_spec_dict(
            {**base, "nonce_harvest": {"path": "/wp-admin/profile.php", "regex": r"\"nonce\":\"([a-f0-9]+)\""}},
            hypothesis_id="H-NH-02",
            plugin_slug="demo",
            violated_invariant="unauthorized_state_mutation",
        )
        self.assertEqual(spec.nonce_harvest["page_path"], "/wp-admin/profile.php")
        self.assertTrue(spec.nonce_harvest["extract_regex"])

        # The oracle must also fail loudly (ValueError, which the research loop records) instead of KeyError.
        bad_spec = VerificationSpec(
            hypothesis_id="H-NH-03",
            plugin_slug="demo",
            invariant_class="unauthorized_state_mutation",
            actor="subscriber",
            probe_request={"method": "POST", "path": "/wp-admin/admin-ajax.php"},
            assertions={"expected_mutated_options": ["x"]},
            nonce_harvest={"inject_into": "form"},
        )
        class _StubLab:
            def __init__(self) -> None:
                self.config = LabConfig()
                self.resets = 0

            def reset(self, _snapshot: str) -> None:
                self.resets += 1

            def capture_state(self) -> dict[str, Any]:
                return {"users": {}, "options": {"watched": {}, "digests": {}}, "posts": {}, "custom_tables": {}, "files": {"uploads": {}, "wp_content_exec": {}}}

        class _StubClient:
            def invalidate_sessions(self) -> None:
                return None

            def ensure_authenticated(self, _actor: str) -> None:
                return None

            def harvest_actor_nonce(self, **_kw: Any) -> str | None:  # pragma: no cover - must not be reached
                raise AssertionError("malformed nonce_harvest must be rejected before harvesting")

        oracle = DeterministicOracle(_StubLab(), client=_StubClient())  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            oracle._execute_single_cycle(bad_spec)

    def test_authorization_bypass_requires_a_real_capability_slug(self) -> None:
        from sf.orchestrator.prompts import SpecValidationError as SFSpecError

        with self.assertRaises(SFSpecError):
            normalize_verification_spec_dict(
                {
                    "actor": "unauthenticated",
                    "probe_request": {"method": "GET", "path": "/wp-json/demo/v1/x"},
                    "assertions": {"required_capability": "server-origin check (validate_request)"},
                },
                hypothesis_id="H-AZ-01",
                plugin_slug="demo",
                violated_invariant="authorization_bypass",
            )

    def test_bridge_json_extractor_prefers_the_final_object(self) -> None:
        from sf.orchestrator.omp_bridge import extract_first_json_object

        # The deep-research round schema carries no `decision` key: the final answer is the last object.
        text = (
            "I first considered {\"note\":\"scratch\",\"n\":1} then refined it.\n"
            "Here is the conclusion:\n{\"round\":4,\"track_status\":\"IN_PROGRESS\",\"analysis_summary\":\"final\"}"
        )
        parsed = extract_first_json_object(text)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.get("analysis_summary"), "final")

        # A decision-bearing object still wins over an earlier scratch object.
        fenced = "scratch: {\"a\": 1}\n```json\n{\"decision\":\"PROPOSE_HYPOTHESIS\"}\n```"
        self.assertEqual(extract_first_json_object(fenced).get("decision"), "PROPOSE_HYPOTHESIS")

    def test_sql_canary_without_quote_is_detected(self) -> None:
        from sf.oracle.telemetry import _token_outside_string_literal

        self.assertTrue(_token_outside_string_literal("SELECT * FROM t ORDER BY SF_SQL_CANARY_NUM", "SF_SQL_CANARY_NUM"))
        self.assertFalse(_token_outside_string_literal("SELECT * FROM t WHERE a='SF_SQL_CANARY_NUM'", "SF_SQL_CANARY_NUM"))
