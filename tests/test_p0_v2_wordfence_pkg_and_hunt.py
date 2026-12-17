"""End-to-end verification of 100% Wordfence-exclusive PKG invariants, unmodified plugin proof, and autonomous hunt loop."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sf.adapters.detector import WordPressEcosystemDetector
from sf.adapters.wordpress_php import WordPressPhpAdapter
from sf.errors import InvariantViolationError, ScopeViolationError
from sf.intake.wordfence import WordfenceAdvisoryIndex
from sf.invariants.engine import SecurityInvariantDiscoveryEngine
from sf.lab.config import LabConfig
from sf.novelty.assessor import PostFreezeNoveltyAssessor
from sf.novelty.blind_guard import BlindLeakageGuard
from sf.oracle.client import HttpProbeResponse
from sf.oracle.evaluator import DeterministicOracle, VerificationSpec
from sf.oracle.telemetry import RequestTrace, StateDiff
from sf.orchestrator.config import SwampFenceConfig, TokenBudgetPolicy
from sf.orchestrator.omp_bridge import LLMResponse
from sf.orchestrator.runner import SwampFenceOrchestrator
from sf.pkg.graph_store import PKGGraphStore
from sf.report.dossier import WordfenceDossierGenerator


def _write_sample_wp_acl_plugin(plugin_dir: Path, *, slug: str = "novel-acl-manager", version: str = "2.0.0") -> Path:
    """Create a realistic multi-file WordPress plugin with custom $wpdb table, WooCommerce/Gutenberg/Shortcode, & Cron."""
    plugin_dir.mkdir(parents=True, exist_ok=True)
    main_php = f"""<?php
/**
 * Plugin Name: {slug}
 * Version: {version}
 */
require_once __DIR__ . '/includes/class-acl-repo.php';
require_once __DIR__ . '/includes/class-acl-controller.php';

add_action('wp_ajax_tm_save_acl', array('TM_Acl_Controller', 'save_acl'));
add_action('wp_ajax_tm_delete_acl', array('TM_Acl_Controller', 'delete_acl'));
add_action('wp_ajax_tm_reset_acl', array('TM_Acl_Controller', 'reset_acl'));
add_action('wc_ajax_tm_public_quote', array('TM_Acl_Controller', 'public_quote'));
add_shortcode('tm_acl_badge', array('TM_Acl_Controller', 'render_badge'));
add_action('init', function () {{
    register_block_type('tm/acl-card', array(
        'render_callback' => array('TM_Acl_Controller', 'render_block'),
    ));
}});
add_action('rest_api_init', array('TM_Acl_Controller', 'register_routes'));
add_action('tm_async_apply_policy', array('TM_Acl_Controller', 'async_apply_policy'));
"""
    (plugin_dir / f"{slug}.php").write_text(main_php, encoding="utf-8")

    inc_dir = plugin_dir / "includes"
    inc_dir.mkdir(parents=True, exist_ok=True)
    repo_php = """<?php
class TM_Acl_Repo {
    public static function write_acl_row($role_key, $policy_val) {
        global $wpdb;
        $wpdb->update(
            $wpdb->prefix . 'tm_acls',
            array('policy' => sanitize_text_field($policy_val)),
            array('role_key' => sanitize_key($role_key))
        );
    }
}
"""
    (inc_dir / "class-acl-repo.php").write_text(repo_php, encoding="utf-8")

    ctrl_php = """<?php
class TM_Acl_Controller {
    public static function register_routes() {
        register_rest_route('tm/v1', '/acl-import', array(
            'methods' => 'POST',
            'callback' => array('TM_Acl_Controller', 'import_acl'),
            'permission_callback' => '__return_true',
        ));
    }

    public static function save_acl() {
        check_ajax_referer('tm_acl_nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error('forbidden', 403);
        }
        TM_Acl_Repo::write_acl_row($_POST['role'], $_POST['policy']);
    }

    public static function delete_acl() {
        check_ajax_referer('tm_acl_nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error('forbidden', 403);
        }
        TM_Acl_Repo::write_acl_row($_POST['role'], 'deleted');
    }

    public static function reset_acl() {
        check_ajax_referer('tm_acl_nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error('forbidden', 403);
        }
        TM_Acl_Repo::write_acl_row('default', 'strict');
    }

    // BUG: Deviates from 3/4 peer invariant on custom table wp_tm_acls AND triggers untrusted async worker!
    public static function import_acl($request) {
        $role = $request->get_param('role');
        $policy = $request->get_param('policy');
        TM_Acl_Repo::write_acl_row($role, $policy);
        as_enqueue_async_action('tm_async_apply_policy', array('policy' => $policy));
        return array('imported' => true);
    }

    public static function async_apply_policy($policy) {
        update_option('tm_active_security_policy', $policy);
    }

    public static function public_quote() {
        wp_send_json_success(array('ok' => true));
    }

    public static function render_badge($atts) {
        return '<span>ACL</span>';
    }

    public static function render_block($attributes) {
        return '<div>Block</div>';
    }
}
"""
    (inc_dir / "class-acl-controller.php").write_text(ctrl_php, encoding="utf-8")
    return plugin_dir


class _FakePluginFilesystemLab:
    """Deterministic in-memory + real-file-hash lab harness exercising DeterministicOracle & assert_plugin_unmodified."""

    def __init__(
        self,
        lab_cfg: LabConfig,
        *,
        plugin_files_by_slug: dict[str, dict[str, bytes]],
        custom_table_mutated_on_probe: bool = True,
        also_mutated_on_counterfactual: bool = False,
        tamper_plugin_mid_run: bool = False,
    ) -> None:
        self.config = lab_cfg
        self._files_by_slug = {
            slug: dict(files) for slug, files in plugin_files_by_slug.items()
        }
        self._baseline_hashes: dict[str, dict[str, Any]] = {}
        self.custom_table_mutated_on_probe = custom_table_mutated_on_probe
        self.also_mutated_on_counterfactual = also_mutated_on_counterfactual
        self.tamper_plugin_mid_run = tamper_plugin_mid_run
        self._pending_probe_mutation = False

    def _compute_hashes(self, slug: str) -> dict[str, Any]:
        files = self._files_by_slug.get(slug, {})
        per_file = {
            rel: hashlib.sha256(content).hexdigest()
            for rel, content in sorted(files.items())
        }
        digest = hashlib.sha256()
        for rel, fsha in sorted(per_file.items()):
            digest.update(f"{fsha}  {rel}\n".encode("utf-8"))
        return {
            "slug": slug,
            "file_count": len(per_file),
            "tree_sha256": digest.hexdigest(),
            "files": per_file,
        }

    def install_plugin(
        self,
        plugin_source: Path,
        *,
        slug: str | None = None,
        activate: bool = True,
        snapshot_as_active: bool = True,
    ) -> dict[str, Any]:
        resolved_slug = slug or Path(plugin_source).name
        if resolved_slug not in self._files_by_slug and Path(plugin_source).is_dir():
            collected: dict[str, bytes] = {}
            for fp in sorted(Path(plugin_source).rglob("*")):
                if fp.is_file():
                    collected[fp.relative_to(plugin_source).as_posix()] = fp.read_bytes()
            self._files_by_slug[resolved_slug] = collected
        snap = self._compute_hashes(resolved_slug)
        self._baseline_hashes[resolved_slug] = snap
        self.config.runtime_dir.mkdir(parents=True, exist_ok=True)
        (self.config.runtime_dir / f"plugin_integrity_{resolved_slug}.json").write_text(
            json.dumps(snap, indent=2), encoding="utf-8"
        )
        return {"ok": True, "plugin_slug": resolved_slug, "tree_sha256": snap["tree_sha256"]}

    def assert_plugin_unmodified(self, slug: str) -> dict[str, Any]:
        if slug not in self._baseline_hashes:
            self.install_plugin(Path(slug), slug=slug)
        base = self._baseline_hashes[slug]
        cur = self._compute_hashes(slug)
        if cur["tree_sha256"] != base["tree_sha256"]:
            raise InvariantViolationError(
                f"Integritas plugin {slug!r} dilanggar: kode asli berubah ({base['tree_sha256']} != {cur['tree_sha256']})!"
            )
        return {
            "ok": True,
            "slug": slug,
            "plugin_unmodified_verified": True,
            "file_count": cur["file_count"],
            "tree_sha256": cur["tree_sha256"],
            "plugin_tree_sha256": cur["tree_sha256"],
        }

    def reset(self, snapshot_name: str = "active", *, clear_traces: bool = True) -> dict[str, Any]:
        self._pending_probe_mutation = False
        return {"ok": True}

    def capture_state(self) -> dict[str, Any]:
        tbl_hash = "mutated_hash_999" if self._pending_probe_mutation else "clean_hash_000"
        return {
            "captured_at": "2026-12-14T12:00:00Z",
            "active_plugins": ["novel-acl-manager/novel-acl-manager.php"],
            "options_all": {"sf_canary_option": "baseline_immutable_v1"},
            "watched_options": {},
            "users": {},
            "posts": {},
            "custom_tables": {"wp_tm_acls": {"row_count": 3, "sha256": tbl_hash}},
            "uploads_files": {},
            "executable_files": {},
        }

    def write_trace_for_probe(self, trace_id: str) -> None:
        if self.tamper_plugin_mid_run:
            for slug in self._files_by_slug:
                first_key = next(iter(self._files_by_slug[slug]))
                self._files_by_slug[slug][first_key] += b"\n// unauthorized patch"
        self.config.traces_dir.mkdir(parents=True, exist_ok=True)
        (self.config.traces_dir / f"{trace_id}.json").write_text(
            json.dumps(
                {
                    "trace_id": trace_id,
                    "capability_checks": [],
                    "nonce_checks": [],
                    "sql_queries": [
                        {
                            "sql": "UPDATE wp_tm_acls SET policy = 'sf_mutated_marker' WHERE role_key = 'subscriber'",
                            "caller": {"origin": "plugin", "slug": "novel-acl-manager", "file": "class-acl-repo.php", "line": 5},
                        }
                    ],
                    "db_errors": [],
                    "php_errors": [],
                }
            ),
            encoding="utf-8",
        )


class _FakeGuardedClient:
    def __init__(self, lab: _FakePluginFilesystemLab) -> None:
        self._lab = lab
        self._seq = 0

    def invalidate_sessions(self) -> None:
        return None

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
        follow_redirects: bool = False,
    ) -> HttpProbeResponse:
        self._seq += 1
        tid = f"sf_trace_{self._seq:04d}"
        if traced:
            self._lab.write_trace_for_probe(tid)
        if actor == "guest_counterfactual":
            if self._lab.also_mutated_on_counterfactual:
                self._lab._pending_probe_mutation = True
                return HttpProbeResponse(
                    trace_id=tid,
                    actor=actor,
                    method=method,
                    url=f"http://127.0.0.1:8088{path}",
                    status_code=200,
                    elapsed_ms=8,
                    request_headers_redacted={},
                    response_headers_redacted={},
                    body_text='{"imported":true}',
                    body_sha256="cf200",
                )
            return HttpProbeResponse(
                trace_id=tid,
                actor=actor,
                method=method,
                url=f"http://127.0.0.1:8088{path}",
                status_code=403,
                elapsed_ms=6,
                request_headers_redacted={},
                response_headers_redacted={},
                body_text='{"code":"rest_forbidden"}',
                body_sha256="cf403",
            )

        if self._lab.custom_table_mutated_on_probe:
            self._lab._pending_probe_mutation = True
        return HttpProbeResponse(
            trace_id=tid,
            actor=actor,
            method=method,
            url=f"http://127.0.0.1:8088{path}",
            status_code=200,
            elapsed_ms=11,
            request_headers_redacted={},
            response_headers_redacted={"Content-Type": "application/json"},
            body_text='{"imported":true}',
            body_sha256="ok200",
        )


class _CampaignLLMTransport:
    """Deterministic structured transport verifying Blind Mode prompts and driving multi-plugin campaign test."""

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
        # Enforce zero advisory/CVE leakage on every single LLM call
        BlindLeakageGuard.assert_blind_payload(system_prompt, allowed_tools=[])
        BlindLeakageGuard.assert_blind_payload(user_prompt, allowed_tools=[])
        payload = json.loads(user_prompt)
        self.calls.append((role, str(payload.get("slice", {}).get("plugin_slug"))))

        if role.startswith("analyst"):
            sl = payload["slice"]
            slug = sl["plugin_slug"]
            parsed = {
                "decision": "PROPOSE_HYPOTHESIS",
                "title": f"{slug} /tm/v1/acl-import - Unauthenticated Custom ACL Table Mutation",
                "severity_tier": "CRITICAL",
                "violated_invariant": "unauthorized_state_mutation",
                "root_cause_summary": "register_rest_route /tm/v1/acl-import uses __return_true and mutates wp_tm_acls without manage_options.",
                "verification_spec": {
                    "actor": "unauthenticated",
                    "probe_request": {
                        "method": "POST",
                        "path": "/wp-json/tm/v1/acl-import",
                        "json_body": {"role": "subscriber", "policy": "sf_mutated_marker"},
                    },
                    "assertions": {},
                },
            }
        else:
            # Verify @skeptic received context-stripped prompt (no persuasive title or root_cause_summary)
            claimed = payload["claimed_violation"]
            assert "title" not in claimed
            assert "root_cause_summary" not in claimed
            parsed = {
                "decision": "APPROVE_FOR_ORACLE",
                "reasons": ["Confirmed __return_true on /tm/v1/acl-import mutates wp_tm_acls without capability check."],
                "refined_verification_spec": None,
            }

        raw = json.dumps(parsed)
        return LLMResponse(
            call_id=f"call_{len(self.calls):03d}",
            role=role,
            model=model,
            gateway=model.split("/")[0],
            raw_text=raw,
            parsed_json=parsed,
            input_tokens=300,
            output_tokens=120,
            total_tokens=420,
            latency_ms=15,
            prompt_sha256=hashlib.sha256(user_prompt.encode("utf-8")).hexdigest(),
            response_sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            cached=False,
        )


class WordfenceExclusiveV2Tests(unittest.TestCase):
    def test_wordpress_ecosystem_detector_accepts_plugins_themes_and_rejects_non_wp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pdir = _write_sample_wp_acl_plugin(root / "novel-acl-manager")
            det = WordPressEcosystemDetector().assert_wordfence_target(pdir)
            self.assertEqual(det.target_kind, "wordpress_plugin")
            self.assertTrue(det.is_wordfence_compatible)
            for expected_surface in (
                "WP_REST_API",
                "WP_AJAX_AUTH",
                "WOOCOMMERCE_ENDPOINTS",
                "WP_SHORTCODE",
                "GUTENBERG_SSR_BLOCK",
                "WPDB_SQL_AND_TABLES",
                "WP_CRON_OR_ACTION_SCHEDULER",
            ):
                self.assertIn(expected_surface, det.detected_surfaces)

            # WordPress Theme check
            tdir = root / "sample-theme"
            tdir.mkdir()
            (tdir / "style.css").write_text("/* Theme Name: Sample Theme */", encoding="utf-8")
            (tdir / "functions.php").write_text("<?php add_action('wp_enqueue_scripts', 'st_load');", encoding="utf-8")
            tdet = WordPressEcosystemDetector().assert_wordfence_target(tdir)
            self.assertEqual(tdet.target_kind, "wordpress_theme")

            # Non-WordPress directory MUST be rejected with ScopeViolationError
            non_wp = root / "random-go-service"
            non_wp.mkdir()
            (non_wp / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
            with self.assertRaises(ScopeViolationError):
                WordPressEcosystemDetector().assert_wordfence_target(non_wp)

    def test_wordpress_pkg_custom_wpdb_peer_invariants_and_cross_component_cron_flows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pdir = _write_sample_wp_acl_plugin(root / "novel-acl-manager")

            adapter = WordPressPhpAdapter()
            pkg_doc, eff_accesses = adapter.build_pkg(pdir, target_id="novel-acl-manager")
            self.assertIn("sql_table:wp_tm_acls", pkg_doc.state_entities)

            pkg_store = PKGGraphStore(root / "pkg.sqlite3")
            pkg_store.save_document(pkg_doc, eff_accesses)

            cross_flows = pkg_store.get_cross_component_flows()
            self.assertGreaterEqual(len(cross_flows), 1)

            invariants = SecurityInvariantDiscoveryEngine(pkg_store, min_peer_support_ratio=0.60).discover_all()
            deviating = [inv for inv in invariants if inv.deviating_symbols]
            self.assertGreaterEqual(len(deviating), 1)

            # Verify peer-inferred authorization deviation on sql_table:wp_tm_acls flags import_acl
            acl_devs = [
                inv for inv in deviating
                if inv.protected_entity_id == "sql_table:wp_tm_acls"
            ]
            self.assertGreaterEqual(len(acl_devs), 1)
            self.assertIn("role_or_capability", {inv.required_predicate for inv in acl_devs})
            dev_syms = {d["symbol_id"] for inv in acl_devs for d in inv.deviating_symbols}
            self.assertIn("TM_Acl_Controller::import_acl", dev_syms)

            # Verify invariant slice synthesis is 100% blind-clean and includes peer contrast blocks
            inv_slices = WordPressPhpAdapter.synthesize_invariant_slices(
                pkg_store,
                invariants,
                plugin_slug="novel-acl-manager",
            )
            self.assertGreaterEqual(len(inv_slices), 1)
            top_slice = inv_slices[0]
            BlindLeakageGuard.assert_blind_payload(top_slice.to_dict(), allowed_tools=[])
            self.assertTrue(any("PKG_INVARIANT_DEVIATION" in f for f in top_slice.static_risk_flags))

    def test_oracle_custom_table_diff_counterfactual_fp_filter_and_unmodified_plugin_proof(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lab").mkdir()
            lab_cfg = LabConfig(repo_root=root)
            pdir = _write_sample_wp_acl_plugin(root / "novel-acl-manager")

            spec = VerificationSpec(
                hypothesis_id="H-ACL-001",
                plugin_slug="novel-acl-manager",
                invariant_class="unauthorized_state_mutation",
                actor="subscriber",
                probe_request={
                    "method": "POST",
                    "path": "/wp-json/tm/v1/acl-import",
                    "json_body": {"role": "subscriber", "policy": "sf_mutated_marker"},
                },
                counterfactual_control={
                    "actor": "guest_counterfactual",
                    "request": {
                        "method": "POST",
                        "path": "/wp-json/tm/v1/acl-import",
                        "json_body": {"role": "guest", "policy": "sf_mutated_marker"},
                    },
                },
            )

            # Case A: Counterfactual peer control ALSO mutates without block -> BENIGN_INTENDED_BEHAVIOR (false positive rejected!)
            fp_lab = _FakePluginFilesystemLab(
                lab_cfg,
                plugin_files_by_slug={},
                custom_table_mutated_on_probe=True,
                also_mutated_on_counterfactual=True,
            )
            fp_lab.install_plugin(pdir, slug="novel-acl-manager")
            fp_oracle = DeterministicOracle(fp_lab, client=_FakeGuardedClient(fp_lab))  # type: ignore[arg-type]
            fp_res = fp_oracle.verify(spec, evidence_root=root / "ev_fp")
            self.assertFalse(fp_res.passed)
            self.assertEqual(fp_res.verdict, "BENIGN_INTENDED_BEHAVIOR")

            # Case B: Counterfactual blocked (403) while subscriber mutates custom $wpdb table across 2 replays, 0 bytes modified!
            ok_lab = _FakePluginFilesystemLab(
                lab_cfg,
                plugin_files_by_slug={},
                custom_table_mutated_on_probe=True,
                also_mutated_on_counterfactual=False,
            )
            ok_lab.install_plugin(pdir, slug="novel-acl-manager")
            ok_oracle = DeterministicOracle(ok_lab, client=_FakeGuardedClient(ok_lab))  # type: ignore[arg-type]
            ok_res = ok_oracle.verify(spec, evidence_root=root / "ev_ok")
            self.assertTrue(ok_res.passed)
            self.assertEqual(ok_res.verdict, "CONFIRMED_VIOLATION")
            self.assertIn("custom_table_mutated:wp_tm_acls", ok_res.signals)
            self.assertTrue(ok_res.plugin_integrity.get("plugin_unmodified_verified"))
            self.assertEqual(len(ok_res.plugin_integrity.get("tree_sha256", "")), 64)

            # Case C: Any modification to plugin source files mid-run immediately raises InvariantViolationError!
            bad_lab = _FakePluginFilesystemLab(
                lab_cfg,
                plugin_files_by_slug={},
                custom_table_mutated_on_probe=True,
                tamper_plugin_mid_run=True,
            )
            bad_lab.install_plugin(pdir, slug="novel-acl-manager")
            bad_oracle = DeterministicOracle(bad_lab, client=_FakeGuardedClient(bad_lab))  # type: ignore[arg-type]
            with self.assertRaises(InvariantViolationError):
                bad_oracle.verify(spec, evidence_root=root / "ev_tamper")

    def test_autonomous_wordfence_hunt_campaign_skips_duplicate_and_stops_on_first_novel_bug(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lab").mkdir()
            lab_cfg = LabConfig(repo_root=root)
            lab_cfg.runtime_dir.mkdir(parents=True, exist_ok=True)
            lab_cfg.actors_file.write_text(
                json.dumps(
                    {
                        "fixtures": {"canary_option": "sf_canary_option"},
                        "actors": {
                            role: {"id": idx, "login": f"u_{idx}", "password": "pw", "role": role}
                            for idx, role in enumerate(
                                ("unauthenticated", "subscriber", "contributor", "author", "editor", "administrator")
                            )
                        },
                    }
                ),
                encoding="utf-8",
            )

            # Prepare 2 local WordPress plugin candidates:
            # 1) dup-acl-plugin (v1.2.0) -> has a known Wordfence CVE in cache/wordfence_index.sqlite3
            # 2) novel-acl-manager (v2.0.0) -> genuine novel bug with 0 public advisories
            p1_dir = _write_sample_wp_acl_plugin(root / "dup-acl-plugin", slug="dup-acl-plugin", version="1.2.0")
            p2_dir = _write_sample_wp_acl_plugin(root / "novel-acl-manager", slug="novel-acl-manager", version="2.0.0")
            p3_dir = _write_sample_wp_acl_plugin(root / "never-reached-plugin", slug="never-reached-plugin", version="1.0.0")

            # Seed local Wordfence advisory SQLite DB ONLY for dup-acl-plugin (kept strictly invisible during Blind Discovery!)
            wf_db = root / "cache" / "wordfence_index.sqlite3"
            wf_seed = root / "wf_feed.json"
            wf_seed.write_text(
                json.dumps(
                    {
                        "adv-dup-001": {
                            "id": "adv-dup-001",
                            "title": "dup-acl-plugin <= 1.9.0 - Missing Authorization on import_acl (class-acl-controller.php)",
                            "cve": "CVE-2025-9911",
                            "cwe": {"id": 862, "name": "Missing Authorization"},
                            "cvss": {"score": 8.8, "rating": "High"},
                            "published": "2025-11-01",
                            "software": [
                                {
                                    "type": "plugin",
                                    "slug": "dup-acl-plugin",
                                    "affected_versions": {
                                        "<= 1.9.0": {
                                            "from_version": "*",
                                            "from_inclusive": True,
                                            "to_version": "1.9.0",
                                            "to_inclusive": True,
                                        }
                                    },
                                }
                            ],
                        }
                    }
                ),
                encoding="utf-8",
            )
            WordfenceAdvisoryIndex(wf_db).ingest_json_file(wf_seed)

            sf_cfg = SwampFenceConfig(
                roles={
                    "orchestrator": "anthropic/claude-sonnet-4",
                    "analyst": "anthropic/claude-sonnet-4",
                    "skeptic": "google/gemini-2.5-pro",
                    "verifier": "google/gemini-2.5-flash",
                    "collector": "google/gemini-2.5-flash",
                },
                require_independent_skeptic=True,
                budget=TokenBudgetPolicy(
                    max_slices_per_plugin=1,
                    max_tokens_per_run=50_000,
                    max_llm_calls_per_run=10,
                ),
            )

            lab_harness = _FakePluginFilesystemLab(
                lab_cfg,
                plugin_files_by_slug={},
                custom_table_mutated_on_probe=True,
                also_mutated_on_counterfactual=False,
            )
            oracle = DeterministicOracle(lab_harness, client=_FakeGuardedClient(lab_harness))  # type: ignore[arg-type]
            transport = _CampaignLLMTransport()

            orch = SwampFenceOrchestrator(
                lab_config=lab_cfg,
                sf_config=sf_cfg,
                transport=transport,
                oracle=oracle,
                lab_manager=lab_harness,  # type: ignore[arg-type]
            )

            # Monkeypatch PhpAstRunner.slice_plugin to raise LabError so run_target exercises
            # the pure-Python WordPressPhpAdapter PKG + SecurityInvariantDiscoveryEngine slices deterministically!
            from sf.errors import LabError
            from sf.wp_slicer.runner import PhpAstRunner

            orig_slice_plugin = PhpAstRunner.slice_plugin
            try:
                def _offline_pkg_only_slicer(self_runner: Any, *a: Any, **kw: Any) -> Any:
                    # Return empty AST slice report so only synthesized PKG Security Invariant slices drive discovery!
                    from sf.wp_slicer.models import SliceReport
                    rep = SliceReport(
                        plugin_slug=str(kw.get("slug") or "plugin"),
                        php_files_scanned=3,
                        php_files_parsed=3,
                        parse_error_count=0,
                        total_symbols=10,
                        total_entrypoints_found=8,
                        safe_pruned_count=7,
                        no_sink_or_input_pruned_count=0,
                        candidate_slice_count=0,
                        static_reduction_pct=87.5,
                        pruned_entrypoints=[],
                        slices=[],
                    )
                    saved = rep.save(kw["out_dir"], {})
                    return rep, saved

                PhpAstRunner.slice_plugin = _offline_pkg_only_slicer  # type: ignore[method-assign]

                campaign_res = orch.run_campaign(
                    candidate_targets=[p1_dir, p2_dir, p3_dir],
                    max_plugins=3,
                    stop_on_first_novel_confirmed=True,
                    verify_in_lab=True,
                )
            finally:
                PhpAstRunner.slice_plugin = orig_slice_plugin  # type: ignore[method-assign]

            self.assertEqual(campaign_res.campaign_status, "NOVEL_BUG_CONFIRMED")
            # Plugin 1 was audited & skipped as KNOWN_DUPLICATE_SKIPPED; Plugin 2 succeeded & stopped before Plugin 3!
            self.assertEqual(campaign_res.plugins_audited, 2)
            self.assertEqual(campaign_res.plugin_runs[0]["plugin_slug"], "dup-acl-plugin")
            self.assertEqual(campaign_res.plugin_runs[0]["outcome"], "KNOWN_DUPLICATE_SKIPPED")
            self.assertEqual(campaign_res.plugin_runs[1]["plugin_slug"], "novel-acl-manager")
            self.assertEqual(campaign_res.plugin_runs[1]["outcome"], "NOVEL_CONFIRMED")
            self.assertEqual(campaign_res.winning_plugin_slug, "novel-acl-manager")
            self.assertEqual(len(campaign_res.novel_confirmed_findings), 1)
            self.assertEqual(len(campaign_res.winning_dossiers), 1)

            # Verify generated Wordfence dossier includes READY_FOR_HUMAN_REVIEW and unmodified plugin SHA-256 proof
            dossier_md_path = Path(campaign_res.winning_dossiers[0]["markdown_path"])
            self.assertTrue(dossier_md_path.is_file())
            dossier_text = dossier_md_path.read_text(encoding="utf-8")
            self.assertIn("[READY_FOR_HUMAN_REVIEW]", dossier_text)
            self.assertIn("Unmodified Vanilla Plugin Code Verified:** `True` (Tree SHA-256:", dossier_text)
            self.assertIn("custom_table_mutated:wp_tm_acls", dossier_text)

    def test_bugfix_regressions_reruns_skeptic_pause_think_json_and_blind_comments(self) -> None:
        from sf.orchestrator.config import TokenBudgetPolicy
        from sf.orchestrator.discovery import OMPModel, select_default_role_models
        from sf.orchestrator.omp_bridge import extract_first_json_object
        from sf.orchestrator.prompts import normalize_verification_spec_dict
        from sf.report.dossier import WordfenceDossierGenerator
        from sf.store.ledger import EngagementStore, STATUS_DUPLICATE_SKIPPED
        from sf.wp_slicer.models import CompactSlice, SliceReport, SymbolLookupStore

        # 1. `<think>` + DeepSeek/MiMo extra JSON snippet before final `"decision"` MUST extract final decision cleanly
        raw_think = (
            "<think>Maybe try {\"foo\": 1} first? Wait no, code checks manage_options.</think>\n"
            "```json\n{\"decision\": \"DISMISS_SAFE\", \"reason\": \"guarded\"}\n```"
        )
        self.assertEqual(extract_first_json_object(raw_think), {"decision": "DISMISS_SAFE", "reason": "guarded"})

        # 2. Gateway prefix `'opusgate/'` MUST NOT beat non-flash stronger models by falsely matching 'opus'
        ranked = select_default_role_models(
            [
                OMPModel(provider="opusgate", selector="opusgate/deepseek-v4.1-flash-free", name="DS Flash", context_window=1_000_000),
                OMPModel(provider="aihubmix", selector="aihubmix/xiaomi-mimo-v2.6-pro-free", name="MiMo Pro", context_window=1_000_000),
            ]
        )
        self.assertEqual(ranked["analyst"], "aihubmix/xiaomi-mimo-v2.6-pro-free")
        self.assertEqual(ranked["skeptic"], "opusgate/deepseek-v4.1-flash-free")

        # 3. Sub-assertion auto-healing for Flash models (SQLi canary & XSS canary & IDOR default markers)
        sql_spec = normalize_verification_spec_dict(
            {
                "actor": "unauthenticated",
                "probe_request": {"method": "GET", "path": "/wp-json/p/v1/q", "query": {"sort": "1'SF_SQL_CANARY"}},
                "assertions": {},
            },
            hypothesis_id="H-SQL-1",
            plugin_slug="demo",
            violated_invariant="sql_structure_anomaly",
        )
        self.assertEqual(sql_spec.assertions["canary_tokens"], ["1'SF_SQL_CANARY"])

        idor_spec = normalize_verification_spec_dict(
            {
                "actor": "subscriber",
                "probe_request": {"method": "GET", "path": "/wp-json/p/v1/post/4"},
                "assertions": {},
            },
            hypothesis_id="H-IDOR-1",
            plugin_slug="demo",
            violated_invariant="unauthorized_data_exposure",
        )
        self.assertTrue(len(idor_spec.assertions["forbidden_data_markers"]) >= 1)

        # 4. Inline CVE comments in target PHP source code MUST be redacted in Blind Mode rather than crashing!
        sl_with_cve_comment = CompactSlice(
            slice_id="SL-001-aabbccdd",
            plugin_slug="target-plugin",
            track="auth_priv_esc",
            severity_tier="CRITICAL",
            priority_score=95.0,
            entrypoint={"kind": "rest_route", "hook_or_route": "/wp-json/t/v1/act", "action_name": "act"},
            call_chain=["Ctrl::act"],
            reachable_sinks=[{"track": "auth_priv_esc", "sink": "update_option"}],
            reachable_sources=[{"kind": "rest_request", "source": "get_params"}],
            effective_guards={"has_strong_capability": False, "has_enforced_nonce": False},
            static_risk_flags=["UNAUTH_ENTRYPOINT"],
            code_blocks=[
                {
                    "symbol": "Ctrl::act",
                    "role": "entrypoint",
                    "file": "ctrl.php",
                    "start_line": 1,
                    "end_line": 3,
                    "code": "1 | // Fix CVE-2023-12345 partial attempt\n2 | update_option($_POST['k'], $_POST['v']);",
                }
            ],
            total_code_lines=2,
        )
        scrubbed = BlindLeakageGuard.scrub_slice_dict_for_blind_mode(sl_with_cve_comment.to_dict())
        BlindLeakageGuard.assert_blind_payload(scrubbed, allowed_tools=[])
        self.assertIn("DOC_REF_REDACTED", scrubbed["code_blocks"][0]["code"])

        # 5. Multi-run on same plugin NEVER collides on hyp_id & `@skeptic` fatal_gateway_error pauses cleanly (not SKEPTIC_REJECTED!)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lab").mkdir()
            lab_cfg = LabConfig(repo_root=root)
            lab_cfg.runtime_dir.mkdir(parents=True, exist_ok=True)
            lab_cfg.actors_file.write_text(
                json.dumps(
                    {
                        "fixtures": {"canary_option": "sf_canary_option"},
                        "actors": {
                            r: {"id": idx, "login": f"u_{idx}", "password": "pw", "role": r}
                            for idx, r in enumerate(("unauthenticated", "subscriber", "contributor", "author", "editor", "administrator"))
                        },
                    }
                ),
                encoding="utf-8",
            )
            sf_cfg = SwampFenceConfig(
                roles={
                    "orchestrator": "gwA/model-orch",
                    "analyst": "gwA/model-analyst",
                    "skeptic": "gwB/model-skeptic",
                    "verifier": "gwA/model-fast",
                    "collector": "gwA/model-fast",
                },
                require_independent_skeptic=True,
                budget=TokenBudgetPolicy(max_slices_per_plugin=5, max_tokens_per_run=50_000, max_llm_calls_per_run=10),
            )

            class _GatewayDownOnSkepticTransport:
                def __init__(self, fail_skeptic: bool, *, tag: str = "t1") -> None:
                    self.fail_skeptic = fail_skeptic
                    self._tag = tag
                    self._seq = 0

                def ask_structured(self, *, role: str, model: str, system_prompt: str, user_prompt: str, use_cache: bool = True) -> LLMResponse:
                    self._seq += 1
                    if role == "skeptic" and self.fail_skeptic:
                        return LLMResponse(
                            call_id=f"c_{self._tag}_sk_err_{self._seq}",
                            role=role,
                            model=model,
                            gateway=model.split("/")[0],
                            parsed_json=None,
                            raw_text="[OMP_ERROR] rate limited 429",
                            prompt_sha256="a" * 64,
                            response_sha256="b" * 64,
                            input_tokens=100,
                            output_tokens=0,
                            total_tokens=100,
                            latency_ms=5,
                            cached=False,
                            error="[OMP_ERROR] 429",
                            fatal_gateway_error=True,
                        )
                    parsed = (
                        {
                            "decision": "PROPOSE_HYPOTHESIS",
                            "title": "Test Flaw",
                            "severity_tier": "CRITICAL",
                            "violated_invariant": "unauthorized_state_mutation",
                            "root_cause_summary": "Missing auth check",
                            "verification_spec": {
                                "actor": "unauthenticated",
                                "probe_request": {"method": "POST", "path": "/wp-json/t/v1/act"},
                            },
                        }
                        if role.startswith("analyst")
                        else {"decision": "APPROVE_FOR_ORACLE", "reasons": ["Verified"], "refined_verification_spec": None}
                    )
                    raw = json.dumps(parsed)
                    return LLMResponse(
                        call_id=f"c_{self._tag}_{role}_{self._seq}",
                        role=role,
                        model=model,
                        gateway=model.split("/")[0],
                        parsed_json=parsed,
                        raw_text=raw,
                        prompt_sha256="c" * 64,
                        response_sha256="d" * 64,
                        input_tokens=200,
                        output_tokens=80,
                        total_tokens=280,
                        latency_ms=5,
                        cached=False,
                    )

            class _StubLab:
                config = lab_cfg
                def reset(self, *a: Any, **kw: Any) -> dict[str, Any]: return {"ok": True}
                def capture_state(self) -> dict[str, Any]: return {"users": {}, "options": {"watched": {}, "digests": {}}, "posts": {}, "custom_tables": {}, "files": {"uploads": {}, "wp_content_exec": {}}}

            report = SliceReport(
                plugin_slug="target-plugin",
                php_files_scanned=1,
                php_files_parsed=1,
                parse_error_count=0,
                total_symbols=1,
                total_entrypoints_found=1,
                safe_pruned_count=0,
                no_sink_or_input_pruned_count=0,
                candidate_slice_count=1,
                static_reduction_pct=0.0,
                pruned_entrypoints=[],
                slices=[sl_with_cve_comment],
            )
            sym_store = SymbolLookupStore({})
            orch = SwampFenceOrchestrator(
                lab_config=lab_cfg,
                sf_config=sf_cfg,
                transport=_GatewayDownOnSkepticTransport(fail_skeptic=True, tag="run1"),
                lab_manager=_StubLab(),  # type: ignore[arg-type]
            )
            r1 = orch.run_target(
                "target-plugin",
                plugin_slug="target-plugin",
                plugin_version="1.0.0",
                verify_in_lab=False,
                precomputed_slices=(report, sym_store),
            )
            self.assertEqual(r1.run_status, "GATEWAY_ERROR_PAUSED")
            store = EngagementStore.for_project(root, "target-plugin")
            self.assertEqual(store.list_hypotheses(run_id=r1.run_id, status="SKEPTIC_REJECTED"), [])

            # Run a SECOND run into the EXACT SAME engagement DB (`--resume` OR fresh run) -> zero UNIQUE constraint error!
            orch2 = SwampFenceOrchestrator(
                lab_config=lab_cfg,
                sf_config=sf_cfg,
                transport=_GatewayDownOnSkepticTransport(fail_skeptic=False, tag="run2"),
                lab_manager=_StubLab(),  # type: ignore[arg-type]
            )
            r2 = orch2.run_target(
                "target-plugin",
                plugin_slug="target-plugin",
                plugin_version="1.0.0",
                verify_in_lab=False,
                precomputed_slices=(report, sym_store),
                resume_run_id=r1.run_id,
            )
            self.assertEqual(r2.run_status, "COMPLETED")
            r3 = orch2.run_target(
                "target-plugin",
                plugin_slug="target-plugin",
                plugin_version="1.0.0",
                verify_in_lab=False,
                precomputed_slices=(report, sym_store),
            )
            self.assertEqual(r3.run_status, "COMPLETED")

        # 6. Dossier MUST NOT claim Unmodified Vanilla Plugin Code Verified = True when p_integrity is empty
        dossier_out = WordfenceDossierGenerator().render_markdown(
            {
                "hypothesis_id": "H-EMPTY",
                "run_id": "run_1",
                "plugin_slug": "demo",
                "plugin_version": "1.0",
                "status": "CONFIRMED_FINDING",
                "violated_invariant": "unauthorized_state_mutation",
                "oracle": {"passed": True, "replay_count": 2, "replay_consistent": True, "detail": {}},
                "attribution": {"analyst_call_id": "c1", "analyst_model": "m1"},
            }
        )[0]
        self.assertIn("NOT_RECORDED", dossier_out)
        self.assertNotIn("Unmodified Vanilla Plugin Code Verified:** `True`", dossier_out)

        # 7. Oracle snapshot timing: ensure_authenticated runs BEFORE before_state, and readback_request runs AFTER after_state!
        timeline: list[str] = []

        class _TimingLab:
            config = LabConfig()
            def reset(self, *a: Any, **kw: Any) -> dict[str, Any]:
                timeline.append("reset")
                return {"ok": True}
            def capture_state(self) -> dict[str, Any]:
                timeline.append("capture_state")
                return {"users": {}, "options": {"watched": {}, "digests": {}}, "posts": {}, "custom_tables": {}, "files": {"uploads": {}, "wp_content_exec": {}}}

        class _TimingClient:
            def invalidate_sessions(self) -> None:
                timeline.append("invalidate_sessions")
            def ensure_authenticated(self, actor: str) -> None:
                timeline.append(f"ensure_auth:{actor}")
            def send_probe(self, *, actor: str, method: str, path: str, **kw: Any) -> HttpProbeResponse:
                timeline.append(f"send_probe:{actor}:{path}")
                return HttpProbeResponse(
                    trace_id="sf_trace_t1" if kw.get("traced") else None,
                    actor=actor,
                    method=method,
                    url=f"http://127.0.0.1:8088{path}",
                    status_code=200,
                    elapsed_ms=5,
                    request_headers_redacted={},
                    response_headers_redacted={"Content-Type": "text/html"},
                    body_text="<html>safe</html>",
                    body_sha256="0" * 64,
                )

        class _TimingTelemetry:
            def read_trace(self, trace_id: str) -> RequestTrace:
                return RequestTrace.from_dict({"trace_id": trace_id})

        with tempfile.TemporaryDirectory() as ttmp:
            t_oracle = DeterministicOracle(_TimingLab(), client=_TimingClient(), telemetry=_TimingTelemetry())  # type: ignore[arg-type]
            t_spec = VerificationSpec(
                hypothesis_id="H-TIMING",
                plugin_slug="demo",
                invariant_class="unescaped_output_reflection",
                actor="subscriber",
                probe_request={"method": "POST", "path": "/wp-admin/admin-ajax.php"},
                readback_request={"method": "GET", "path": "/wp-admin/", "actor": "administrator"},
                assertions={"html_reflection_canary": "sf_canary_\"'><7f3a"},
            )
            t_oracle.verify(t_spec, evidence_root=Path(ttmp))

        # Verify exact sequence in replay 1: reset -> invalidate_sessions -> ensure_auth -> capture_state (before) -> send_probe (subscriber) -> capture_state (after) -> send_probe (readback admin)!
        r1_idx = timeline.index("ensure_auth:subscriber")
        self.assertEqual(timeline[r1_idx : r1_idx + 5], [
            "ensure_auth:subscriber",
            "capture_state",
            "send_probe:subscriber:/wp-admin/admin-ajax.php",
            "capture_state",
            "send_probe:administrator:/wp-admin/",
        ])


        # 8. `load_or_bootstrap(auto_discover=True)` fills blank roles even if `sf_config.json` already exists from `sf target`!
        import sf.orchestrator.config as cfg_mod

        with tempfile.TemporaryDirectory() as ctmp:
            croot = Path(ctmp)
            pre_cfg = SwampFenceConfig(active_project="my-plugin", active_target_source="my-plugin", roles={})
            pre_cfg.save(croot)
            orig_disc = cfg_mod.discover_omp_models
            try:
                cfg_mod.discover_omp_models = lambda *a, **kw: [  # type: ignore[assignment]
                    OMPModel(provider="gwA", selector="gwA/deepseek-v4.1-flash-free", name="DS Flash", context_window=1_000_000),
                    OMPModel(provider="gwB", selector="gwB/mimo-v2.6-pro-free", name="MiMo Pro", context_window=1_000_000),
                ]
                boot_cfg = SwampFenceConfig.load_or_bootstrap(croot, auto_discover=True)
            finally:
                cfg_mod.discover_omp_models = orig_disc  # type: ignore[assignment]
            self.assertEqual(boot_cfg.active_project, "my-plugin")
            self.assertEqual(boot_cfg.roles["analyst"], "gwB/mimo-v2.6-pro-free")
            self.assertEqual(boot_cfg.roles["skeptic"], "gwA/deepseek-v4.1-flash-free")

        # 9. Non-blocking campaign tolerance: broken candidate #1 yields RUN_ERROR while candidate #2 still runs!
        with tempfile.TemporaryDirectory() as mtmp:
            mroot = Path(mtmp)
            (mroot / "lab").mkdir()
            mlab_cfg = LabConfig(repo_root=mroot)
            good_p = _write_sample_wp_acl_plugin(mroot / "good-plugin", slug="good-plugin", version="1.0.0")
            bad_p = mroot / "broken-non-wp"
            bad_p.mkdir()
            (bad_p / "readme.txt").write_text("not wp", encoding="utf-8")

            m_cfg = SwampFenceConfig(
                roles={
                    "orchestrator": "gwA/ds",
                    "analyst": "gwA/ds",
                    "skeptic": "gwB/mimo",
                    "verifier": "gwA/ds",
                    "collector": "gwA/ds",
                },
                require_independent_skeptic=True,
                budget=TokenBudgetPolicy(max_slices_per_plugin=1, max_tokens_per_run=50_000, max_llm_calls_per_run=10),
            )
            morch = SwampFenceOrchestrator(
                lab_config=mlab_cfg,
                sf_config=m_cfg,
                transport=_CampaignLLMTransport(),
            )
            mcamp = morch.run_campaign(candidate_targets=[bad_p, good_p], max_plugins=2, verify_in_lab=False)
            self.assertEqual(mcamp.plugins_audited, 2)
            self.assertEqual(mcamp.plugin_runs[0]["outcome"], "RUN_ERROR")
            self.assertEqual(mcamp.plugin_runs[1]["plugin_slug"], "good-plugin")

    def test_entrypoint_ajax_spec_alignment_and_boundary_duplicate_matching(self) -> None:
        from sf.intake.wordfence import KnownAdvisory
        from sf.novelty.assessor import advisory_matches_entrypoint
        from sf.orchestrator.prompts import parse_analyst_decision, normalize_verification_spec_dict
        from sf.wp_slicer.models import CompactSlice

        ep = {
            "kind": "wp_ajax",
            "hook_or_route": "wp_ajax_tm_save_acl",
            "action_name": "tm_save_acl",
            "registered_file": "includes/class-acl-controller.php",
        }
        aligned = normalize_verification_spec_dict(
            {
                "actor": "logged_in",
                "probe_request": {
                    "method": "POST",
                    "path": "/",
                    "form": {"action": "wp_ajax_tm_save_acl", "role": "subscriber"},
                },
                "assertions": {},
            },
            hypothesis_id="H-AJAX-1",
            plugin_slug="demo",
            violated_invariant="unauthorized_state_mutation",
            entrypoint=ep,
        )
        self.assertEqual(aligned.actor, "subscriber")
        self.assertEqual(aligned.probe_request["path"], "/wp-admin/admin-ajax.php")
        self.assertEqual(aligned.probe_request["form"]["action"], "tm_save_acl")
        self.assertEqual(aligned.probe_request["form"]["role"], "subscriber")

        def _adv(title: str, cwe_id: int) -> KnownAdvisory:
            return KnownAdvisory(
                advisory_id="adv-1",
                slug="demo",
                software_type="plugin",
                title=title,
                cve="CVE-2026-11111",
                cwe_id=cwe_id,
                cwe_name="",
                cvss_score=7.5,
                cvss_rating="High",
                cvss_vector="",
                affected_ranges=[],
                patched_versions=[],
                published="",
                references=[],
            )

        save_ep = {"action_name": "save", "registered_file": "includes/class-widget.php"}
        self.assertFalse(
            advisory_matches_entrypoint(
                _adv("Demo <= 1.0 - XSS in saved fields", 79),
                save_ep,
                "unauthorized_state_mutation",
            )
        )
        self.assertFalse(
            advisory_matches_entrypoint(
                _adv("Demo <= 1.0 - XSS via save action", 79),
                save_ep,
                "unauthorized_state_mutation",
            )
        )
        self.assertTrue(
            advisory_matches_entrypoint(
                _adv("Demo <= 1.0 - Missing Authorization via save action", 862),
                save_ep,
                "unauthorized_state_mutation",
            )
        )

        slice_obj = CompactSlice(
            slice_id="SL-001-aaaa1111",
            plugin_slug="demo",
            track="auth_priv_esc",
            severity_tier="HIGH",
            priority_score=80.0,
            entrypoint=ep,
            call_chain=["TM_Acl_Controller::save_acl", "OptionRepo::write_key"],
            reachable_sinks=[{"track": "auth_priv_esc", "sink": "update_option"}],
            reachable_sources=[],
            effective_guards={"has_strong_capability": False, "has_enforced_nonce": False},
            static_risk_flags=["NO_CAPABILITY_CHECK"],
            code_blocks=[{"symbol": "TM_Acl_Controller::save_acl", "role": "entrypoint", "file": "includes/class-acl-controller.php", "start_line": 1, "end_line": 5, "code": "1 | code"}],
            total_code_lines=5,
            expandable_callees=["OptionRepo::write_key"],
        )
        expand_dec = parse_analyst_decision(
            {"decision": "EXPAND_SYMBOL", "symbol": "write_key", "reason": "helper guard check"},
            hypothesis_id="H-AJAX-1",
            slice_obj=slice_obj,
            allow_expansion=True,
        )
        self.assertEqual(expand_dec.expand_symbol, "OptionRepo::write_key")

    def test_bounded_oracle_feedback_spec_repair_confirms_missed_ajax_handler(self) -> None:
        from sf.oracle.evaluator import OracleResult
        from sf.wp_slicer.models import CompactSlice, SliceReport, SymbolLookupStore

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lab").mkdir()
            lab_cfg = LabConfig(repo_root=root)
            lab_cfg.runtime_dir.mkdir(parents=True, exist_ok=True)
            lab_cfg.actors_file.write_text(
                json.dumps(
                    {
                        "fixtures": {"canary_option": "sf_canary_option"},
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
                    "orchestrator": "gwA/orch",
                    "analyst": "gwA/analyst",
                    "skeptic": "gwB/skeptic",
                    "verifier": "gwA/fast",
                    "collector": "gwA/fast",
                },
                require_independent_skeptic=True,
                budget=TokenBudgetPolicy(max_slices_per_plugin=1, max_tokens_per_run=50_000, max_llm_calls_per_run=20),
            )

            sl = CompactSlice(
                slice_id="SL-001-eeee1111",
                plugin_slug="demo-plugin",
                track="auth_priv_esc",
                severity_tier="HIGH",
                priority_score=90.0,
                entrypoint={
                    "kind": "wp_ajax",
                    "hook_or_route": "wp_ajax_tm_save_acl",
                    "action_name": "tm_save_acl",
                    "callback": "TM_Acl_Controller::save_acl",
                    "registered_file": "includes/class-acl-controller.php",
                },
                call_chain=["TM_Acl_Controller::save_acl"],
                reachable_sinks=[{"track": "auth_priv_esc", "sink": "update_option"}],
                reachable_sources=[{"kind": "superglobal", "source": "$_POST", "param": "role"}],
                effective_guards={"has_strong_capability": False, "has_enforced_nonce": False},
                static_risk_flags=["NO_CAPABILITY_CHECK"],
                code_blocks=[{"symbol": "TM_Acl_Controller::save_acl", "role": "entrypoint", "file": "includes/class-acl-controller.php", "start_line": 1, "end_line": 5, "code": "1 | code"}],
                total_code_lines=5,
            )
            report = SliceReport(
                plugin_slug="demo-plugin",
                php_files_scanned=1,
                php_files_parsed=1,
                parse_error_count=0,
                total_symbols=2,
                total_entrypoints_found=1,
                safe_pruned_count=0,
                no_sink_or_input_pruned_count=0,
                candidate_slice_count=1,
                static_reduction_pct=0.0,
                pruned_entrypoints=[],
                slices=[sl],
            )
            sym_store = SymbolLookupStore({})

            class _RepairTransport:
                def __init__(self) -> None:
                    self.roles: list[str] = []

                def ask_structured(self, *, role, model, system_prompt, user_prompt, use_cache=True):
                    self.roles.append(role)
                    payload = json.loads(user_prompt)
                    if role == "analyst":
                        spec = {
                            "actor": "logged_in",
                            "probe_request": {
                                "method": "POST",
                                "path": "/",
                                "form": {"action": "wp_ajax_tm_save_acl"},
                            },
                            "assertions": {},
                        }
                        dec = {
                            "decision": "PROPOSE_HYPOTHESIS",
                            "title": "demo-plugin - Unauthenticated ACL Save",
                            "severity_tier": "HIGH",
                            "violated_invariant": "unauthorized_state_mutation",
                            "root_cause_summary": "save_acl lacks current_user_can check",
                            "verification_spec": spec,
                        }
                    elif role == "skeptic":
                        dec = {
                            "decision": "APPROVE_FOR_ORACLE",
                            "reasons": ["save_acl has no capability guard"],
                            "refined_verification_spec": None,
                        }
                    elif role == "analyst_repair":
                        self.assert_is_repair(payload)
                        spec = {
                            "actor": "subscriber",
                            "probe_request": {
                                "method": "POST",
                                "path": "/wp-admin/admin-ajax.php",
                                "form": {"action": "tm_save_acl", "role": "subscriber"},
                            },
                            "assertions": {},
                        }
                        dec = {
                            "decision": "PROPOSE_HYPOTHESIS",
                            "title": "demo-plugin - Unauthenticated ACL Save",
                            "severity_tier": "HIGH",
                            "violated_invariant": "unauthorized_state_mutation",
                            "root_cause_summary": "save_acl lacks current_user_can check",
                            "verification_spec": spec,
                        }
                    else:
                        raise AssertionError(f"unexpected role: {role}")
                    raw = json.dumps(dec)
                    return LLMResponse(
                        call_id=f"call_{len(self.roles):03d}",
                        role=role,
                        model=model,
                        gateway=model.split("/")[0],
                        raw_text=raw,
                        parsed_json=dec,
                        prompt_sha256="a" * 64,
                        response_sha256="b" * 64,
                        input_tokens=100,
                        output_tokens=50,
                        total_tokens=150,
                        latency_ms=5,
                        cached=False,
                    )

                @staticmethod
                def assert_is_repair(payload: dict[str, Any]) -> None:
                    assert payload.get("repair_round") is True
                    diag = (payload.get("oracle_feedback") or {}).get("diagnostics") or {}
                    assert diag.get("http_status") == 400
                    route = diag.get("route") or {}
                    assert route.get("ajax_has_priv_hook") is True

            class _RepairOracle:
                def __init__(self) -> None:
                    self.calls = 0

                def verify(self, spec, *, evidence_root):
                    self.calls += 1
                    form = spec.probe_request.get("form") or {}
                    ok = (
                        str(spec.probe_request.get("path") or "") == "/wp-admin/admin-ajax.php"
                        and form.get("action") == "tm_save_acl"
                        and form.get("role") == "subscriber"
                        and spec.actor == "subscriber"
                    )
                    hdir = Path(evidence_root) / spec.hypothesis_id
                    hdir.mkdir(parents=True, exist_ok=True)
                    refs: list[dict[str, str]] = []
                    sig = "a1b2c3d4" if ok else "SAFE"
                    for role, fname, content in (
                        ("verification_spec", "verification_spec.json", {"hypothesis_id": spec.hypothesis_id}),
                        ("replay_01", "replay_01.json", {"replay_index": 1, "violated": ok, "signature": sig}),
                        ("replay_02", "replay_02.json", {"replay_index": 2, "violated": ok, "signature": sig}),
                    ):
                        raw = json.dumps(content, sort_keys=True).encode("utf-8")
                        (hdir / fname).write_bytes(raw)
                        refs.append({"role": role, "file": fname, "sha256": hashlib.sha256(raw).hexdigest()})
                    manifest_raw = json.dumps(
                        {"hypothesis_id": spec.hypothesis_id, "artifacts": refs},
                        sort_keys=True,
                    ).encode("utf-8")
                    (hdir / "manifest.json").write_bytes(manifest_raw)
                    return OracleResult(
                        hypothesis_id=spec.hypothesis_id,
                        plugin_slug=spec.plugin_slug,
                        invariant_class=spec.invariant_class,
                        actor=spec.actor,
                        passed=ok,
                        verdict="CONFIRMED_VIOLATION" if ok else "SAFE_OR_BLOCKED",
                        replay_count=2,
                        replay_consistent=True,
                        violation_signatures=[sig, sig],
                        signals=["option_modified:sf_canary_option"] if ok else [],
                        evidence_dir=str(hdir),
                        manifest_sha256=hashlib.sha256(manifest_raw).hexdigest(),
                        evidence_refs=refs,
                        plugin_integrity={"plugin_unmodified_verified": True, "plugin_tree_sha256": "f" * 64},
                        diagnostics={
                            "http_status": 200 if ok else 400,
                            "route": {
                                "is_ajax": True,
                                "ajax_action": "tm_save_acl",
                                "ajax_has_priv_hook": True,
                                "ajax_has_nopriv_hook": False,
                            },
                        },
                    )

            transport = _RepairTransport()
            oracle = _RepairOracle()
            orch = SwampFenceOrchestrator(
                lab_config=lab_cfg,
                sf_config=sf_cfg,
                transport=transport,
                oracle=oracle,  # type: ignore[arg-type]
            )
            res = orch.run_target(
                "demo-plugin",
                plugin_slug="demo-plugin",
                plugin_version="1.0.0",
                verify_in_lab=True,
                precomputed_slices=(report, sym_store),
            )

            self.assertEqual(oracle.calls, 2)
            self.assertEqual(transport.roles, ["analyst", "skeptic", "analyst_repair"])
            self.assertEqual(res.run_status, "COMPLETED")
            self.assertEqual(len(res.confirmed_findings), 1)
            finding = res.confirmed_findings[0]
            self.assertEqual(finding["verification_spec"]["actor"], "subscriber")
            self.assertEqual(finding["verification_spec"]["probe_request"]["form"]["action"], "tm_save_acl")
            self.assertEqual(finding["verification_spec"]["probe_request"]["form"]["role"], "subscriber")
            self.assertEqual(finding["oracle"]["attempts"], 2)

    def test_deterministic_fallback_reaches_lab_when_analyst_dismisses_high_signal_slice(self) -> None:
        from sf.oracle.evaluator import OracleResult
        from sf.wp_slicer.models import CompactSlice, SliceReport, SymbolLookupStore

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lab").mkdir()
            lab_cfg = LabConfig(repo_root=root)
            lab_cfg.runtime_dir.mkdir(parents=True, exist_ok=True)
            lab_cfg.actors_file.write_text(
                json.dumps(
                    {
                        "fixtures": {"canary_option": "sf_canary_option"},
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
                    "orchestrator": "gwA/orch",
                    "analyst": "gwA/analyst",
                    "skeptic": "gwB/skeptic",
                    "verifier": "gwA/fast",
                    "collector": "gwA/fast",
                },
                require_independent_skeptic=True,
                budget=TokenBudgetPolicy(
                    max_slices_per_plugin=1,
                    max_tokens_per_run=50_000,
                    max_llm_calls_per_run=20,
                    max_seconds_per_plugin=0.0,
                ),
            )

            sl = CompactSlice(
                slice_id="SL-001-feed0001",
                plugin_slug="demo-plugin",
                track="auth_priv_esc",
                severity_tier="CRITICAL",
                priority_score=95.0,
                entrypoint={
                    "kind": "rest_route",
                    "hook_or_route": "/wp-json/tm/v1/acl-import",
                    "action_name": "/wp-json/tm/v1/acl-import",
                    "default_auth": "unauthenticated",
                    "callback": "TM_Acl_Controller::import_acl",
                    "permission_callback": "__return_true",
                    "registered_file": "includes/class-acl-controller.php",
                },
                call_chain=["TM_Acl_Controller::import_acl"],
                reachable_sinks=[{"track": "auth_priv_esc", "sink": "$wpdb->update"}],
                reachable_sources=[],
                effective_guards={
                    "has_strong_capability": False,
                    "has_any_enforced_capability": False,
                    "has_enforced_nonce": False,
                },
                static_risk_flags=[
                    "UNAUTH_ENTRYPOINT",
                    "REST_PERMISSION_RETURN_TRUE",
                    "NO_CAPABILITY_CHECK",
                ],
                code_blocks=[
                    {
                        "symbol": "TM_Acl_Controller::import_acl",
                        "role": "entrypoint",
                        "file": "includes/class-acl-controller.php",
                        "start_line": 1,
                        "end_line": 8,
                        "code": (
                            "1 | public static function import_acl($request) {\n"
                            "2 |     $role = $request->get_param('role');\n"
                            "3 |     $policy = $request->get_param('policy');\n"
                            "4 |     TM_Acl_Repo::write_acl_row($role, $policy);\n"
                            "5 | }"
                        ),
                    }
                ],
                total_code_lines=5,
            )
            report = SliceReport(
                plugin_slug="demo-plugin",
                php_files_scanned=1,
                php_files_parsed=1,
                parse_error_count=0,
                total_symbols=2,
                total_entrypoints_found=1,
                safe_pruned_count=0,
                no_sink_or_input_pruned_count=0,
                candidate_slice_count=1,
                static_reduction_pct=0.0,
                pruned_entrypoints=[],
                slices=[sl],
            )
            sym_store = SymbolLookupStore({})

            class _DismissTransport:
                def __init__(self) -> None:
                    self.roles: list[str] = []

                def ask_structured(self, *, role, model, system_prompt, user_prompt, use_cache=True):
                    self.roles.append(role)
                    if role == "analyst":
                        dec = {"decision": "DISMISS_SAFE", "reason": "model judged the route safe"}
                    elif role == "skeptic":
                        dec = {
                            "decision": "APPROVE_FOR_ORACLE",
                            "reasons": ["REST permission_callback is __return_true without capability guard"],
                            "refined_verification_spec": None,
                        }
                    else:
                        raise AssertionError(f"unexpected role: {role}")
                    raw = json.dumps(dec)
                    return LLMResponse(
                        call_id=f"dismiss_{len(self.roles):03d}",
                        role=role,
                        model=model,
                        gateway=model.split("/")[0],
                        raw_text=raw,
                        parsed_json=dec,
                        prompt_sha256="a" * 64,
                        response_sha256="b" * 64,
                        input_tokens=100,
                        output_tokens=50,
                        total_tokens=150,
                        latency_ms=5,
                        cached=False,
                    )

            class _FallbackOracle:
                def __init__(self) -> None:
                    self.calls = 0

                def verify(self, spec, *, evidence_root):
                    self.calls += 1
                    body = spec.probe_request.get("json_body") or {}
                    ok = (
                        str(spec.probe_request.get("path") or "") == "/wp-json/tm/v1/acl-import"
                        and spec.actor == "unauthenticated"
                        and body.get("role") == "sf_probe_marker"
                        and body.get("policy") == "sf_probe_marker"
                    )
                    hdir = Path(evidence_root) / spec.hypothesis_id
                    hdir.mkdir(parents=True, exist_ok=True)
                    refs: list[dict[str, str]] = []
                    sig = "fallback12345678" if ok else "SAFE"
                    for role, fname, content in (
                        ("verification_spec", "verification_spec.json", {"hypothesis_id": spec.hypothesis_id}),
                        ("replay_01", "replay_01.json", {"replay_index": 1, "violated": ok, "signature": sig}),
                        ("replay_02", "replay_02.json", {"replay_index": 2, "violated": ok, "signature": sig}),
                    ):
                        raw = json.dumps(content, sort_keys=True).encode("utf-8")
                        (hdir / fname).write_bytes(raw)
                        refs.append({"role": role, "file": fname, "sha256": hashlib.sha256(raw).hexdigest()})
                    manifest_raw = json.dumps(
                        {"hypothesis_id": spec.hypothesis_id, "artifacts": refs},
                        sort_keys=True,
                    ).encode("utf-8")
                    (hdir / "manifest.json").write_bytes(manifest_raw)
                    return OracleResult(
                        hypothesis_id=spec.hypothesis_id,
                        plugin_slug=spec.plugin_slug,
                        invariant_class=spec.invariant_class,
                        actor=spec.actor,
                        passed=ok,
                        verdict="CONFIRMED_VIOLATION" if ok else "SAFE_OR_BLOCKED",
                        replay_count=2,
                        replay_consistent=True,
                        violation_signatures=[sig, sig],
                        signals=["custom_table_mutated:wp_tm_acls"] if ok else [],
                        evidence_dir=str(hdir),
                        manifest_sha256=hashlib.sha256(manifest_raw).hexdigest(),
                        evidence_refs=refs,
                        plugin_integrity={"plugin_unmodified_verified": True, "plugin_tree_sha256": "f" * 64},
                    )

            transport = _DismissTransport()
            oracle = _FallbackOracle()
            orch = SwampFenceOrchestrator(
                lab_config=lab_cfg,
                sf_config=sf_cfg,
                transport=transport,
                oracle=oracle,  # type: ignore[arg-type]
            )
            res = orch.run_target(
                "demo-plugin",
                plugin_slug="demo-plugin",
                plugin_version="1.0.0",
                verify_in_lab=True,
                precomputed_slices=(report, sym_store),
            )

            self.assertEqual(oracle.calls, 1)
            self.assertEqual(transport.roles, ["analyst", "skeptic"])
            self.assertEqual(res.run_status, "COMPLETED")
            self.assertEqual(len(res.confirmed_findings), 1)
            finding = res.confirmed_findings[0]
            self.assertEqual(finding["violated_invariant"], "unauthorized_state_mutation")
            self.assertEqual(finding["verification_spec"]["actor"], "unauthenticated")
            body = finding["verification_spec"]["probe_request"]["json_body"]
            self.assertEqual(body["role"], "sf_probe_marker")
            self.assertEqual(body["policy"], "sf_probe_marker")
            self.assertEqual(finding["oracle"]["replay_count"], 2)
            self.assertEqual(res.summary["budget_usage"]["llm_calls_made"], 2)
            self.assertEqual(res.summary["budget_usage"]["tokens_used"], 300)


if __name__ == "__main__":
    unittest.main()
