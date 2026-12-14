"""Invariant & regression tests for Swamp Fence Phase 2 (Intake, Wordfence Index, Patch-Diff, & AST Slicer)."""

from __future__ import annotations

import stat
import tempfile
import unittest
import zipfile
from pathlib import Path

from sf.intake.patch_diff import PatchDiffAnalyzer
from sf.intake.wordfence import WordfenceAdvisoryIndex, is_version_in_range, php_version_compare
from sf.intake.wp_org import IntakeError, safe_extract_zip
from sf.wp_slicer.analyzer import StaticSliceAnalyzer
from sf.wp_slicer.models import SymbolLookupStore


class Phase2IntakeAndSlicerTests(unittest.TestCase):
    def test_safe_extract_zip_blocks_zip_slip_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Zip-slip traversal
            slip_zip = root / "slip.zip"
            with zipfile.ZipFile(slip_zip, "w") as zf:
                zf.writestr("../../outside.php", "<?php echo 1;")
            with self.assertRaises(IntakeError):
                safe_extract_zip(slip_zip, root / "out1")

            # 2. POSIX symlink inside archive
            sym_zip = root / "symlink.zip"
            with zipfile.ZipFile(sym_zip, "w") as zf:
                info = zipfile.ZipInfo("my-plugin/link.php")
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, "/etc/passwd")
            with self.assertRaises(IntakeError):
                safe_extract_zip(sym_zip, root / "out2")

            # 3. Clean standard WordPress plugin zip returns top-level plugin folder
            ok_zip = root / "clean.zip"
            with zipfile.ZipFile(ok_zip, "w") as zf:
                zf.writestr("clean-plugin/clean-plugin.php", "<?php // ok")
                zf.writestr("clean-plugin/inc/helper.php", "<?php // helper")
            extracted = safe_extract_zip(ok_zip, root / "out3")
            self.assertEqual(extracted.name, "clean-plugin")
            self.assertTrue((extracted / "inc" / "helper.php").is_file())

    def test_php_version_compare_and_wordfence_sqlite_dedup(self) -> None:
        self.assertEqual(php_version_compare("1.10.0", "1.9.0"), 1)
        self.assertEqual(php_version_compare("2.0", "2.0.0"), 0)
        self.assertEqual(php_version_compare("2.0-beta1", "2.0"), -1)
        self.assertEqual(php_version_compare("2.0-rc1", "2.0-beta9"), 1)
        self.assertEqual(php_version_compare("2.0-pl1", "2.0"), 1)
        self.assertTrue(is_version_in_range("1.4.2", from_version="*", to_version="1.4.2", to_inclusive=True))
        self.assertFalse(is_version_in_range("1.4.3", from_version="*", to_version="1.4.2", to_inclusive=True))

        with tempfile.TemporaryDirectory() as tmp:
            idx = WordfenceAdvisoryIndex(Path(tmp) / "wf.sqlite3")
            sample_feed = {
                "8fd32100-aaaa-bbbb-cccc-111122223333": {
                    "id": "8fd32100-aaaa-bbbb-cccc-111122223333",
                    "title": "Sample Form <= 2.3.1 - Unauthenticated Privilege Escalation",
                    "cve": "CVE-2026-99999",
                    "cwe": {"id": 862, "name": "Missing Authorization"},
                    "cvss": {"score": 9.8, "rating": "Critical", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                    "published": "2026-10-01 00:00:00",
                    "references": ["https://www.wordfence.com/threat-intel/vulnerabilities/id/8fd32100"],
                    "software": [
                        {
                            "type": "plugin",
                            "name": "Sample Form",
                            "slug": "sample-form",
                            "affected_versions": {
                                "<= 2.3.1": {
                                    "from_version": "*",
                                    "from_inclusive": True,
                                    "to_version": "2.3.1",
                                    "to_inclusive": True,
                                }
                            },
                            "patched_versions": ["2.3.2"],
                        }
                    ],
                }
            }
            stats = idx.ingest_payload(sample_feed)
            self.assertEqual(stats["software_advisory_rows_upserted"], 1)

            vuln_hits = idx.lookup_plugin("sample-form", version="2.3.0")
            self.assertEqual(len(vuln_hits), 1)
            self.assertEqual(vuln_hits[0].cve, "CVE-2026-99999")

            patched_hits = idx.lookup_plugin("sample-form", version="2.3.2")
            self.assertEqual(len(patched_hits), 0)

    def test_patch_diff_detects_security_fix_and_sibling_variants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            old_dir = base / "v1"
            new_dir = base / "v2"
            (old_dir / "inc").mkdir(parents=True)
            (new_dir / "inc").mkdir(parents=True)

            old_ajax = (
                "<?php\n"
                "class Settings_Ajax {\n"
                "    public function save_main() {\n"
                "        update_option('my_opt', $_POST['v']);\n"
                "    }\n"
                "    public function import_json() {\n"
                "        update_option('my_opt', $_POST['json']);\n"
                "    }\n"
                "}\n"
            )
            new_ajax = (
                "<?php\n"
                "class Settings_Ajax {\n"
                "    public function save_main() {\n"
                "        check_ajax_referer('my_nonce');\n"
                "        if (!current_user_can('manage_options')) { wp_die(); }\n"
                "        update_option('my_opt', sanitize_text_field($_POST['v']));\n"
                "    }\n"
                "    public function import_json() {\n"
                "        update_option('my_opt', $_POST['json']);\n"
                "    }\n"
                "}\n"
            )
            sibling_export = "<?php\nclass Export_Ajax { public function run() {} }\n"

            (old_dir / "inc" / "ajax.php").write_text(old_ajax, encoding="utf-8")
            (new_dir / "inc" / "ajax.php").write_text(new_ajax, encoding="utf-8")
            (old_dir / "inc" / "export.php").write_text(sibling_export, encoding="utf-8")
            (new_dir / "inc" / "export.php").write_text(sibling_export, encoding="utf-8")

            rep = PatchDiffAnalyzer().analyze(old_dir, new_dir)
            self.assertEqual(len(rep.security_patched_functions), 1)
            delta = rep.security_patched_functions[0]
            self.assertEqual(delta.function_name, "save_main")
            self.assertIn("capability_check", delta.added_guards)
            self.assertIn("nonce_check", delta.added_guards)
            self.assertIn("import_json", delta.unpatched_siblings_in_file)
            self.assertIn("inc/ajax.php", rep.variant_boost_files)
            self.assertIn("inc/export.php", rep.variant_boost_files)

    def test_static_slice_analyzer_prunes_safe_and_scores_multihop_criticals(self) -> None:
        ast_inventory = {
            "ok": True,
            "php_files_scanned": 4,
            "php_files_parsed": 4,
            "parse_error_count": 0,
            "entrypoints": [
                # 1. Safe admin endpoint (strong cap via helper + enforced nonce) -> MUST BE PRUNED
                {
                    "kind": "wp_ajax",
                    "hook_or_route": "wp_ajax_safe_admin_save",
                    "action_name": "safe_admin_save",
                    "http_methods": ["POST"],
                    "default_auth": "authenticated",
                    "callback": "AdminCtrl::safe_save",
                    "permission_callback": None,
                    "registered_file": "inc/admin.php",
                    "registered_line": 10,
                },
                # 2. Benign init lifecycle hook with zero user input -> MUST BE PRUNED
                {
                    "kind": "wp_lifecycle_public",
                    "hook_or_route": "init",
                    "action_name": "init",
                    "http_methods": ["GET", "POST"],
                    "default_auth": "unauthenticated",
                    "callback": "Boot::on_init",
                    "permission_callback": None,
                    "registered_file": "plugin.php",
                    "registered_line": 15,
                },
                # 3. Unauthenticated REST route (__return_true) -> 3-hop arbitrary option update -> CRITICAL
                {
                    "kind": "rest_route",
                    "hook_or_route": "/wp-json/vuln/v1/config",
                    "action_name": "/wp-json/vuln/v1/config",
                    "http_methods": ["POST"],
                    "default_auth": "unauthenticated",
                    "callback": "RestCtrl::update_cfg",
                    "permission_callback": "__return_true",
                    "registered_file": "inc/rest.php",
                    "registered_line": 22,
                },
                # 4. Authenticated AJAX with is_admin() trap + ignored wp_verify_nonce + post-prepare SQL concat -> HIGH/CRITICAL
                {
                    "kind": "wp_ajax",
                    "hook_or_route": "wp_ajax_query_items",
                    "action_name": "query_items",
                    "http_methods": ["GET", "POST"],
                    "default_auth": "authenticated",
                    "callback": "ReportCtrl::ajax_query",
                    "permission_callback": None,
                    "registered_file": "inc/report.php",
                    "registered_line": 12,
                },
            ],
            "symbols": {
                "AdminCtrl::verify_admin": {
                    "id": "AdminCtrl::verify_admin",
                    "kind": "method",
                    "class": "AdminCtrl",
                    "file": "inc/admin.php",
                    "start_line": 20,
                    "end_line": 26,
                    "sources": [],
                    "guards": [
                        {"kind": "nonce", "function": "check_ajax_referer", "action": "adm", "enforced": True, "line": 21},
                        {"kind": "capability", "function": "current_user_can", "capability": "manage_options", "is_strong": True, "enforced": True, "line": 22},
                    ],
                    "sinks": [],
                    "calls": [],
                    "flags": [],
                    "code": "  20 | private function verify_admin() { check_ajax_referer('adm'); if (!current_user_can('manage_options')) wp_die(); }",
                },
                "AdminCtrl::safe_save": {
                    "id": "AdminCtrl::safe_save",
                    "kind": "method",
                    "class": "AdminCtrl",
                    "file": "inc/admin.php",
                    "start_line": 28,
                    "end_line": 33,
                    "sources": [{"kind": "superglobal", "source": "$_POST", "param": "title", "line": 30}],
                    "guards": [{"kind": "sanitizer", "function": "sanitize_text_field", "enforced": True, "line": 30}],
                    "sinks": [{"track": "auth_priv_esc", "sink": "update_option", "target_key": "fixed_plugin_title", "dynamic_key": False, "line": 31}],
                    "calls": ["AdminCtrl::verify_admin"],
                    "flags": [],
                    "code": "  28 | public function safe_save() { $this->verify_admin(); update_option('fixed_plugin_title', sanitize_text_field($_POST['title'])); }",
                },
                "Boot::on_init": {
                    "id": "Boot::on_init",
                    "kind": "method",
                    "class": "Boot",
                    "file": "plugin.php",
                    "start_line": 20,
                    "end_line": 24,
                    "sources": [],
                    "guards": [],
                    "sinks": [{"track": "auth_priv_esc", "sink": "add_option", "target_key": "plugin_installed_ver", "dynamic_key": False, "line": 22}],
                    "calls": [],
                    "flags": [],
                    "code": "  20 | public function on_init() { add_option('plugin_installed_ver', '1.0.0'); }",
                },
                "RestCtrl::update_cfg": {
                    "id": "RestCtrl::update_cfg",
                    "kind": "method",
                    "class": "RestCtrl",
                    "file": "inc/rest.php",
                    "start_line": 30,
                    "end_line": 36,
                    "sources": [{"kind": "rest_request", "source": "get_params", "param": "*", "line": 31}],
                    "guards": [],
                    "sinks": [],
                    "calls": ["ConfigService::apply_bulk"],
                    "flags": [],
                    "code": "  30 | public function update_cfg($req) { return $this->svc->apply_bulk($req->get_params()); }",
                },
                "ConfigService::apply_bulk": {
                    "id": "ConfigService::apply_bulk",
                    "kind": "method",
                    "class": "ConfigService",
                    "file": "inc/service.php",
                    "start_line": 10,
                    "end_line": 16,
                    "sources": [],
                    "guards": [],
                    "sinks": [],
                    "calls": ["OptionRepo::write_key"],
                    "flags": [],
                    "code": "  10 | public function apply_bulk($items) { foreach ($items as $k => $v) { OptionRepo::write_key($k, $v); } }",
                },
                "OptionRepo::write_key": {
                    "id": "OptionRepo::write_key",
                    "kind": "method",
                    "class": "OptionRepo",
                    "file": "inc/repo.php",
                    "start_line": 5,
                    "end_line": 9,
                    "sources": [],
                    "guards": [],
                    "sinks": [{"track": "auth_priv_esc", "sink": "update_option", "target_key": "<dynamic>", "dynamic_key": True, "line": 7}],
                    "calls": [],
                    "flags": ["ARBITRARY_OPTION_KEY"],
                    "code": "   5 | public static function write_key($k, $v) { update_option($k, $v); }",
                },
                "ReportCtrl::ajax_query": {
                    "id": "ReportCtrl::ajax_query",
                    "kind": "method",
                    "class": "ReportCtrl",
                    "file": "inc/report.php",
                    "start_line": 18,
                    "end_line": 28,
                    "sources": [{"kind": "superglobal", "source": "$_GET", "param": "orderby", "line": 22}],
                    "guards": [
                        {"kind": "weak_context_check", "function": "is_admin", "enforced": True, "line": 19},
                        {"kind": "nonce", "function": "wp_verify_nonce", "action": "rep", "enforced": False, "line": 20},
                    ],
                    "sinks": [],
                    "calls": ["ReportRepo::fetch_rows"],
                    "flags": ["IGNORED_NONCE_RETURN"],
                    "code": "  18 | public function ajax_query() { if (!is_admin()) return; wp_verify_nonce($_GET['n'], 'rep'); ReportRepo::fetch_rows($_GET['orderby']); }",
                },
                "ReportRepo::fetch_rows": {
                    "id": "ReportRepo::fetch_rows",
                    "kind": "method",
                    "class": "ReportRepo",
                    "file": "inc/report.php",
                    "start_line": 35,
                    "end_line": 42,
                    "sources": [],
                    "guards": [{"kind": "sql_prepare", "function": "$wpdb->prepare", "enforced": True, "line": 37}],
                    "sinks": [{"track": "sqli", "sink": "$wpdb->get_results", "is_prepared": False, "direct_input": False, "line": 39}],
                    "calls": [],
                    "flags": ["POST_PREPARE_SQL_CONCAT", "RAW_WPDB_QUERY"],
                    "code": "  35 | public static function fetch_rows($ob) { global $wpdb; $sql = $wpdb->prepare('SELECT * FROM t WHERE a=%d', 1); $sql .= ' ORDER BY ' . $ob; return $wpdb->get_results($sql); }",
                },
            },
        }

        analyzer = StaticSliceAnalyzer()
        report = analyzer.analyze_inventory(ast_inventory, plugin_slug="test-suite-plugin")

        self.assertEqual(report.total_entrypoints_found, 4)
        self.assertEqual(report.safe_pruned_count, 1)
        self.assertEqual(report.no_sink_or_input_pruned_count, 1)
        self.assertEqual(report.candidate_slice_count, 2)
        self.assertAlmostEqual(report.static_reduction_pct, 50.0)

        top_slice = report.slices[0]
        self.assertEqual(top_slice.severity_tier, "CRITICAL")
        self.assertEqual(top_slice.track, "auth_priv_esc")
        self.assertEqual(
            top_slice.call_chain,
            ["RestCtrl::update_cfg", "ConfigService::apply_bulk", "OptionRepo::write_key"],
        )
        self.assertIn("REST_PERMISSION_RETURN_TRUE", top_slice.static_risk_flags)
        self.assertIn("ARBITRARY_OPTION_KEY", top_slice.static_risk_flags)

        second_slice = report.slices[1]
        self.assertEqual(second_slice.track, "sqli")
        self.assertIn("IS_ADMIN_TRAP", second_slice.static_risk_flags)
        self.assertIn("IGNORED_NONCE_RETURN", second_slice.static_risk_flags)
        self.assertIn("POST_PREPARE_SQL_CONCAT", second_slice.static_risk_flags)

        # Verify atomic persistence & O(1) SymbolLookupStore
        with tempfile.TemporaryDirectory() as tmp:
            saved = report.save(Path(tmp), ast_inventory["symbols"])
            store = SymbolLookupStore.from_file(Path(saved["symbol_index_path"]))
            expanded = store.expand_symbol("OptionRepo::write_key")
            self.assertIsNotNone(expanded)
            assert expanded is not None
            self.assertEqual(expanded["file"], "inc/repo.php")


if __name__ == "__main__":
    unittest.main()
