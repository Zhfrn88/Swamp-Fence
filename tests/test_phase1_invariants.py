"""Invariant tests for Swamp Fence Phase 1 (Firewall, Secret Generation, StateDiff, and Oracle Rules)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sf.errors import ScopeViolationError
from sf.lab.config import LabConfig
from sf.oracle.client import GuardedLocalClient, HttpProbeResponse, redact_headers
from sf.oracle.evaluator import DeterministicOracle, VerificationSpec
from sf.oracle.telemetry import RequestTrace, compute_state_diff


class Phase1InvariantTests(unittest.TestCase):
    def test_loopback_firewall_blocks_external_and_wrong_port(self) -> None:
        cfg = LabConfig(wp_host="127.0.0.1", wp_port=8088)
        client = GuardedLocalClient(config=cfg)

        self.assertEqual(
            client._validate_target_url("/wp-admin/admin-ajax.php"),
            "http://127.0.0.1:8088/wp-admin/admin-ajax.php",
        )
        for forbidden in (
            "https://wordpress.org/plugins/",
            "http://192.168.1.10:8088/wp-login.php",
            "http://127.0.0.1:9000/wp-admin/",
            "https://127.0.0.1:8088/wp-login.php",
            "http://evil.example.com:8088/",
        ):
            with self.subTest(url=forbidden):
                with self.assertRaises(ScopeViolationError):
                    client._validate_target_url(forbidden)

    def test_non_loopback_lab_config_rejected(self) -> None:
        with self.assertRaises(ScopeViolationError):
            LabConfig(wp_host="10.0.0.5", wp_port=8088)

    def test_env_generator_creates_high_entropy_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lab").mkdir(parents=True)
            cfg = LabConfig(repo_root=root, wp_port=8099)
            env_map = cfg.ensure_env_file()
            self.assertEqual(env_map["SF_WP_PORT"], "8099")
            self.assertGreaterEqual(len(env_map["SF_LAB_SECRET"]), 32)
            self.assertEqual(cfg.load_lab_secret(), env_map["SF_LAB_SECRET"])

    def test_sensitive_header_redaction(self) -> None:
        redacted = redact_headers(
            {
                "Cookie": "wordpress_logged_in_abc=secret_session_value",
                "X-SF-Lab-Secret": "top_secret_lab_key",
                "User-Agent": "SwampFence-LocalOracle/0.1",
            }
        )
        self.assertIn("[REDACTED sha256:", redacted["Cookie"])
        self.assertIn("[REDACTED sha256:", redacted["X-SF-Lab-Secret"])
        self.assertNotIn("secret_session_value", redacted["Cookie"])
        self.assertEqual(redacted["User-Agent"], "SwampFence-LocalOracle/0.1")

    def test_verification_spec_enforces_minimum_two_replays(self) -> None:
        with self.assertRaises(ValueError):
            VerificationSpec(
                hypothesis_id="H-001",
                plugin_slug="vuln-plugin",
                invariant_class="unauthorized_state_mutation",
                actor="subscriber",
                probe_request={"method": "POST", "path": "/wp-admin/admin-ajax.php"},
                min_replays=1,
            )

    def test_sql_structure_anomaly_distinguishes_prepared_vs_raw(self) -> None:
        canary = "1'SF_SQL_CANARY"

        prepared_trace = RequestTrace.from_dict(
            {
                "trace_id": "sf_prep_01",
                "sql_queries": [
                    {
                        "sql": "SELECT * FROM wp_items WHERE code = '1\\'SF_SQL_CANARY'",
                        "caller": {"origin": "plugin", "slug": "shop-plugin", "file": "inc/db.php", "line": 42},
                    }
                ],
                "db_last_error": "",
            }
        )
        anomalous_ok, _ = prepared_trace.detect_sql_structure_anomaly([canary], plugin_slug="shop-plugin")
        self.assertFalse(anomalous_ok)

        raw_concat_trace = RequestTrace.from_dict(
            {
                "trace_id": "sf_raw_01",
                "sql_queries": [
                    {
                        "sql": "SELECT * FROM wp_items WHERE code = '1'SF_SQL_CANARY'",
                        "caller": {"origin": "plugin", "slug": "shop-plugin", "file": "inc/db.php", "line": 42},
                    }
                ],
                "db_last_error": "You have an error in your SQL syntax near 'SF_SQL_CANARY'",
            }
        )
        anomalous_bad, signals = raw_concat_trace.detect_sql_structure_anomaly([canary], plugin_slug="shop-plugin")
        self.assertTrue(anomalous_bad)
        self.assertTrue(any("unescaped_single_quote_in_sql" in s for s in signals))
        self.assertTrue(any("mariadb_error:" in s for s in signals))

    def test_state_diff_and_unauthorized_mutation_oracle(self) -> None:
        before = {
            "users": {
                "1": {"id": 1, "login": "sf_admin", "roles": ["administrator"], "privileged_caps": ["manage_options"]},
                "5": {"id": 5, "login": "sf_sub", "roles": ["subscriber"], "privileged_caps": []},
            },
            "options": {
                "watched": {"users_can_register": "0", "default_role": "subscriber"},
                "digests": {"users_can_register": {"sha256": "aaa", "preview": "0"}},
            },
            "posts": {},
            "files": {"uploads": {}, "wp_content_exec": {}},
        }
        after = {
            "users": {
                "1": {"id": 1, "login": "sf_admin", "roles": ["administrator"], "privileged_caps": ["manage_options"]},
                "5": {"id": 5, "login": "sf_sub", "roles": ["administrator"], "privileged_caps": ["manage_options"]},
            },
            "options": {
                "watched": {"users_can_register": "1", "default_role": "administrator"},
                "digests": {"users_can_register": {"sha256": "bbb", "preview": "1"}},
            },
            "posts": {},
            "files": {"uploads": {}, "wp_content_exec": {"plugins/rogue.php": {"size": 25, "sha256": "ccc"}}},
        }

        diff = compute_state_diff(before, after)
        self.assertTrue(diff.has_any_mutation)
        self.assertEqual(len(diff.user_privilege_changes), 1)
        self.assertIn("users_can_register", diff.options_modified)
        self.assertEqual(diff.exec_files_added, ["plugins/rogue.php"])

        spec = VerificationSpec(
            hypothesis_id="H-PRIV-01",
            plugin_slug="target-plugin",
            invariant_class="unauthorized_state_mutation",
            actor="subscriber",
            probe_request={"method": "POST", "path": "/wp-admin/admin-ajax.php"},
        )
        resp = HttpProbeResponse(
            trace_id="sf_trace_99",
            actor="subscriber",
            method="POST",
            url="http://127.0.0.1:8088/wp-admin/admin-ajax.php",
            status_code=200,
            elapsed_ms=14,
            request_headers_redacted={},
            response_headers_redacted={"Content-Type": "application/json"},
            body_text='{"success":true}',
            body_sha256="deadbeef",
        )
        trace = RequestTrace.from_dict({"trace_id": "sf_trace_99", "capability_checks": []})

        violated, sig, signals = DeterministicOracle.evaluate_single_cycle(spec, resp, trace, diff)
        self.assertTrue(violated)
        self.assertNotEqual(sig, "SAFE")
        self.assertIn("telemetry:zero_plugin_capability_checks", signals)
        self.assertIn("user_privilege_mutated:sf_sub", signals)


if __name__ == "__main__":
    unittest.main()
