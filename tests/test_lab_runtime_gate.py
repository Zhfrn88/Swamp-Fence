from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from sf.lab.manager import DockerLabManager


class LabRuntimeGateTests(unittest.TestCase):
    def test_wp_cli_json_warning_is_parsed(self) -> None:
        raw = "Notice: extension warning\n[{\"name\":\"demo\",\"status\":\"active\"}]\n"
        self.assertEqual(
            DockerLabManager._parse_json_array_output(raw),
            [{"name": "demo", "status": "active"}],
        )

    def test_invalid_wp_cli_json_is_empty(self) -> None:
        self.assertEqual(DockerLabManager._parse_json_array_output("not json"), [])

    def test_requires_plugins_header_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            archive = Path(td) / "target.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr(
                    "target/target.php",
                    "<?php\n/**\n * Plugin Name: Target\n * Requires Plugins: WooCommerce, membership-core\n */\n",
                )
            self.assertEqual(
                DockerLabManager._inspect_archive_required_plugins(archive),
                ["woocommerce", "membership-core"],
            )

    def test_dependency_runtime_gate_requires_loaded_dependencies(self) -> None:
        statuses, verified = DockerLabManager._dependency_runtime_status(
            ["woocommerce", "membership-core"],
            [{"name": "woocommerce", "status": "active"}],
        )
        self.assertFalse(verified)
        self.assertEqual(statuses[0]["status"], "active")
        self.assertEqual(statuses[1]["status"], "missing")

        statuses, verified = DockerLabManager._dependency_runtime_status(
            ["woocommerce"],
            [{"name": "woocommerce/woocommerce.php", "status": "active-network"}],
        )
        self.assertTrue(verified)
        self.assertTrue(statuses[0]["runtime_loaded"])


if __name__ == "__main__":
    unittest.main()
