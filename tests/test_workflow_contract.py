from __future__ import annotations

import unittest

from sf.orchestrator.deep_research import _workflow_contract_error
from sf.orchestrator.prompts import SpecValidationError, normalize_verification_spec_dict


class WorkflowContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mission = {"mission_id": "WF-demo-writer-reader", "axis": "multi_step_workflow"}

    def test_requires_exact_workflow_id(self) -> None:
        exp = {"workflow_id": "WF-other", "verification_spec": {"setup_requests": [{}]}}
        self.assertIn("workflow_id harus sama persis", _workflow_contract_error(exp, self.mission) or "")

    def test_requires_setup_and_counterfactual_control(self) -> None:
        exp = {"workflow_id": self.mission["mission_id"], "verification_spec": {}}
        error = _workflow_contract_error(exp, self.mission)
        self.assertIn("setup_requests non-empty", error or "")

        exp["verification_spec"] = {
            "setup_requests": [{"path": "/wp-admin/admin-ajax.php"}],
            "workflow_variants": [
                {"name": "expected_order", "setup_requests": [{"path": "/wp-admin/admin-ajax.php"}], "probe_request": {"path": "/wp-json/demo/v1/read"}},
                {"name": "out_of_order", "setup_requests": [{"path": "/wp-admin/admin-ajax.php", "form": {"order": "replayed"}}], "probe_request": {"method": "POST", "path": "/wp-json/demo/v1/read"}},
            ],
        }
        error = _workflow_contract_error(exp, self.mission)
        self.assertIn("counterfactual_control.request", error or "")

    def test_accepts_complete_workflow_contract(self) -> None:
        exp = {
            "workflow_id": self.mission["mission_id"],
            "violated_invariant": "unauthorized_state_mutation",
            "verification_spec": {
                "setup_requests": [{"actor": "subscriber", "method": "POST", "path": "/wp-admin/admin-ajax.php"}],
                "counterfactual_control": {
                    "actor": "unauthenticated",
                    "request": {"method": "GET", "path": "/wp-json/demo/v1/read"},
                    "expect_blocked": True,
                },
                "workflow_variants": [
                    {
                        "name": "expected_order",
                        "setup_requests": [{"actor": "subscriber", "path": "/wp-admin/admin-ajax.php"}],
                        "probe_request": {"method": "GET", "path": "/wp-json/demo/v1/read"},
                    },
                    {
                        "name": "out_of_order",
                        "setup_requests": [{"actor": "subscriber", "path": "/wp-admin/admin-ajax.php", "form": {"order": "replayed"}}],
                        "probe_request": {"method": "POST", "path": "/wp-json/demo/v1/read"},
                    },
                ],
            },
        }
        self.assertIsNone(_workflow_contract_error(exp, self.mission))

    def test_auth_workflow_can_explain_missing_provenance_control(self) -> None:
        exp = {
            "workflow_id": self.mission["mission_id"],
            "violated_invariant": "authentication_bypass",
            "counterfactual_justification": "The route only changes authentication context and has no persisted provenance state.",
            "verification_spec": {
                "setup_requests": [{"actor": "subscriber", "path": "/wp-admin/admin-ajax.php"}],
                "workflow_variants": [
                    {"name": "expected_order", "setup_requests": [{"path": "/wp-admin/admin-ajax.php"}], "probe_request": {"path": "/wp-json/demo/v1/read"}},
                    {"name": "out_of_order", "setup_requests": [{"path": "/wp-admin/admin-ajax.php", "form": {"order": "replayed"}}], "probe_request": {"method": "POST", "path": "/wp-json/demo/v1/read"}},
                ],
            },
        }
        self.assertIsNone(_workflow_contract_error(exp, self.mission))

    def test_normalizer_preserves_workflow_variants(self) -> None:
        spec = normalize_verification_spec_dict(
            {
                "actor": "subscriber",
                "setup_requests": [{"actor": "subscriber", "path": "wp-admin/admin-ajax.php"}],
                "probe_request": {"method": "POST", "path": "wp-admin/admin-ajax.php"},
                "assertions": {"required_capability": "manage_options"},
                "workflow_variants": [
                    {
                        "name": "expected_order",
                        "setup_requests": [{"actor": "subscriber", "path": "wp-admin/admin-ajax.php"}],
                        "probe_request": {"method": "GET", "path": "wp-json/demo/v1/read"},
                    },
                    {
                        "name": "out_of_order",
                        "setup_requests": [{"actor": "subscriber", "path": "wp-admin/admin-ajax.php", "form": {"order": "replayed"}}],
                        "probe_request": {"method": "POST", "path": "wp-json/demo/v1/read"},
                    },
                ],
            },
            hypothesis_id="H-WF",
            plugin_slug="demo",
            violated_invariant="authorization_bypass",
            strict_assertions=True,
        )
        self.assertEqual(len(spec.workflow_variants), 2)
        self.assertEqual(spec.workflow_variants[0]["probe_request"]["path"], "/wp-json/demo/v1/read")

    def test_manual_authorization_header_cannot_claim_unauthenticated_origin(self) -> None:
        with self.assertRaises(SpecValidationError) as ctx:
            normalize_verification_spec_dict(
                {
                    "actor": "unauthenticated",
                    "probe_request": {
                        "method": "POST",
                        "path": "/wp-json/demo/v1/settings",
                        "headers": {"Authorization": "Basic dGVzdDpwYXNz"},
                    },
                    "assertions": {"expected_mutated_options": ["demo_setting"]},
                },
                hypothesis_id="H-CRED",
                plugin_slug="demo",
                violated_invariant="unauthorized_state_mutation",
                strict_assertions=True,
            )
        self.assertIn("credential manual", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
