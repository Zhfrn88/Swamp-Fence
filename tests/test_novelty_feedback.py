from __future__ import annotations

import unittest

from sf.novelty.feedback import classify_lab_observation


class NoveltyFeedbackTests(unittest.TestCase):
    def test_capability_block_produces_attacker_pivot(self) -> None:
        result = classify_lab_observation(
            {
                "http_probe": {"status_code": 403},
                "telemetry_summary": {"capability_checks": [{"cap": "manage_options", "granted": False}]},
                "signals": [],
                "state_diff": {},
            }
        )
        self.assertEqual(result["classification"], "capability_blocked")
        self.assertTrue(any("lower-privilege" in step for step in result["next_steps"]))

    def test_no_signal_requires_new_boundary(self) -> None:
        result = classify_lab_observation(
            {"http_probe": {"status_code": 200}, "telemetry_summary": {}, "signals": [], "state_diff": {}}
        )
        self.assertEqual(result["classification"], "no_signal")
        self.assertTrue(any("different boundary" in step for step in result["next_steps"]))

    def test_state_change_requires_concrete_entity_assertion(self) -> None:
        result = classify_lab_observation(
            {
                "http_probe": {"status_code": 200},
                "telemetry_summary": {},
                "signals": [],
                "state_diff": {"options_modified": {"demo_setting": {"before": "a", "after": "b"}}},
            }
        )
        self.assertEqual(result["classification"], "state_changed_without_asserted_violation")


if __name__ == "__main__":
    unittest.main()
