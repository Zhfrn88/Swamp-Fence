from __future__ import annotations

import json
import unittest

from sf.orchestrator.deep_research import _valid_deep_round_payload, bounded_turn_timeout
from sf.orchestrator.omp_bridge import _parse_omp_json_stream_rich


class TimeoutRecoveryTests(unittest.TestCase):
    def test_incremental_json_is_recovered_without_message_end(self) -> None:
        stream = "\n".join(
            json.dumps(event)
            for event in (
                {"type": "session", "id": "sess-1"},
                {
                    "type": "message_update",
                    "assistantMessageEvent": {"type": "text_delta", "delta": '{"track_status":"'},
                },
                {
                    "type": "message_update",
                    "assistantMessageEvent": {"type": "text_delta", "delta": 'IN_PROGRESS"}'},
                },
            )
        )
        text, thinking, tools, usage, session_id = _parse_omp_json_stream_rich(stream)
        self.assertEqual(text, '{"track_status":"IN_PROGRESS"}')
        self.assertEqual(thinking, "")
        self.assertEqual(tools, [])
        self.assertEqual(usage["total_tokens"], 0)
        self.assertEqual(session_id, "sess-1")

    def test_turn_timeout_respects_short_run_deadline(self) -> None:
        self.assertEqual(
            bounded_turn_timeout(
                elapsed_seconds=0,
                max_duration_minutes=1,
                configured_timeout_seconds=420,
            ),
            55,
        )
        self.assertIsNone(
            bounded_turn_timeout(
                elapsed_seconds=56,
                max_duration_minutes=1,
                configured_timeout_seconds=420,
            )
        )

    def test_zero_duration_means_no_deadline(self) -> None:
        self.assertEqual(
            bounded_turn_timeout(
                elapsed_seconds=999,
                max_duration_minutes=0,
                configured_timeout_seconds=90,
            ),
            90,
        )

    def test_deep_round_rejects_scratch_json_without_full_contract(self) -> None:
        self.assertFalse(_valid_deep_round_payload({"track_status": "COMPLETE"}))
        self.assertTrue(
            _valid_deep_round_payload(
                {
                    "track": "unauth_surface_and_bypass",
                    "track_status": "IN_PROGRESS",
                    "analysis_summary": "Read exact file and line evidence.",
                    "files_examined": ["main.php"],
                    "dismissed_safely": [],
                    "experiments": [],
                    "next_plan": "Read the next controller.",
                }
            )
        )


if __name__ == "__main__":
    unittest.main()
