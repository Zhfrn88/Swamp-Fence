from __future__ import annotations

import unittest

from sf.novelty.scheduler import NoveltyScheduler


class NoveltySchedulerTests(unittest.TestCase):
    def test_repeated_mission_is_deprioritized_and_completed_mission_is_removed(self) -> None:
        scheduler = NoveltyScheduler(
            [
                {"mission_id": "low", "priority": 80},
                {"mission_id": "high", "priority": 100},
            ]
        )
        self.assertEqual(scheduler.choose()["mission_id"], "high")
        scheduler.observe(mission_id="high", track_status="IN_PROGRESS", experiment_count=0)
        scheduler.observe(mission_id="high", track_status="IN_PROGRESS", experiment_count=0)
        self.assertEqual(scheduler.choose()["mission_id"], "low")
        scheduler.observe(mission_id="low", track_status="COMPLETE", experiment_count=1, outcome="candidate_violation")
        self.assertEqual(scheduler.choose()["mission_id"], "high")
        scheduler.observe(mission_id="high", track_status="COMPLETE", experiment_count=1, outcome="candidate_violation")
        self.assertIsNone(scheduler.choose())


if __name__ == "__main__":
    unittest.main()
