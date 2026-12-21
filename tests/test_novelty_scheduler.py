from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sf.adapters.wordpress_php import WordPressPhpAdapter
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

    def test_entity_unreachable_retires_all_sibling_workflow_missions(self) -> None:
        scheduler = NoveltyScheduler(
            [
                {"mission_id": "WF-sql_table:wp_fake-A-B", "entity_id": "sql_table:wp_fake", "axis": "multi_step_workflow", "priority": 95},
                {"mission_id": "WF-sql_table:wp_fake-C-D", "entity_id": "sql_table:wp_fake", "axis": "multi_step_workflow", "priority": 94},
                {"mission_id": "WF-sql_table:wp_fake-E-F", "entity_id": "sql_table:wp_fake", "axis": "multi_step_workflow", "priority": 93},
                {"mission_id": "NM-CHAIN-real", "axis": "multi_hop_chain", "priority": 80},
            ]
        )
        scheduler.observe(
            mission_id="WF-sql_table:wp_fake-A-B",
            track_status="IN_PROGRESS",
            experiment_count=0,
            outcome="falsified",
            acknowledged=True,
            entity_unreachable=True,
        )
        self.assertIn("sql_table:wp_fake", scheduler.dismissed_entities)
        self.assertEqual(scheduler.choose()["mission_id"], "NM-CHAIN-real")
        self.assertEqual(scheduler.snapshot()["remaining"], 1)

    def test_three_falsified_missions_retire_entity_via_wf_id_fallback(self) -> None:
        scheduler = NoveltyScheduler(
            [
                {"mission_id": "WF-sql_table:wp_noise-W1-R1", "axis": "multi_step_workflow", "priority": 95},
                {"mission_id": "WF-sql_table:wp_noise-W2-R2", "axis": "multi_step_workflow", "priority": 94},
                {"mission_id": "WF-sql_table:wp_noise-W3-R3", "axis": "multi_step_workflow", "priority": 93},
                {"mission_id": "WF-sql_table:wp_noise-W4-R4", "axis": "multi_step_workflow", "priority": 92},
                {"mission_id": "NM-REAL", "axis": "multi_hop_chain", "priority": 70},
            ]
        )
        for idx in (1, 2, 3):
            scheduler.observe(
                mission_id=f"WF-sql_table:wp_noise-W{idx}-R{idx}",
                track_status="IN_PROGRESS",
                experiment_count=0,
                outcome="falsified",
                acknowledged=True,
            )
        self.assertIn("sql_table:wp_noise", scheduler.dismissed_entities)
        self.assertEqual(scheduler.choose()["mission_id"], "NM-REAL")

    def test_wordpress_adapter_splits_user_and_post_meta_keys_from_users_and_roles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin = Path(tmp) / "demo-plugin"
            plugin.mkdir()
            (plugin / "demo-plugin.php").write_text(
                """<?php
/** Plugin Name: Demo Plugin */
function demo_notice_write() {
    update_user_meta(get_current_user_id(), 'demo_notice_dismissed', 1);
}
function demo_role_write($uid) {
    $u = new WP_User($uid);
    $u->set_role('administrator');
}
function demo_post_meta_read($pid) {
    return get_post_meta($pid, 'demo_secret_flag', true);
}
""",
                encoding="utf-8",
            )
            doc, _ = WordPressPhpAdapter().build_pkg(plugin, target_id="demo-plugin")
            identifiers = {e.identifier for e in doc.state_entities.values()}
            self.assertIn("wp_usermeta:demo_notice_dismissed", identifiers)
            self.assertIn("wp_postmeta:demo_secret_flag", identifiers)
            self.assertIn("wp_users_and_roles", identifiers)


if __name__ == "__main__":
    unittest.main()
