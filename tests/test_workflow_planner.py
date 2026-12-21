from __future__ import annotations

from types import SimpleNamespace
import unittest

from sf.novelty.workflow_planner import derive_workflow_plans


class WorkflowPlannerTests(unittest.TestCase):
    def test_builds_ordered_writer_state_reader_workflow(self) -> None:
        writer = SimpleNamespace(
            symbol_id="public_writer",
            file="public.php",
            line_start=10,
            entrypoint_route="/wp-json/demo/v1/write",
            default_auth="unauthenticated",
            entrypoint_protocol="HTTP_REST",
            kind="rpc_handler",
        )
        reader = SimpleNamespace(
            symbol_id="cron_reader",
            file="worker.php",
            line_start=20,
            entrypoint_route="demo_worker",
            default_auth="unknown",
            entrypoint_protocol="RECONCILE_LOOP",
            kind="reconciler",
        )
        entity = SimpleNamespace(
            entity_id="kv_or_option:demo_state",
            identifier="demo_state",
            lifecycle_states=["pending", "applied"],
            writers=["public_writer"],
            readers=["cron_reader"],
        )
        pkg = SimpleNamespace(
            symbols={"public_writer": writer, "cron_reader": reader},
            state_entities={entity.entity_id: entity},
        )
        accesses = [
            SimpleNamespace(
                entity_id=entity.entity_id,
                root_symbol_id="public_writer",
                operations=["UPDATE"],
                guard_categories_present=frozenset(),
                lifecycle_transitions=[("pending", "applied")],
            ),
            SimpleNamespace(
                entity_id=entity.entity_id,
                root_symbol_id="cron_reader",
                operations=["READ"],
                guard_categories_present=frozenset(),
                lifecycle_transitions=[],
            ),
        ]
        plans = derive_workflow_plans(pkg, accesses)
        self.assertEqual(len(plans), 1)
        self.assertEqual([s["order"] for s in plans[0]["steps"] if "order" in s], [1, 2, 3])
        self.assertIn("replay/out-of-order", plans[0]["differential_dimensions"][1])


if __name__ == "__main__":
    unittest.main()
