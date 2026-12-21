from __future__ import annotations

import unittest

from sf.eval.ablation import compute_variant_metrics
from sf.eval.corpus import GroundTruthSpec


class BenchmarkNoveltyMetricTests(unittest.TestCase):
    def test_hidden_workflow_requirements_drive_separate_metrics(self) -> None:
        ground_truth = GroundTruthSpec.from_dict(
            {
                "invariant_class": "unauthorized_state_mutation",
                "vulnerable_file": "writer.php",
                "requires_workflow": True,
                "requires_replay_variants": 2,
                "requires_cross_component_localization": True,
            }
        )
        self.assertTrue(ground_truth.requires_workflow)
        metrics = compute_variant_metrics(
            "deep_agentic_skeptic_oracle",
            [
                {
                    "is_vulnerable": True,
                    "localized_tp": True,
                    "confirmed_count": 1,
                    "off_target_findings": 0,
                    "execution_failed": False,
                    "execution_failed_fp": False,
                    "repeat_index": 1,
                    "pair_group_id": "P1",
                    "tokens_used": 100,
                    "static_reduction_pct": 0,
                    "skeptic_true_rejections": 0,
                    "skeptic_false_rejections": 0,
                    "workflow_required": ground_truth.requires_workflow,
                    "workflow_recovered": True,
                    "attacker_origin_valid_confirmations": 1,
                    "replay_variants_required": ground_truth.requires_replay_variants,
                    "replay_variants_exercised": 2,
                    "adaptive_pivot_opportunities": 2,
                    "adaptive_pivots": 1,
                    "cross_component_required": True,
                    "novelty_localized": True,
                }
            ],
        )
        self.assertEqual(metrics.workflow_recovery_rate, 1.0)
        self.assertEqual(metrics.attacker_origin_validity_rate, 1.0)
        self.assertEqual(metrics.replay_out_of_order_coverage, 1.0)
        self.assertEqual(metrics.adaptive_pivot_rate, 0.5)
        self.assertEqual(metrics.novelty_localization_rate, 1.0)


if __name__ == "__main__":
    unittest.main()
