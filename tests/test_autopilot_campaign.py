from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from sf.lab.config import LabConfig
from sf.orchestrator.config import SwampFenceConfig
from sf.orchestrator.runner import PipelineRunResult, SwampFenceOrchestrator


class _ReadyLab:
    def __init__(self, config: LabConfig) -> None:
        self.config = config
        self.calls = 0

    def ensure_lab_ready(self) -> dict[str, Any]:
        self.calls += 1
        return {"ok": True}


class AutopilotCampaignTests(unittest.TestCase):
    def test_incomplete_target_is_retried_and_persisted_without_being_clean(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = LabConfig(repo_root=root)
            cfg.ensure_directories()
            orch = SwampFenceOrchestrator(
                lab_config=cfg,
                sf_config=SwampFenceConfig(roles={"analyst": "a", "skeptic": "s"}),
                lab_manager=_ReadyLab(cfg),
            )
            statuses = iter(("INCOMPLETE_NO_LAB_PROBES", "COMPLETED"))
            calls: list[dict[str, Any]] = []

            def fake_run_target(target: str | Path, **kwargs: Any) -> PipelineRunResult:
                calls.append(kwargs)
                return PipelineRunResult(
                    run_id=f"run-{len(calls)}",
                    project_slug="demo",
                    plugin_slug="demo",
                    plugin_version="1.0.0",
                    run_status=next(statuses),
                    confirmed_findings=[],
                    dossiers=[],
                    post_freeze_novelty=[],
                    summary={"budget_usage": {"tokens_used": 0}, "diagnostics": {"lab_probes": 0}},
                )

            orch.run_target = fake_run_target  # type: ignore[method-assign]
            result = orch.run_campaign(
                candidate_targets=["demo"],
                max_plugins=1,
                verify_in_lab=True,
                retry_incomplete=1,
                live_stream=False,
            )

            self.assertEqual(len(calls), 2)
            self.assertEqual(result.plugins_audited, 1)
            self.assertEqual(result.plugin_runs[0]["outcome"], "NO_CONFIRMED_BUG")
            self.assertEqual(result.incomplete_targets, [])
            self.assertTrue(Path(result.state_path).is_file())

    def test_retry_exhaustion_is_incomplete_campaign(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = LabConfig(repo_root=root)
            cfg.ensure_directories()
            orch = SwampFenceOrchestrator(
                lab_config=cfg,
                sf_config=SwampFenceConfig(roles={"analyst": "a", "skeptic": "s"}),
                lab_manager=_ReadyLab(cfg),
            )

            def fake_run_target(target: str | Path, **kwargs: Any) -> PipelineRunResult:
                return PipelineRunResult(
                    run_id="run-incomplete",
                    project_slug="demo",
                    plugin_slug="demo",
                    plugin_version="1.0.0",
                    run_status="INCOMPLETE_NO_LAB_PROBES",
                    confirmed_findings=[],
                    dossiers=[],
                    post_freeze_novelty=[],
                    summary={"budget_usage": {"tokens_used": 0}, "diagnostics": {"lab_probes": 0}},
                )

            orch.run_target = fake_run_target  # type: ignore[method-assign]
            result = orch.run_campaign(
                candidate_targets=["demo"],
                max_plugins=1,
                verify_in_lab=True,
                retry_incomplete=1,
                live_stream=False,
            )
            self.assertEqual(result.campaign_status, "INCOMPLETE_TARGETS_PENDING")
            self.assertEqual(result.plugin_runs[0]["outcome"], "INCOMPLETE_RETRY_EXHAUSTED")
            self.assertEqual(len(result.incomplete_targets), 1)


if __name__ == "__main__":
    unittest.main()
