from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sf.lab.config import LabConfig
from sf.oracle.evaluator import OracleResult
from sf.orchestrator.config import SwampFenceConfig
from sf.orchestrator.omp_bridge import LLMResponse
from sf.orchestrator.runner import SwampFenceOrchestrator
from sf.eval.ablation import AblationEvaluator
from sf.eval.corpus import CorpusManifest
from sf.wp_slicer.models import CompactSlice, SliceReport, SymbolLookupStore


class _Lab:
    def __init__(self, cfg: LabConfig) -> None:
        self.config = cfg


class _RawTransport:
    def ask_agentic(self, **kwargs: Any) -> LLMResponse:
        self.cwd = kwargs["cwd"]
        payload = {
            "status": "CANDIDATE",
            "title": "Unauthenticated settings update",
            "severity_tier": "CRITICAL",
            "violated_invariant": "unauthorized_state_mutation",
            "root_cause_summary": "inc/rest.php:10 route reaches update_option without capability",
            "vulnerable_file": "inc/rest.php",
            "vulnerable_symbol": "Rest::cfg",
            "vulnerable_hook_or_route": "/wp-json/v1/cfg",
            "verification_spec": {
                "actor": "unauthenticated",
                "probe_request": {
                    "method": "POST",
                    "path": "/wp-json/v1/cfg",
                    "json_body": {"sf_canary_option": "sf_mutated_marker"},
                },
                "assertions": {"expected_mutated_options": ["sf_canary_option"]},
            },
            "evidence": "inc/rest.php:10",
        }
        raw = json.dumps(payload)
        return LLMResponse(
            call_id="raw-1",
            role="raw_baseline",
            model=kwargs["model"],
            gateway="test",
            parsed_json=payload,
            raw_text=raw,
            prompt_sha256="a" * 64,
            response_sha256=hashlib.sha256(raw.encode()).hexdigest(),
            input_tokens=100,
            output_tokens=100,
            total_tokens=200,
            latency_ms=10,
        )


class _Oracle:
    def verify(self, spec: Any, *, evidence_root: Path) -> OracleResult:
        evidence_root.mkdir(parents=True, exist_ok=True)
        return OracleResult(
            hypothesis_id=spec.hypothesis_id,
            plugin_slug=spec.plugin_slug,
            invariant_class=spec.invariant_class,
            actor=spec.actor,
            passed=True,
            verdict="INVARIANT_VIOLATED",
            replay_count=2,
            replay_consistent=True,
            violation_signatures=["option_mutated:sf_canary_option"],
            signals=["option_mutated:sf_canary_option"],
            evidence_dir=str(evidence_root),
            manifest_sha256="a" * 64,
            evidence_refs=[],
        )


class RawAgentBenchmarkTests(unittest.TestCase):
    def test_raw_agent_is_scored_after_the_same_oracle_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = LabConfig(repo_root=root)
            cfg.ensure_directories()
            source = root / "example-plugin"
            source.mkdir()
            (source / "inc").mkdir()
            (source / "inc" / "rest.php").write_text("<?php\n", encoding="utf-8")
            manifest_path = root / "manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "name": "raw-baseline",
                        "frozen_date": "2027-01-01",
                        "entries": [
                            {
                                "case_id": "V1",
                                "split": "held_out_test",
                                "pair_group_id": "P1",
                                "plugin_slug": "example-plugin",
                                "plugin_version": "1.0",
                                "source": "example-plugin",
                                "is_vulnerable": True,
                                "ground_truth": {
                                    "cwe_id": 862,
                                    "invariant_class": "unauthorized_state_mutation",
                                    "vulnerable_file": "inc/rest.php",
                                    "vulnerable_symbol": "Rest::cfg",
                                    "vulnerable_hook_or_route": "/wp-json/v1/cfg",
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            manifest = CorpusManifest.from_file(manifest_path)
            orchestrator = SwampFenceOrchestrator(
                lab_config=cfg,
                sf_config=SwampFenceConfig(roles={"analyst": "test/model", "skeptic": "test/skeptic"}),
                transport=_RawTransport(),
                oracle=_Oracle(),  # type: ignore[arg-type]
                lab_manager=_Lab(cfg),  # type: ignore[arg-type]
            )
            slice_obj = CompactSlice(
                slice_id="S1",
                plugin_slug="example-plugin",
                track="auth",
                severity_tier="CRITICAL",
                priority_score=90,
                entrypoint={"registered_file": "inc/rest.php"},
                call_chain=[],
                reachable_sinks=[],
                reachable_sources=[],
                effective_guards={},
                static_risk_flags=[],
                code_blocks=[],
                total_code_lines=1,
            )
            report = SliceReport(
                plugin_slug="example-plugin",
                php_files_scanned=1,
                php_files_parsed=1,
                parse_error_count=0,
                total_symbols=1,
                total_entrypoints_found=1,
                safe_pruned_count=0,
                no_sink_or_input_pruned_count=0,
                candidate_slice_count=1,
                static_reduction_pct=0,
                pruned_entrypoints=[],
                slices=[slice_obj],
            )
            summary = AblationEvaluator(
                orchestrator,
                slice_provider=lambda _blind: (report, SymbolLookupStore({})),
            ).evaluate_manifest(
                manifest,
                out_dir=root / "reports",
                variants=("raw_agent_direct",),
                verify_in_lab=True,
            )
            metrics = summary["variants"][0]
            self.assertEqual(metrics["recall"], 1.0)
            self.assertEqual(metrics["lab_probe_rate"], 1.0)
            self.assertEqual(metrics["valid_json_rate"], 1.0)
            self.assertEqual(metrics["total_tokens"], 200)


if __name__ == "__main__":
    unittest.main()
