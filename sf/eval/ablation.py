"""Multi-configuration ablation runner & statistical metrics aggregator for academic validation."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from ..errors import SwampFenceError
from ..orchestrator.omp_bridge import LLMResponse
from ..orchestrator.prompts import normalize_verification_spec_dict
from ..orchestrator.runner import SwampFenceOrchestrator
from ..orchestrator.deep_research import stage_blind_plugin_source
from ..store.ledger import STATUS_CONFIRMED, STATUS_SKEPTIC_REJECTED, EngagementStore
from ..wp_slicer.models import SliceReport, SymbolLookupStore
from ..wp_slicer.runner import PhpAstRunner
from .corpus import BlindTarget, CorpusEntry, CorpusManifest

ABLATION_VARIANTS: tuple[str, ...] = (
    "static_only",
    "slicer_single_agent_oracle",
    "slicer_multi_agent_skeptic_oracle",
)

DEEP_BENCHMARK_VARIANTS: tuple[str, ...] = ("deep_agentic_skeptic_oracle",)
BENCHMARK_VARIANTS: tuple[str, ...] = ABLATION_VARIANTS + DEEP_BENCHMARK_VARIANTS + ("raw_agent_direct",)

_RAW_AGENT_SYSTEM_PROMPT = """You are a WordPress security researcher auditing the plugin in the current directory.
Read the source with the available tools and return exactly one JSON object. Do not use external advisories.
You may report one concrete candidate only when you can trace an attacker-controlled input to a security-relevant sink.
Use only benign Swamp Fence markers in the verification spec. Do not claim a finding from a missing pattern alone.
Required JSON shape:
{
  "status": "CANDIDATE" | "NO_CONFIDENT_FINDING",
  "title": "...",
  "severity_tier": "CRITICAL" | "HIGH" | "MEDIUM",
  "violated_invariant": "unauthorized_state_mutation" | "authentication_bypass" | "authorization_bypass" | "unauthorized_data_exposure" | "sql_structure_anomaly" | "arbitrary_file_operation" | "csrf_state_mutation" | "unescaped_output_reflection" | "open_redirect_or_ssrf",
  "root_cause_summary": "exact file:line data flow",
  "vulnerable_file": "relative/path.php",
  "vulnerable_symbol": "Class::method",
  "vulnerable_hook_or_route": "wp_ajax_* or /wp-json/...",
  "workflow_id": "optional writer-state-reader workflow identifier",
  "verification_spec": {"actor": "unauthenticated", "setup_requests": [], "probe_request": {"method": "POST", "path": "/wp-admin/admin-ajax.php", "form": {}, "query": {}, "json_body": null}, "counterfactual_control": null, "assertions": {}},
  "evidence": "short file:line explanation"
}
"""


@dataclass(frozen=True)
class VariantMetrics:
    """Publication-ready detection, localization, FPR, token-efficiency, and @skeptic utility metrics."""

    variant: str
    total_executions: int
    positive_executions: int
    negative_executions: int
    failed_executions: int
    tp: int
    fn: int
    tn: int
    fp_negative_cases: int
    off_target_positive_findings: int
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    patch_pair_pass_rate: float
    mean_static_reduction_pct: float
    total_tokens: int
    mean_tokens_per_execution: float
    tokens_per_true_positive: float | None
    skeptic_true_rejections: int
    skeptic_false_rejections: int
    valid_json_rate: float = 0.0
    schema_valid_rate: float = 0.0
    lab_probe_rate: float = 0.0
    incomplete_rate: float = 0.0
    dossier_ready_count: int = 0
    workflow_recovery_rate: float = 0.0
    attacker_origin_validity_rate: float = 0.0
    replay_out_of_order_coverage: float = 0.0
    adaptive_pivot_rate: float = 0.0
    novelty_localization_rate: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "variant": self.variant,
            "total_executions": self.total_executions,
            "positive_executions": self.positive_executions,
            "negative_executions": self.negative_executions,
            "failed_executions": self.failed_executions,
            "tp": self.tp,
            "fn": self.fn,
            "tn": self.tn,
            "fp_negative_cases": self.fp_negative_cases,
            "off_target_positive_findings": self.off_target_positive_findings,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1_score": round(self.f1_score, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "patch_pair_pass_rate": round(self.patch_pair_pass_rate, 4),
            "mean_static_reduction_pct": round(self.mean_static_reduction_pct, 2),
            "total_tokens": self.total_tokens,
            "mean_tokens_per_execution": round(self.mean_tokens_per_execution, 1),
            "tokens_per_true_positive": (
                round(self.tokens_per_true_positive, 1) if self.tokens_per_true_positive is not None else None
            ),
            "skeptic_true_rejections": self.skeptic_true_rejections,
            "skeptic_false_rejections": self.skeptic_false_rejections,
            "valid_json_rate": round(self.valid_json_rate, 4),
            "schema_valid_rate": round(self.schema_valid_rate, 4),
            "lab_probe_rate": round(self.lab_probe_rate, 4),
            "incomplete_rate": round(self.incomplete_rate, 4),
            "dossier_ready_count": self.dossier_ready_count,
            "workflow_recovery_rate": round(self.workflow_recovery_rate, 4),
            "attacker_origin_validity_rate": round(self.attacker_origin_validity_rate, 4),
            "replay_out_of_order_coverage": round(self.replay_out_of_order_coverage, 4),
            "adaptive_pivot_rate": round(self.adaptive_pivot_rate, 4),
            "novelty_localization_rate": round(self.novelty_localization_rate, 4),
        }


def compute_variant_metrics(variant: str, case_rows: list[dict[str, Any]]) -> VariantMetrics:
    """Aggregate case-level outcomes (including failed executions in denominators)."""
    total_exec = len(case_rows)
    pos_rows = [r for r in case_rows if r["is_vulnerable"]]
    neg_rows = [r for r in case_rows if not r["is_vulnerable"]]
    failed_exec = sum(1 for r in case_rows if r["execution_failed"])

    tp = sum(1 for r in pos_rows if r["localized_tp"])
    fn = len(pos_rows) - tp  # Failed runs on positive cases stay in FN denominator

    fp_neg = sum(1 for r in neg_rows if int(r["confirmed_count"]) > 0 or r["execution_failed_fp"])
    tn = len(neg_rows) - fp_neg
    off_target_pos = sum(int(r["off_target_findings"]) for r in pos_rows)

    total_fp = fp_neg + off_target_pos
    precision = (tp / (tp + total_fp)) if (tp + total_fp) > 0 else 0.0
    recall = (tp / len(pos_rows)) if pos_rows else 0.0
    f1 = ((2.0 * precision * recall) / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = (fp_neg / len(neg_rows)) if neg_rows else 0.0

    # Patch-differential pair score: group by (repeat_idx, pair_group_id)
    pair_buckets: dict[tuple[int, str], dict[str, bool]] = {}
    for r in case_rows:
        key = (int(r["repeat_index"]), str(r["pair_group_id"]))
        bucket = pair_buckets.setdefault(key, {})
        if r["is_vulnerable"]:
            bucket["vuln_detected"] = bool(r["localized_tp"])
        else:
            bucket["patch_clean"] = (int(r["confirmed_count"]) == 0 and not r["execution_failed"])

    complete_pairs = [b for b in pair_buckets.values() if "vuln_detected" in b and "patch_clean" in b]
    pair_passes = sum(1 for b in complete_pairs if b["vuln_detected"] and b["patch_clean"])
    pair_rate = (pair_passes / len(complete_pairs)) if complete_pairs else 0.0

    reductions = [float(r["static_reduction_pct"]) for r in case_rows]
    mean_red = (sum(reductions) / len(reductions)) if reductions else 0.0

    tot_tokens = sum(int(r["tokens_used"]) for r in case_rows)
    mean_tok = (tot_tokens / total_exec) if total_exec > 0 else 0.0
    tok_per_tp = (tot_tokens / tp) if tp > 0 else None

    sk_true_rej = sum(int(r["skeptic_true_rejections"]) for r in case_rows)
    sk_false_rej = sum(int(r["skeptic_false_rejections"]) for r in case_rows)
    valid_json_rate = (
        sum(int(r.get("valid_json", 0)) for r in case_rows) / total_exec if total_exec else 0.0
    )
    schema_valid_rate = (
        sum(int(r.get("schema_valid", 0)) for r in case_rows) / total_exec if total_exec else 0.0
    )
    lab_probe_rate = (
        sum(1 for r in case_rows if int(r.get("lab_probes", 0)) > 0) / total_exec if total_exec else 0.0
    )
    incomplete_rate = (
        sum(1 for r in case_rows if r.get("incomplete", False)) / total_exec if total_exec else 0.0
    )
    dossier_ready_count = sum(int(r.get("dossier_ready_count", 0)) for r in case_rows)
    workflow_rows = [r for r in case_rows if bool(r.get("workflow_required"))]
    workflow_recovery_rate = (
        sum(1 for r in workflow_rows if bool(r.get("workflow_recovered"))) / len(workflow_rows)
        if workflow_rows
        else 0.0
    )
    confirmed_total = sum(int(r.get("confirmed_count") or 0) for r in case_rows)
    origin_valid_total = sum(int(r.get("attacker_origin_valid_confirmations") or 0) for r in case_rows)
    attacker_origin_validity_rate = origin_valid_total / confirmed_total if confirmed_total else 0.0
    replay_required = sum(max(0, int(r.get("replay_variants_required") or 0)) for r in case_rows)
    replay_exercised = sum(int(r.get("replay_variants_exercised") or 0) for r in case_rows)
    replay_out_of_order_coverage = replay_exercised / replay_required if replay_required else 0.0
    pivot_opportunities = sum(int(r.get("adaptive_pivot_opportunities") or 0) for r in case_rows)
    pivot_count = sum(int(r.get("adaptive_pivots") or 0) for r in case_rows)
    adaptive_pivot_rate = pivot_count / pivot_opportunities if pivot_opportunities else 0.0
    novelty_rows = [r for r in case_rows if bool(r.get("cross_component_required"))]
    novelty_localization_rate = (
        sum(1 for r in novelty_rows if bool(r.get("novelty_localized"))) / len(novelty_rows)
        if novelty_rows
        else 0.0
    )

    return VariantMetrics(
        variant=variant,
        total_executions=total_exec,
        positive_executions=len(pos_rows),
        negative_executions=len(neg_rows),
        failed_executions=failed_exec,
        tp=tp,
        fn=fn,
        tn=tn,
        fp_negative_cases=fp_neg,
        off_target_positive_findings=off_target_pos,
        precision=precision,
        recall=recall,
        f1_score=f1,
        false_positive_rate=fpr,
        patch_pair_pass_rate=pair_rate,
        mean_static_reduction_pct=mean_red,
        total_tokens=tot_tokens,
        mean_tokens_per_execution=mean_tok,
        tokens_per_true_positive=tok_per_tp,
        skeptic_true_rejections=sk_true_rej,
        skeptic_false_rejections=sk_false_rej,
        valid_json_rate=valid_json_rate,
        schema_valid_rate=schema_valid_rate,
        lab_probe_rate=lab_probe_rate,
        incomplete_rate=incomplete_rate,
        dossier_ready_count=dossier_ready_count,
        workflow_recovery_rate=workflow_recovery_rate,
        attacker_origin_validity_rate=attacker_origin_validity_rate,
        replay_out_of_order_coverage=replay_out_of_order_coverage,
        adaptive_pivot_rate=adaptive_pivot_rate,
        novelty_localization_rate=novelty_localization_rate,
    )


SliceProviderFn = Callable[[BlindTarget], tuple[SliceReport, SymbolLookupStore]]


class AblationEvaluator:
    """Runs controlled ablation benchmarks over a frozen CorpusManifest with zero ground-truth leakage."""

    def __init__(
        self,
        orchestrator: SwampFenceOrchestrator,
        *,
        slice_provider: SliceProviderFn | None = None,
    ) -> None:
        self.orchestrator = orchestrator
        self._slice_provider = slice_provider

    def _obtain_slices(self, blind: BlindTarget, scratch_dir: Path) -> tuple[SliceReport, SymbolLookupStore]:
        if self._slice_provider is not None:
            return self._slice_provider(blind)
        runner = PhpAstRunner(self.orchestrator.lab_config)
        rep, saved = runner.slice_plugin(
            blind.source_path,
            slug=blind.plugin_slug,
            out_dir=scratch_dir,
        )
        assert saved is not None
        return rep, SymbolLookupStore.from_file(Path(saved["symbol_index_path"]))

    def evaluate_manifest(
        self,
        manifest: CorpusManifest,
        *,
        out_dir: Path,
        split: str = "held_out_test",
        variants: tuple[str, ...] = ABLATION_VARIANTS,
        repeats: int = 1,
        verify_in_lab: bool = True,
        agent_timeout_sec: int = 180,
    ) -> dict[str, Any]:
        entries = manifest.select_entries(split=split)
        if not entries:
            raise SwampFenceError(f"Tidak ada entri korpus untuk split={split!r}.")
        for v in variants:
            if v not in BENCHMARK_VARIANTS:
                raise ValueError(f"Varian ablasi tidak dikenal: {v!r}")

        target_out = Path(out_dir).resolve()
        target_out.mkdir(parents=True, exist_ok=True)

        # Pre-slice each blind target once (0 tokens) so all variants & repeats receive identical AST slices
        slice_cache: dict[str, tuple[BlindTarget, SliceReport, SymbolLookupStore]] = {}
        for entry in entries:
            blind = entry.to_blind_target(manifest.manifest_dir)
            s_rep, s_store = self._obtain_slices(blind, target_out / "cached_slices" / entry.case_id)
            slice_cache[entry.case_id] = (blind, s_rep, s_store)

        all_case_rows: list[dict[str, Any]] = []
        metrics_by_variant: list[VariantMetrics] = []

        for variant in variants:
            variant_rows: list[dict[str, Any]] = []
            for rep_idx in range(1, max(1, int(repeats)) + 1):
                for entry in entries:
                    blind, slice_rep, sym_store = slice_cache[entry.case_id]
                    row = self._run_single_case(
                        variant=variant,
                        repeat_index=rep_idx,
                        entry=entry,
                        blind=blind,
                        slice_rep=slice_rep,
                        sym_store=sym_store,
                        verify_in_lab=verify_in_lab,
                        agent_timeout_sec=agent_timeout_sec,
                    )
                    variant_rows.append(row)
                    all_case_rows.append(row)

            metrics_by_variant.append(compute_variant_metrics(variant, variant_rows))

        summary_doc = {
            "corpus": manifest.stats(split=split),
            "repeats": max(1, int(repeats)),
            "variants": [m.to_dict() for m in metrics_by_variant],
        }
        metric_map = {m.variant: m for m in metrics_by_variant}
        raw_metrics = metric_map.get("raw_agent_direct")
        framework_variant_name = (
            "deep_agentic_skeptic_oracle"
            if "deep_agentic_skeptic_oracle" in metric_map
            else "slicer_multi_agent_skeptic_oracle"
        )
        framework_metrics = metric_map.get(framework_variant_name)
        if raw_metrics is not None and framework_metrics is not None:
            strict_improvements = 0
            comparisons = {
                "recall_delta": framework_metrics.recall - raw_metrics.recall,
                "precision_delta": framework_metrics.precision - raw_metrics.precision,
                "f1_delta": framework_metrics.f1_score - raw_metrics.f1_score,
                "false_positive_rate_delta": framework_metrics.false_positive_rate - raw_metrics.false_positive_rate,
                "patch_pair_pass_rate_delta": framework_metrics.patch_pair_pass_rate - raw_metrics.patch_pair_pass_rate,
                "mean_tokens_per_execution_delta": framework_metrics.mean_tokens_per_execution - raw_metrics.mean_tokens_per_execution,
                "valid_json_rate_delta": framework_metrics.valid_json_rate - raw_metrics.valid_json_rate,
                "schema_valid_rate_delta": framework_metrics.schema_valid_rate - raw_metrics.schema_valid_rate,
                "lab_probe_rate_delta": framework_metrics.lab_probe_rate - raw_metrics.lab_probe_rate,
                "incomplete_rate_delta": framework_metrics.incomplete_rate - raw_metrics.incomplete_rate,
                "workflow_recovery_rate_delta": framework_metrics.workflow_recovery_rate - raw_metrics.workflow_recovery_rate,
                "attacker_origin_validity_rate_delta": framework_metrics.attacker_origin_validity_rate - raw_metrics.attacker_origin_validity_rate,
                "replay_out_of_order_coverage_delta": framework_metrics.replay_out_of_order_coverage - raw_metrics.replay_out_of_order_coverage,
                "adaptive_pivot_rate_delta": framework_metrics.adaptive_pivot_rate - raw_metrics.adaptive_pivot_rate,
                "novelty_localization_rate_delta": framework_metrics.novelty_localization_rate - raw_metrics.novelty_localization_rate,
            }
            if comparisons["recall_delta"] > 0:
                strict_improvements += 1
            if comparisons["precision_delta"] > 0:
                strict_improvements += 1
            if comparisons["false_positive_rate_delta"] < 0:
                strict_improvements += 1
            if comparisons["patch_pair_pass_rate_delta"] > 0:
                strict_improvements += 1
            summary_doc["framework_comparison"] = {
                "raw_variant": "raw_agent_direct",
                "framework_variant": framework_variant_name,
                "deltas": {key: round(value, 6) for key, value in comparisons.items()},
                "framework_tokens_per_true_positive": framework_metrics.tokens_per_true_positive,
                "raw_tokens_per_true_positive": raw_metrics.tokens_per_true_positive,
                "strict_quality_improvements": strict_improvements,
                "framework_value_gate": bool(
                    framework_metrics.recall >= raw_metrics.recall
                    and framework_metrics.precision >= raw_metrics.precision
                    and framework_metrics.false_positive_rate <= raw_metrics.false_positive_rate
                    and framework_metrics.patch_pair_pass_rate >= raw_metrics.patch_pair_pass_rate
                    and strict_improvements >= 1
                ),
            }
        self._write_outputs(target_out, summary_doc, metrics_by_variant, all_case_rows)
        return summary_doc

    def _run_single_case(
        self,
        *,
        variant: str,
        repeat_index: int,
        entry: CorpusEntry,
        blind: BlindTarget,
        slice_rep: SliceReport,
        sym_store: SymbolLookupStore,
        verify_in_lab: bool,
        agent_timeout_sec: int = 180,
    ) -> dict[str, Any]:
        min_score = self.orchestrator.sf_config.budget.min_slice_priority_score
        max_slices = self.orchestrator.sf_config.budget.max_slices_per_plugin

        if variant == "static_only":
            flagged_slices = [
                s.to_dict() for s in slice_rep.slices if s.priority_score >= min_score
            ][:max_slices]
            localized_tp = False
            off_target = 0
            if entry.is_vulnerable and entry.ground_truth is not None:
                for sl_dict in flagged_slices:
                    if entry.ground_truth.matches_localization(sl_dict):
                        localized_tp = True
                    else:
                        off_target += 1
            return {
                "variant": variant,
                "repeat_index": repeat_index,
                "case_id": entry.case_id,
                "pair_group_id": entry.pair_group_id,
                "plugin_slug": entry.plugin_slug,
                "plugin_version": entry.plugin_version,
                "is_vulnerable": entry.is_vulnerable,
                "execution_failed": False,
                "execution_failed_fp": False,
                "confirmed_count": len(flagged_slices),
                "localized_tp": localized_tp,
                "off_target_findings": off_target,
                "static_reduction_pct": slice_rep.static_reduction_pct,
                "tokens_used": 0,
                "llm_calls_made": 0,
                "skeptic_true_rejections": 0,
                "skeptic_false_rejections": 0,
                "valid_json": 1,
                "schema_valid": 1,
                "lab_probes": 0,
                "incomplete": False,
                "dossier_ready_count": 0,
            }

        if variant == "raw_agent_direct":
            return self._run_raw_agent_case(
                repeat_index=repeat_index,
                entry=entry,
                blind=blind,
                slice_rep=slice_rep,
                verify_in_lab=verify_in_lab,
                agent_timeout_sec=agent_timeout_sec,
            )

        enable_skeptic = (variant == "slicer_multi_agent_skeptic_oracle")
        deep_agentic = variant == "deep_agentic_skeptic_oracle"
        proj_slug = f"eval_{variant}_{entry.case_id}_r{repeat_index}"

        try:
            res = self.orchestrator.run_target(
                blind.source_path if blind.source_path.exists() else blind.plugin_slug,
                project_slug=proj_slug,
                plugin_slug=blind.plugin_slug,
                plugin_version=blind.plugin_version,
                mode="benchmark" if enable_skeptic or deep_agentic else "ablation_single",
                verify_in_lab=verify_in_lab,
                enable_skeptic=enable_skeptic or deep_agentic,
                enable_patch_diff=False,
                use_llm_cache=(repeat_index == 1),
                precomputed_slices=None if deep_agentic else (slice_rep, sym_store),
                depth="deep" if deep_agentic else "auto",
                max_duration_minutes=max(1, (int(agent_timeout_sec) + 59) // 60) if deep_agentic else None,
            )
        except SwampFenceError:
            return {
                "variant": variant,
                "repeat_index": repeat_index,
                "case_id": entry.case_id,
                "pair_group_id": entry.pair_group_id,
                "plugin_slug": entry.plugin_slug,
                "plugin_version": entry.plugin_version,
                "is_vulnerable": entry.is_vulnerable,
                "execution_failed": True,
                "execution_failed_fp": False,
                "confirmed_count": 0,
                "localized_tp": False,
                "off_target_findings": 0,
                "static_reduction_pct": slice_rep.static_reduction_pct,
                "tokens_used": 0,
                "llm_calls_made": 0,
                "skeptic_true_rejections": 0,
                "skeptic_false_rejections": 0,
                "valid_json": 0,
                "schema_valid": 0,
                "lab_probes": 0,
                "incomplete": True,
                "dossier_ready_count": 0,
            }

        store = EngagementStore.for_project(self.orchestrator.lab_config.repo_root, proj_slug)
        confirmed = store.list_hypotheses(run_id=res.run_id, status=STATUS_CONFIRMED)
        skeptic_rejected = store.list_hypotheses(run_id=res.run_id, status=STATUS_SKEPTIC_REJECTED)

        localized_tp = False
        off_target = 0
        if entry.is_vulnerable and entry.ground_truth is not None:
            for hyp in confirmed:
                if entry.ground_truth.matches_localization(hyp):
                    localized_tp = True
                else:
                    off_target += 1

        sk_true_rej = 0
        sk_false_rej = 0
        for rej in skeptic_rejected:
            if entry.is_vulnerable and entry.ground_truth is not None and entry.ground_truth.matches_localization(rej):
                sk_false_rej += 1
            else:
                sk_true_rej += 1

        b_usage = res.summary.get("budget_usage") or {}
        diagnostics = res.summary.get("diagnostics") if isinstance(res.summary.get("diagnostics"), dict) else {}
        gt = entry.ground_truth
        workflow_required = bool(gt and gt.requires_workflow)
        workflow_recovered = int(diagnostics.get("workflow_experiments_accepted") or 0) > 0
        cross_component_required = bool(gt and gt.requires_cross_component_localization)
        novelty_localized = bool(cross_component_required and any(
            str(record.get("root_cause_novelty") or "").startswith("NOVEL_ARCHITECTURAL")
            for record in (res.post_freeze_novelty or [])
            if isinstance(record, dict)
        ))
        llm_calls = store.list_llm_calls(run_id=res.run_id)
        if diagnostics:
            agent_json_rounds = int(diagnostics.get("agent_json_rounds") or 0)
            agent_valid_json_rounds = int(diagnostics.get("agent_valid_json_rounds") or 0)
            agent_schema_rejections = int(diagnostics.get("agent_schema_rejections") or 0)
            valid_json_flag = int(agent_valid_json_rounds > 0)
            schema_valid_flag = int(agent_valid_json_rounds > 0 and agent_schema_rejections < max(1, agent_json_rounds))
            lab_probes_count = int(diagnostics.get("lab_probes") or 0)
        else:
            valid_json_flag = int(any(str(c.get("decision") or "") not in ("", "ERROR", "JSON_ERROR", "DEEP_ERROR") for c in llm_calls))
            schema_valid_flag = int(any(str(c.get("decision") or "") in ("PROPOSE_HYPOTHESIS", "DISMISS_SAFE", "APPROVE_FOR_ORACLE", "REJECT_FALSE_POSITIVE", "COMPLETE", "IN_PROGRESS") for c in llm_calls))
            lab_probes_count = int(len(confirmed) + len(skeptic_rejected))
        return {
            "variant": variant,
            "repeat_index": repeat_index,
            "case_id": entry.case_id,
            "pair_group_id": entry.pair_group_id,
            "plugin_slug": entry.plugin_slug,
            "plugin_version": entry.plugin_version,
            "is_vulnerable": entry.is_vulnerable,
            "execution_failed": res.run_status not in ("COMPLETED", "BUDGET_EXHAUSTED"),
            "execution_failed_fp": False,
            "confirmed_count": len(confirmed),
            "localized_tp": localized_tp,
            "off_target_findings": off_target,
            "static_reduction_pct": slice_rep.static_reduction_pct,
            "tokens_used": int(b_usage.get("tokens_used") or 0),
            "llm_calls_made": int(b_usage.get("llm_calls_made") or 0),
            "skeptic_true_rejections": sk_true_rej,
            "skeptic_false_rejections": sk_false_rej,
            "valid_json": valid_json_flag,
            "schema_valid": schema_valid_flag,
            "lab_probes": lab_probes_count,
            "incomplete": res.run_status not in ("COMPLETED", "BUDGET_EXHAUSTED"),
            "dossier_ready_count": sum(
                1 for dossier in res.dossiers if dossier.get("report_status") == "READY_FOR_HUMAN_REVIEW"
            ),
            "workflow_required": workflow_required,
            "workflow_recovered": workflow_recovered,
            "attacker_origin_valid_confirmations": int(diagnostics.get("attacker_origin_valid_confirmations") or 0),
            "replay_variants_required": int(gt.requires_replay_variants) if gt else 0,
            "replay_variants_exercised": int(diagnostics.get("replay_variants_exercised") or 0),
            "adaptive_pivot_opportunities": int(diagnostics.get("adaptive_pivot_opportunities") or 0),
            "adaptive_pivots": int(diagnostics.get("adaptive_pivots") or 0),
            "cross_component_required": cross_component_required,
            "novelty_localized": novelty_localized,
        }

    def _run_raw_agent_case(
        self,
        *,
        repeat_index: int,
        entry: CorpusEntry,
        blind: BlindTarget,
        slice_rep: SliceReport,
        verify_in_lab: bool,
        agent_timeout_sec: int,
    ) -> dict[str, Any]:
        """Run the direct-agent baseline with the same source, model, deadline, and deterministic Oracle."""
        base = {
            "variant": "raw_agent_direct",
            "repeat_index": repeat_index,
            "case_id": entry.case_id,
            "pair_group_id": entry.pair_group_id,
            "plugin_slug": entry.plugin_slug,
            "plugin_version": entry.plugin_version,
            "is_vulnerable": entry.is_vulnerable,
            "static_reduction_pct": slice_rep.static_reduction_pct,
            "skeptic_true_rejections": 0,
            "skeptic_false_rejections": 0,
            "dossier_ready_count": 0,
            "valid_json": 0,
            "schema_valid": 0,
            "workflow_required": bool(entry.ground_truth and entry.ground_truth.requires_workflow),
            "workflow_recovered": False,
            "attacker_origin_valid_confirmations": 0,
            "replay_variants_required": int(entry.ground_truth.requires_replay_variants) if entry.ground_truth else 0,
            "replay_variants_exercised": 0,
            "adaptive_pivot_opportunities": 0,
            "adaptive_pivots": 0,
            "cross_component_required": bool(entry.ground_truth and entry.ground_truth.requires_cross_component_localization),
            "novelty_localized": False,
        }
        transport = self.orchestrator.transport
        if not hasattr(transport, "ask_agentic"):
            return {
                **base,
                "execution_failed": True,
                "execution_failed_fp": False,
                "confirmed_count": 0,
                "localized_tp": False,
                "off_target_findings": 0,
                "tokens_used": 0,
                "llm_calls_made": 0,
                "valid_json": 0,
                "lab_probes": 0,
                "incomplete": True,
                "error": "transport.ask_agentic is unavailable",
            }

        prompt = (
            "Audit this plugin end-to-end for one Wordfence-eligible security boundary violation. "
            "Read only the current plugin source. Spend the turn tracing the highest-impact path and then return the required JSON. "
            "Use no more than 8 tool calls. Plugin slug is "
            f"{blind.plugin_slug!r}."
        )
        agent_source = blind.source_path
        if agent_source.is_file():
            agent_source = stage_blind_plugin_source(
                agent_source,
                self.orchestrator.lab_config.repo_root / "engagements" / "_benchmark_sources" / entry.case_id,
            )
        started = time.perf_counter()
        try:
            response: LLMResponse = transport.ask_agentic(
                role="raw_baseline",
                model=self.orchestrator.sf_config.roles.get("analyst", ""),
                system_prompt=_RAW_AGENT_SYSTEM_PROMPT,
                user_prompt=prompt,
                cwd=agent_source,
                tools=("read", "grep", "glob"),
                session_dir=self.orchestrator.lab_config.repo_root / "engagements" / "_benchmark_sessions",
                thinking_level="high",
                timeout_sec=max(30, int(agent_timeout_sec)),
                blind_root=agent_source,
                require_json=True,
            )
        except Exception as exc:  # benchmark records infrastructure failure as a failed execution
            return {
                **base,
                "execution_failed": True,
                "execution_failed_fp": False,
                "confirmed_count": 0,
                "localized_tp": False,
                "off_target_findings": 0,
                "tokens_used": 0,
                "llm_calls_made": 1,
                "valid_json": 0,
                "lab_probes": 0,
                "incomplete": True,
                "latency_ms": int((time.perf_counter() - started) * 1000),
                "error": str(exc),
            }

        payload = response.parsed_json if isinstance(response.parsed_json, dict) else None
        required_candidate_keys = {
            "status",
            "title",
            "violated_invariant",
            "verification_spec",
            "vulnerable_file",
            "vulnerable_symbol",
            "vulnerable_hook_or_route",
        }
        schema_valid = bool(payload is not None and required_candidate_keys.issubset(payload))
        common = {
            **base,
            "tokens_used": int(response.total_tokens),
            "llm_calls_made": 1,
            "latency_ms": int(response.latency_ms or (time.perf_counter() - started) * 1000),
            "valid_json": int(payload is not None),
            "schema_valid": int(schema_valid),
        }
        if payload is None or str(payload.get("status") or "").upper() != "CANDIDATE":
            return {
                **common,
                "execution_failed": payload is None,
                "execution_failed_fp": False,
                "confirmed_count": 0,
                "localized_tp": False,
                "off_target_findings": 0,
                "lab_probes": 0,
                "incomplete": payload is None,
                "error": response.error or "No candidate returned",
            }

        invariant = str(payload.get("violated_invariant") or "").strip()
        raw_spec = payload.get("verification_spec")
        try:
            spec = normalize_verification_spec_dict(
                raw_spec,
                hypothesis_id=f"RAW-{entry.case_id}-{repeat_index}",
                plugin_slug=blind.plugin_slug,
                violated_invariant=invariant,
                strict_assertions=True,
            )
        except Exception as exc:
            return {
                **common,
                "execution_failed": True,
                "execution_failed_fp": False,
                "confirmed_count": 0,
                "localized_tp": False,
                "off_target_findings": 0,
                "lab_probes": 0,
                "incomplete": True,
                "error": f"invalid verification spec: {exc}",
            }

        if not verify_in_lab:
            return {
                **common,
                "execution_failed": False,
                "execution_failed_fp": False,
                "confirmed_count": 0,
                "localized_tp": False,
                "off_target_findings": 0,
                "lab_probes": 0,
                "incomplete": True,
                "error": "verify_in_lab disabled",
            }

        evidence_dir = (
            self.orchestrator.lab_config.repo_root
            / "engagements"
            / f"eval_raw_agent_{entry.case_id}_r{repeat_index}"
            / "evidence"
        )
        try:
            oracle_result = self.orchestrator.oracle.verify(spec, evidence_root=evidence_dir)
        except Exception as exc:
            return {
                **common,
                "execution_failed": True,
                "execution_failed_fp": False,
                "confirmed_count": 0,
                "localized_tp": False,
                "off_target_findings": 0,
                "lab_probes": 1,
                "incomplete": True,
                "error": f"oracle error: {exc}",
            }

        record = {
            "entrypoint": {
                "registered_file": str(payload.get("vulnerable_file") or ""),
                "callback": str(payload.get("vulnerable_symbol") or ""),
                "hook_or_route": str(payload.get("vulnerable_hook_or_route") or ""),
            },
            "call_chain": [str(payload.get("vulnerable_symbol") or "")],
        }
        localized = bool(entry.is_vulnerable and entry.ground_truth and entry.ground_truth.matches_localization(record))
        passed = bool(oracle_result.passed)
        confirmed_count = int(passed)
        workflow_recovered = bool(
            payload.get("workflow_id") or payload.get("mission_id")
        ) and bool(spec.setup_requests) and bool(spec.counterfactual_control)
        origin_valid = int(passed and spec.actor in {"unauthenticated", "subscriber", "contributor", "author"})
        return {
            **common,
            "execution_failed": False,
            "execution_failed_fp": bool((not entry.is_vulnerable) and passed),
            "confirmed_count": confirmed_count,
            "localized_tp": bool(passed and localized),
            "off_target_findings": int(passed and entry.is_vulnerable and not localized),
            "lab_probes": 1,
            "incomplete": False,
            "dossier_ready_count": 0,
            "oracle_verdict": oracle_result.verdict,
            "workflow_recovered": workflow_recovered,
            "attacker_origin_valid_confirmations": origin_valid,
            "replay_variants_exercised": len(spec.workflow_variants) if workflow_recovered else 0,
        }

    @staticmethod
    def _write_outputs(
        out_dir: Path,
        summary_doc: dict[str, Any],
        metrics_list: list[VariantMetrics],
        case_rows: list[dict[str, Any]],
    ) -> None:
        # 1. Atomic eval_summary.json
        json_path = out_dir / "eval_summary.json"
        raw_json = json.dumps(summary_doc, indent=2, ensure_ascii=False).encode("utf-8")
        tmp_j = json_path.with_suffix(".json.tmp")
        tmp_j.write_bytes(raw_json)
        os.replace(tmp_j, json_path)

        # 2. Case-level CSV for statistical tests (paired McNemar / Wilcoxon in R or Python)
        csv_path = out_dir / "eval_case_runs.csv"
        if case_rows:
            fieldnames = list(dict.fromkeys(key for row in case_rows for key in row.keys()))
            with csv_path.open("w", encoding="utf-8", newline="") as fp:
                writer = csv.DictWriter(fp, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows({key: row.get(key, "") for key in fieldnames} for row in case_rows)

        # 3. Publication-ready Markdown ablation table
        c_stats = summary_doc["corpus"]
        md_lines = [
            f"# Swamp Fence — Benchmark & Ablation Evaluation Report ({c_stats['name']})",
            "",
            f"- **Split:** `{c_stats['split']}` | **Total Cases:** `{c_stats['total_cases']}` "
            f"(`{c_stats['positive_vulnerable_cases']}` Positive Vulnerable, "
            f"`{c_stats['negative_patched_controls']}` Patched Hard Negatives, "
            f"`{c_stats['matched_vuln_patch_pairs']}` Matched Pairs)",
            f"- **Repeats per Variant:** `{summary_doc['repeats']}`",
            "",
            "## Ablation Comparison Table",
            "",
            "| Variant | Precision | Recall | F1 | FPR (Patched) | Pair Pass | Mean Tokens/Case | Tokens/TP | Valid JSON | Schema Valid | Lab Probe Rate | Incomplete Rate | Skeptic Saved FP | Skeptic Damaged TP |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for m in metrics_list:
            tok_tp_str = f"{m.tokens_per_true_positive:,.0f}" if m.tokens_per_true_positive is not None else "N/A"
            md_lines.append(
                f"| `{m.variant}` | {m.precision:.3f} | {m.recall:.3f} | {m.f1_score:.3f} | "
                f"{m.false_positive_rate:.3f} | {m.patch_pair_pass_rate:.3f} | "
                f"{m.mean_tokens_per_execution:,.0f} | {tok_tp_str} | {m.valid_json_rate:.3f} | "
                f"{m.schema_valid_rate:.3f} | {m.lab_probe_rate:.3f} | {m.incomplete_rate:.3f} | "
                f"{m.skeptic_true_rejections} | {m.skeptic_false_rejections} |"
            )

        comparison = summary_doc.get("framework_comparison")
        if isinstance(comparison, dict):
            md_lines.extend(
                [
                    "",
                    "## Direct-agent comparison",
                    "",
                    f"- Framework value gate: `{comparison.get('framework_value_gate')}`",
                    f"- Strict quality improvements: `{comparison.get('strict_quality_improvements')}`",
                    f"- Deltas: `{json.dumps(comparison.get('deltas') or {}, ensure_ascii=False, sort_keys=True)}`",
                ]
            )

        md_lines.extend(
            [
                "",
                "## Agentic novelty metrics",
                "",
                "| Variant | Workflow recovery | Attacker-origin validity | Replay coverage | Adaptive pivot rate | Novelty localization |",
                "|---|---:|---:|---:|---:|---:|",
            ]
        )
        for m in metrics_list:
            md_lines.append(
                f"| `{m.variant}` | {m.workflow_recovery_rate:.3f} | {m.attacker_origin_validity_rate:.3f} | "
                f"{m.replay_out_of_order_coverage:.3f} | {m.adaptive_pivot_rate:.3f} | {m.novelty_localization_rate:.3f} |"
            )

        md_lines.append("")
        md_sha = hashlib.sha256("\n".join(md_lines).encode("utf-8")).hexdigest()[:16]
        md_lines.append(f"_Report integrity hash: `{md_sha}`_")
        (out_dir / "eval_report.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
