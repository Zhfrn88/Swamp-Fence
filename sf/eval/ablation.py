"""Multi-configuration ablation runner & statistical metrics aggregator for academic validation."""

from __future__ import annotations

import csv
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from ..errors import SwampFenceError
from ..orchestrator.runner import SwampFenceOrchestrator
from ..store.ledger import STATUS_CONFIRMED, STATUS_SKEPTIC_REJECTED, EngagementStore
from ..wp_slicer.models import SliceReport, SymbolLookupStore
from ..wp_slicer.runner import PhpAstRunner
from .corpus import BlindTarget, CorpusEntry, CorpusManifest

ABLATION_VARIANTS: tuple[str, ...] = (
    "static_only",
    "slicer_single_agent_oracle",
    "slicer_multi_agent_skeptic_oracle",
)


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
    ) -> dict[str, Any]:
        entries = manifest.select_entries(split=split)
        if not entries:
            raise SwampFenceError(f"Tidak ada entri korpus untuk split={split!r}.")
        for v in variants:
            if v not in ABLATION_VARIANTS:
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
                    )
                    variant_rows.append(row)
                    all_case_rows.append(row)

            metrics_by_variant.append(compute_variant_metrics(variant, variant_rows))

        summary_doc = {
            "corpus": manifest.stats(split=split),
            "repeats": max(1, int(repeats)),
            "variants": [m.to_dict() for m in metrics_by_variant],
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
            }

        enable_skeptic = (variant == "slicer_multi_agent_skeptic_oracle")
        proj_slug = f"eval_{variant}_{entry.case_id}_r{repeat_index}"

        try:
            res = self.orchestrator.run_target(
                blind.source_path if blind.source_path.exists() else blind.plugin_slug,
                project_slug=proj_slug,
                plugin_slug=blind.plugin_slug,
                plugin_version=blind.plugin_version,
                mode="benchmark" if enable_skeptic else "ablation_single",
                verify_in_lab=verify_in_lab,
                enable_skeptic=enable_skeptic,
                enable_patch_diff=False,
                use_llm_cache=(repeat_index == 1),
                precomputed_slices=(slice_rep, sym_store),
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
            fieldnames = list(case_rows[0].keys())
            with csv_path.open("w", encoding="utf-8", newline="") as fp:
                writer = csv.DictWriter(fp, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(case_rows)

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
            "| Variant | Precision | Recall | F1 | FPR (Patched) | Pair Pass | Mean Tokens/Case | Tokens/TP | Skeptic Saved FP | Skeptic Damaged TP |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for m in metrics_list:
            tok_tp_str = f"{m.tokens_per_true_positive:,.0f}" if m.tokens_per_true_positive is not None else "N/A"
            md_lines.append(
                f"| `{m.variant}` | {m.precision:.3f} | {m.recall:.3f} | {m.f1_score:.3f} | "
                f"{m.false_positive_rate:.3f} | {m.patch_pair_pass_rate:.3f} | "
                f"{m.mean_tokens_per_execution:,.0f} | {tok_tp_str} | "
                f"{m.skeptic_true_rejections} | {m.skeptic_false_rejections} |"
            )

        md_lines.append("")
        md_sha = hashlib.sha256("\n".join(md_lines).encode("utf-8")).hexdigest()[:16]
        md_lines.append(f"_Report integrity hash: `{md_sha}`_")
        (out_dir / "eval_report.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
