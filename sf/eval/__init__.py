"""Academic benchmark corpus loader (anti-data-leakage) and multi-configuration ablation evaluator."""

from __future__ import annotations

from .ablation import ABLATION_VARIANTS, BENCHMARK_VARIANTS, DEEP_BENCHMARK_VARIANTS, AblationEvaluator, VariantMetrics
from .corpus import BlindTarget, CorpusEntry, CorpusManifest, GroundTruthSpec

__all__ = [
    "ABLATION_VARIANTS",
    "BENCHMARK_VARIANTS",
    "DEEP_BENCHMARK_VARIANTS",
    "AblationEvaluator",
    "BlindTarget",
    "CorpusEntry",
    "CorpusManifest",
    "GroundTruthSpec",
    "VariantMetrics",
]
