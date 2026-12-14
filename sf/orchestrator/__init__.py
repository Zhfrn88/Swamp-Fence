"""OMP-native multi-agent orchestrator, role configuration, and bounded LLM bridge."""

from __future__ import annotations

from .config import ROLES, SwampFenceConfig, TokenBudgetPolicy
from .discovery import OMPModel, discover_omp_models, locate_omp_binary
from .omp_bridge import LLMResponse, LLMTransport, OMPHeadlessBridge
from .runner import PipelineRunResult, SwampFenceOrchestrator

__all__ = [
    "LLMResponse",
    "LLMTransport",
    "OMPHeadlessBridge",
    "OMPModel",
    "PipelineRunResult",
    "ROLES",
    "SwampFenceConfig",
    "SwampFenceOrchestrator",
    "TokenBudgetPolicy",
    "discover_omp_models",
    "locate_omp_binary",
]
