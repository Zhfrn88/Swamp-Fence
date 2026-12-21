"""OMP-native multi-agent orchestrator, role configuration, and bounded LLM bridge."""

from __future__ import annotations

from .config import ROLES, SwampFenceConfig, TokenBudgetPolicy
from .discovery import OMPModel, discover_omp_models, locate_omp_binary
from .omp_bridge import LLMResponse, LLMTransport, OMPHeadlessBridge
from .preflight import auto_up_all, collect_doctor_report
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
    "auto_up_all",
    "collect_doctor_report",
    "discover_omp_models",
    "locate_omp_binary",
]
