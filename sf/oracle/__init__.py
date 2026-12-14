"""Deterministic multi-signal verification oracle, guarded local client, and telemetry models."""

from __future__ import annotations

from .client import GuardedLocalClient, HttpProbeResponse
from .evaluator import DeterministicOracle, OracleResult, VerificationSpec
from .telemetry import RequestTrace, StateDiff, TelemetryReader, compute_state_diff

__all__ = [
    "DeterministicOracle",
    "GuardedLocalClient",
    "HttpProbeResponse",
    "OracleResult",
    "RequestTrace",
    "StateDiff",
    "TelemetryReader",
    "VerificationSpec",
    "compute_state_diff",
]
