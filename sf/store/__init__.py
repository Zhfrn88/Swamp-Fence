"""Immutable SQLite engagement ledger and zero-bypass Hard State Gate."""

from __future__ import annotations

from .ledger import (
    STATUS_CONFIRMED,
    STATUS_DUPLICATE_SKIPPED,
    STATUS_ERROR,
    STATUS_INCONSISTENT,
    STATUS_OUT_OF_SCOPE,
    STATUS_PENDING,
    STATUS_SAFE_OR_BLOCKED,
    STATUS_SKEPTIC_REJECTED,
    STATUS_SPEC_INVALID,
    STATUS_VERIFYING,
    EngagementStore,
    LLMCallRecord,
)

__all__ = [
    "STATUS_CONFIRMED",
    "STATUS_DUPLICATE_SKIPPED",
    "STATUS_ERROR",
    "STATUS_INCONSISTENT",
    "STATUS_OUT_OF_SCOPE",
    "STATUS_PENDING",
    "STATUS_SAFE_OR_BLOCKED",
    "STATUS_SKEPTIC_REJECTED",
    "STATUS_SPEC_INVALID",
    "STATUS_VERIFYING",
    "EngagementStore",
    "LLMCallRecord",
]
