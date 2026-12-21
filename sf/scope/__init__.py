"""Scope & Target Intelligence enforcing repository provenance, boundaries, and container limits."""

from __future__ import annotations

from .intelligence import ContainerIsolationPolicy, ScopeIntelligence, ScopeManifest
from .wordfence_eligibility import (
    CRITICAL_SITE_TAKEOVER_OPTIONS,
    HIGH_PRIV_OUT_OF_SCOPE_ACTORS,
    MID_PRIV_RESTRICTED_ACTORS,
    WORDFENCE_PRIMARY_ACTORS,
    WordfenceEligibilityGate,
    WordfenceEligibilityResult,
    extract_mutated_options,
    is_cosmetic_notice_option,
    is_noise_option,
)

__all__ = [
    "CRITICAL_SITE_TAKEOVER_OPTIONS",
    "ContainerIsolationPolicy",
    "HIGH_PRIV_OUT_OF_SCOPE_ACTORS",
    "MID_PRIV_RESTRICTED_ACTORS",
    "ScopeIntelligence",
    "ScopeManifest",
    "WORDFENCE_PRIMARY_ACTORS",
    "WordfenceEligibilityGate",
    "WordfenceEligibilityResult",
    "extract_mutated_options",
    "is_cosmetic_notice_option",
    "is_noise_option",
]
