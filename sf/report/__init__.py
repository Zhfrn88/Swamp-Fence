"""Deterministic FIRST.org CVSS v3.1 scoring and proof-gated Wordfence Bug Bounty Triage Dossier writer."""

from __future__ import annotations

from .cvss import CVSS31Result, calculate_cvss31, derive_cvss31_for_finding
from .dossier import DossierArtifact, WordfenceDossierGenerator

__all__ = [
    "CVSS31Result",
    "DossierArtifact",
    "WordfenceDossierGenerator",
    "calculate_cvss31",
    "derive_cvss31_for_finding",
]
