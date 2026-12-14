"""WordPress & Wordfence Ecosystem Program Knowledge Graph (PKG) Adapters & Feature Detector."""

from __future__ import annotations

from .base import TargetDomainAdapter, select_adapter_for_target
from .detector import WordPressEcosystemDetector, WordPressStackReport
from .wordpress_php import WordPressPhpAdapter

__all__ = [
    "TargetDomainAdapter",
    "WordPressEcosystemDetector",
    "WordPressPhpAdapter",
    "WordPressStackReport",
    "select_adapter_for_target",
]
