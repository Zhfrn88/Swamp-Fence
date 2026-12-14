"""Adapter contract dedicated exclusively to the WordPress & Wordfence Ecosystem."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from ..contracts.v2 import PKGDocument
from ..pkg.state_mapper import EffectiveEntityAccess
from .detector import WordPressEcosystemDetector


class TargetDomainAdapter(Protocol):
    """Translates a WordPress Plugin or Theme into a State-Entity Program Knowledge Graph."""

    adapter_name: str

    def build_pkg(
        self,
        source_path: Path,
        *,
        target_id: str | None = None,
    ) -> tuple[PKGDocument, list[EffectiveEntityAccess]]: ...


def select_adapter_for_target(source_path: Path) -> TargetDomainAdapter:
    """Verify target belongs to the WordPress ecosystem and return WordPressPhpAdapter."""
    from .wordpress_php import WordPressPhpAdapter

    WordPressEcosystemDetector().assert_wordfence_target(Path(source_path))
    return WordPressPhpAdapter()
