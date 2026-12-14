"""Stage 3 Deterministic PHP AST Slicer: call-graph traversal, guard pruning, and CompactSlice builder."""

from __future__ import annotations

from .analyzer import StaticSliceAnalyzer
from .models import CompactSlice, SliceReport, SymbolLookupStore
from .runner import PhpAstRunner

__all__ = [
    "CompactSlice",
    "PhpAstRunner",
    "SliceReport",
    "StaticSliceAnalyzer",
    "SymbolLookupStore",
]
