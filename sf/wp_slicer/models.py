"""Typed data models for deterministic WordPress code slices and O(1) symbol expansion."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def _atomic_write_json(path: Path, payload: Any) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
    sha = hashlib.sha256(encoded).hexdigest()
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(encoded)
    os.replace(tmp, path)
    return sha


@dataclass(frozen=True)
class CompactSlice:
    """Minimal, self-contained entrypoint-to-sink code slice passed to @analyst & @skeptic."""

    slice_id: str
    plugin_slug: str
    track: str
    severity_tier: str
    priority_score: float
    entrypoint: dict[str, Any]
    call_chain: list[str]
    reachable_sinks: list[dict[str, Any]]
    reachable_sources: list[dict[str, Any]]
    effective_guards: dict[str, Any]
    static_risk_flags: list[str]
    code_blocks: list[dict[str, Any]]
    total_code_lines: int
    expandable_callees: list[str] = field(default_factory=list)
    prior_patch_context: str | None = None
    known_advisory_overlap: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "slice_id": self.slice_id,
            "plugin_slug": self.plugin_slug,
            "track": self.track,
            "severity_tier": self.severity_tier,
            "priority_score": round(self.priority_score, 2),
            "entrypoint": dict(self.entrypoint),
            "call_chain": list(self.call_chain),
            "reachable_sinks": [dict(s) for s in self.reachable_sinks],
            "reachable_sources": [dict(s) for s in self.reachable_sources],
            "effective_guards": dict(self.effective_guards),
            "static_risk_flags": list(self.static_risk_flags),
            "prior_patch_context": self.prior_patch_context,
            "known_advisory_overlap": [dict(a) for a in self.known_advisory_overlap],
            "total_code_lines": self.total_code_lines,
            "expandable_callees": list(self.expandable_callees),
            "code_blocks": [dict(b) for b in self.code_blocks],
        }


@dataclass(frozen=True)
class SliceReport:
    """Full deterministic static slicing output & academic token-reduction telemetry."""

    plugin_slug: str
    php_files_scanned: int
    php_files_parsed: int
    parse_error_count: int
    total_symbols: int
    total_entrypoints_found: int
    safe_pruned_count: int
    no_sink_or_input_pruned_count: int
    candidate_slice_count: int
    static_reduction_pct: float
    pruned_entrypoints: list[dict[str, Any]]
    slices: list[CompactSlice]
    surface_lead_kept_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "plugin_slug": self.plugin_slug,
            "php_files_scanned": self.php_files_scanned,
            "php_files_parsed": self.php_files_parsed,
            "parse_error_count": self.parse_error_count,
            "total_symbols": self.total_symbols,
            "total_entrypoints_found": self.total_entrypoints_found,
            "safe_pruned_count": self.safe_pruned_count,
            "no_sink_or_input_pruned_count": self.no_sink_or_input_pruned_count,
            "candidate_slice_count": self.candidate_slice_count,
            "static_reduction_pct": round(self.static_reduction_pct, 2),
            "pruned_entrypoints": [dict(p) for p in self.pruned_entrypoints],
            "slices": [s.to_dict() for s in self.slices],
            "surface_lead_kept_count": self.surface_lead_kept_count,
        }

    def save(self, out_dir: Path, symbols_map: dict[str, dict[str, Any]]) -> dict[str, str]:
        """Persist `slice_report.json` and `symbol_index.json` atomically for Phase 3 agents."""
        target = Path(out_dir).resolve()
        target.mkdir(parents=True, exist_ok=True)
        report_file = target / "slice_report.json"
        sym_file = target / "symbol_index.json"

        rep_sha = _atomic_write_json(report_file, self.to_dict())
        sym_sha = _atomic_write_json(sym_file, symbols_map)
        return {
            "slice_report_path": str(report_file),
            "slice_report_sha256": rep_sha,
            "symbol_index_path": str(sym_file),
            "symbol_index_sha256": sym_sha,
        }


class SymbolLookupStore:
    """O(1) bounded helper lookup used when @analyst requests 1-hop context expansion."""

    def __init__(self, symbols: dict[str, dict[str, Any]]) -> None:
        self._symbols = symbols

    @classmethod
    def from_file(cls, symbol_index_path: Path) -> SymbolLookupStore:
        raw = json.loads(Path(symbol_index_path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Format symbol_index.json tidak valid: {symbol_index_path}")
        return cls(raw)

    def expand_symbol(self, symbol_id: str, *, max_lines: int = 220) -> dict[str, Any] | None:
        rec = self._symbols.get(symbol_id)
        if not isinstance(rec, dict):
            return None
        code_lines = str(rec.get("code") or "").splitlines()
        if len(code_lines) > max_lines:
            code_lines = code_lines[:max_lines] + [f" ... | [capped at {max_lines} lines]"]
        return {
            "symbol": symbol_id,
            "file": rec.get("file"),
            "start_line": rec.get("start_line"),
            "end_line": rec.get("end_line"),
            "guards": rec.get("guards", []),
            "sinks": rec.get("sinks", []),
            "code": "\n".join(code_lines),
        }
