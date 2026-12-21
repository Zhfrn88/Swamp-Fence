"""Frozen benchmark corpus manifest with strict ground-truth isolation from agents."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import SwampFenceError
from ..oracle.evaluator import SUPPORTED_INVARIANT_CLASSES


class CorpusError(SwampFenceError):
    """Raised when a benchmark corpus manifest is malformed or leaks ground truth."""


@dataclass(frozen=True)
class BlindTarget:
    """Ground-truth-stripped input passed to SwampFenceOrchestrator during evaluation runs."""

    case_id: str
    plugin_slug: str
    plugin_version: str
    source_path: Path


@dataclass(frozen=True)
class GroundTruthSpec:
    """Hidden oracle answer key read EXCLUSIVELY by the post-run evaluator (never passed to agents)."""

    cve_id: str | None
    cwe_id: int | None
    invariant_class: str
    vulnerable_file: str
    vulnerable_symbol: str = ""
    vulnerable_hook_or_route: str = ""
    requires_workflow: bool = False
    requires_replay_variants: int = 0
    requires_cross_component_localization: bool = False

    def __post_init__(self) -> None:
        if self.invariant_class not in SUPPORTED_INVARIANT_CLASSES:
            raise CorpusError(f"GroundTruth invariant_class tidak valid: {self.invariant_class!r}")
        if not self.vulnerable_file and not self.vulnerable_symbol and not self.vulnerable_hook_or_route:
            raise CorpusError(
                "GroundTruthSpec wajib mendefinisikan minimal salah satu dari vulnerable_file, vulnerable_symbol, atau vulnerable_hook_or_route."
            )

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GroundTruthSpec:
        cwe_raw = raw.get("cwe_id")
        return cls(
            cve_id=str(raw["cve_id"]).strip() if raw.get("cve_id") else None,
            cwe_id=int(cwe_raw) if str(cwe_raw or "").isdigit() else None,
            invariant_class=str(raw["invariant_class"]).strip(),
            vulnerable_file=str(raw.get("vulnerable_file") or "").replace("\\", "/").strip(),
            vulnerable_symbol=str(raw.get("vulnerable_symbol") or "").strip(),
            vulnerable_hook_or_route=str(raw.get("vulnerable_hook_or_route") or "").strip(),
            requires_workflow=bool(raw.get("requires_workflow", False)),
            requires_replay_variants=max(0, int(raw.get("requires_replay_variants") or 0)),
            requires_cross_component_localization=bool(raw.get("requires_cross_component_localization", False)),
        )

    def matches_localization(self, record: dict[str, Any]) -> bool:
        """Check whether a Hypothesis or CompactSlice localizes to the true vulnerable seam."""
        ep = record.get("entrypoint") or {}
        chain = [str(c) for c in (record.get("call_chain") or [])]

        hook_val = str(ep.get("hook_or_route") or "").strip()
        cb_val = str(ep.get("callback") or "").strip()
        reg_file = str(ep.get("registered_file") or "").replace("\\", "/").strip()

        if self.vulnerable_hook_or_route and hook_val == self.vulnerable_hook_or_route:
            return True

        if self.vulnerable_symbol:
            sym_low = self.vulnerable_symbol.lower()
            if cb_val.lower() == sym_low or cb_val.lower().endswith("::" + sym_low):
                return True
            for node in chain:
                n_low = node.lower()
                if n_low == sym_low or n_low.endswith("::" + sym_low):
                    return True

        if self.vulnerable_file:
            vf_low = self.vulnerable_file.lower().lstrip("/")
            if reg_file.lower().endswith(vf_low):
                return True
            for blk in record.get("code_blocks") or []:
                bfile = str(blk.get("file") or "").replace("\\", "/").lower()
                if bfile.endswith(vf_low):
                    return True

        return False


@dataclass(frozen=True)
class CorpusEntry:
    """Single benchmark test case (Positive Vulnerable Plugin or Hard Negative Patched Control)."""

    case_id: str
    split: str  # "dev" | "held_out_test"
    pair_group_id: str
    plugin_slug: str
    plugin_version: str
    source: str
    is_vulnerable: bool
    ground_truth: GroundTruthSpec | None = None

    def __post_init__(self) -> None:
        if not self.case_id or not self.plugin_slug:
            raise CorpusError("CorpusEntry wajib memiliki case_id dan plugin_slug.")
        if self.split not in ("dev", "held_out_test"):
            raise CorpusError(f"split harus 'dev' atau 'held_out_test', diterima: {self.split!r}")
        if self.is_vulnerable and self.ground_truth is None:
            raise CorpusError(f"Positive case {self.case_id!r} wajib memiliki ground_truth.")
        if not self.is_vulnerable and self.ground_truth is not None:
            raise CorpusError(f"Negative control {self.case_id!r} tidak boleh memiliki ground_truth.")

    def to_blind_target(self, manifest_dir: Path) -> BlindTarget:
        src_path = Path(self.source)
        if not src_path.is_absolute():
            src_path = (Path(manifest_dir).resolve() / src_path).resolve()
        return BlindTarget(
            case_id=self.case_id,
            plugin_slug=self.plugin_slug,
            plugin_version=self.plugin_version,
            source_path=src_path,
        )

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CorpusEntry:
        is_vuln = bool(raw.get("is_vulnerable"))
        gt_raw = raw.get("ground_truth")
        gt = GroundTruthSpec.from_dict(gt_raw) if isinstance(gt_raw, dict) else None
        return cls(
            case_id=str(raw["case_id"]).strip(),
            split=str(raw.get("split") or "held_out_test").strip(),
            pair_group_id=str(raw.get("pair_group_id") or raw["plugin_slug"]).strip(),
            plugin_slug=str(raw["plugin_slug"]).strip().lower(),
            plugin_version=str(raw["plugin_version"]).strip(),
            source=str(raw["source"]).strip(),
            is_vulnerable=is_vuln,
            ground_truth=gt,
        )


@dataclass(frozen=True)
class CorpusManifest:
    """Frozen collection of positive & negative WordPress plugin benchmark cases."""

    name: str
    frozen_date: str
    manifest_dir: Path
    entries: list[CorpusEntry]

    @classmethod
    def from_file(cls, path: Path) -> CorpusManifest:
        p = Path(path).resolve()
        if not p.is_file():
            raise CorpusError(f"File manifest korpus tidak ditemukan: {p}")
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise CorpusError(f"JSON manifest korpus rusak: {exc}") from exc

        if not isinstance(doc, dict) or not isinstance(doc.get("entries"), list):
            raise CorpusError("Manifest korpus wajib berupa JSON object dengan array 'entries'.")

        seen_ids: set[str] = set()
        entries: list[CorpusEntry] = []
        for item in doc["entries"]:
            entry = CorpusEntry.from_dict(item)
            if entry.case_id in seen_ids:
                raise CorpusError(f"Duplikasi case_id di dalam korpus: {entry.case_id!r}")
            seen_ids.add(entry.case_id)
            entries.append(entry)

        return cls(
            name=str(doc.get("name") or p.stem),
            frozen_date=str(doc.get("frozen_date") or ""),
            manifest_dir=p.parent,
            entries=entries,
        )

    def select_entries(self, *, split: str = "held_out_test") -> list[CorpusEntry]:
        if split == "all":
            return list(self.entries)
        return [e for e in self.entries if e.split == split]

    def stats(self, *, split: str = "all") -> dict[str, Any]:
        subset = self.select_entries(split=split)
        pos = sum(1 for e in subset if e.is_vulnerable)
        neg = sum(1 for e in subset if not e.is_vulnerable)
        groups: dict[str, set[bool]] = {}
        for e in subset:
            groups.setdefault(e.pair_group_id, set()).add(e.is_vulnerable)
        paired = sum(1 for flags in groups.values() if flags == {True, False})
        return {
            "name": self.name,
            "frozen_date": self.frozen_date,
            "split": split,
            "total_cases": len(subset),
            "positive_vulnerable_cases": pos,
            "negative_patched_controls": neg,
            "matched_vuln_patch_pairs": paired,
        }
