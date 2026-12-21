"""Live OMP model catalog discovery and cross-gateway role ranking."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Iterable

from ..errors import SwampFenceError


class OMPDiscoveryError(SwampFenceError):
    """Raised when the `omp` CLI binary or its live model catalog cannot be queried."""


@dataclass(frozen=True)
class OMPModel:
    """Normalized chat model entry reported by `omp models --json`."""

    provider: str
    selector: str
    name: str
    context_window: int | None = None
    max_tokens: int | None = None
    tools_supported: bool = True

    @property
    def gateway(self) -> str:
        if "/" in self.selector:
            return self.selector.split("/", 1)[0]
        return self.provider

    def to_dict(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "gateway": self.gateway,
            "selector": self.selector,
            "name": self.name,
            "contextWindow": self.context_window,
            "maxTokens": self.max_tokens,
            "tools": self.tools_supported,
        }


def locate_omp_binary() -> str:
    """Locate the `omp` executable across Windows (.exe/.cmd) and POSIX environments."""
    candidates = [
        os.environ.get("OMP_BIN"),
        shutil.which("omp"),
        os.path.expandvars(r"%LOCALAPPDATA%\omp\omp.exe"),
        os.path.expandvars(r"%USERPROFILE%\.bun\bin\omp.exe"),
        os.path.expandvars(r"%APPDATA%\npm\omp.cmd"),
        "/usr/local/bin/omp",
    ]
    for cand in candidates:
        if cand and os.path.isfile(cand):
            return cand
    raise OMPDiscoveryError(
        "Binary `omp` tidak ditemukan di PATH. Pastikan OMP terpasang atau set environment variable OMP_BIN."
    )


def discover_omp_models(*, timeout_sec: int = 60, query: str = "") -> list[OMPModel]:
    """Query `omp models --json` and return deduplicated chat models."""
    omp_bin = locate_omp_binary()
    try:
        proc = subprocess.run(
            [omp_bin, "models", "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise OMPDiscoveryError(f"`omp models --json` timeout setelah {timeout_sec}s") from exc
    except OSError as exc:
        raise OMPDiscoveryError(f"Gagal menjalankan `omp models --json`: {exc}") from exc

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:300]
        raise OMPDiscoveryError(f"`omp models --json` gagal (rc={proc.returncode}): {detail}")

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise OMPDiscoveryError("Output `omp models --json` bukan JSON valid.") from exc

    rows = payload.get("models") if isinstance(payload, dict) else payload
    if not isinstance(rows, list):
        raise OMPDiscoveryError("Struktur katalog `omp models --json` tidak dikenali.")

    seen: dict[str, OMPModel] = {}
    q_low = query.strip().lower()

    for row in rows:
        if not isinstance(row, dict) or row.get("kind") not in (None, "chat"):
            continue
        selector = str(row.get("selector") or "").strip()
        provider = str(row.get("provider") or "").strip()
        if not selector:
            continue
        if not provider:
            provider = selector.split("/", 1)[0] if "/" in selector else "default"
        if q_low and q_low not in selector.lower() and q_low not in str(row.get("name") or "").lower():
            continue

        ctx_raw = row.get("contextWindow")
        max_raw = row.get("maxTokens")
        seen[selector] = OMPModel(
            provider=provider,
            selector=selector,
            name=str(row.get("name") or selector),
            context_window=int(ctx_raw) if isinstance(ctx_raw, int) else None,
            max_tokens=int(max_raw) if isinstance(max_raw, int) else None,
            tools_supported=bool(row.get("tools", True)),
        )

    if not seen and not q_low:
        raise OMPDiscoveryError("Katalog model OMP kosong; pastikan minimal 1 provider aktif di OMP.")

    return sorted(seen.values(), key=lambda m: (m.provider.lower(), m.selector.lower()))


_REASONING_BOOST_TOKENS: dict[str, int] = {
    "opus": 18,
    "sonnet": 16,
    "pro": 14,
    "o3": 16,
    "o4": 16,
    "gpt-5": 17,
    "gpt-4.1": 14,
    "r1": 15,
    "reasoner": 15,
    "deepseek": 12,
    "coder": 13,
    "qwen": 10,
    "claude": 14,
    "gemini": 13,
}

_FAST_BOOST_TOKENS: dict[str, int] = {
    "flash": 15,
    "haiku": 15,
    "mini": 14,
    "nano": 10,
    "fast": 12,
}

_QUANT_PENALTY_TOKENS: dict[str, int] = {
    "int4": -10,
    "q4": -8,
    "gguf": -8,
    "deprecated": -40,
    "test": -8,
}


def _model_family_key(selector: str) -> str:
    """Normalize selector suffix to a coarse model family key so @skeptic avoids identical-model clones."""
    tail = selector.lower().split("/")[-1].split(":")[0]
    cleaned = re.sub(r"[-._]?(?:free|pro|flash|mini|nano|preview|latest|\d+(?:\.\d+)*)", "", tail)
    return cleaned.strip("-._ ") or tail


def _score_model(model: OMPModel, *, prefer_fast: bool = False) -> float:
    # Score boost on selector tail after gateway prefix; check deprecation/quantization on both selector & display name
    sel = model.selector.lower().split("/", 1)[-1]
    meta_text = f"{sel} {model.name.lower()}"
    score = 0.0
    table = _FAST_BOOST_TOKENS if prefer_fast else _REASONING_BOOST_TOKENS
    for tok, bonus in table.items():
        if tok in sel:
            score += bonus
    for tok, pen in _QUANT_PENALTY_TOKENS.items():
        if tok in meta_text:
            score += pen
    if model.context_window:
        score += min(10.0, model.context_window / 32_000.0)
    return score


def select_default_role_models(models: Iterable[OMPModel]) -> dict[str, str]:
    """Pick optimal default models for Swamp Fence's 5 roles with cross-gateway & cross-family @skeptic."""
    catalog_list = list(models)
    if not catalog_list:
        raise OMPDiscoveryError("Tidak dapat memilih default role dari katalog kosong.")

    by_reasoning = sorted(catalog_list, key=lambda m: (-_score_model(m, prefer_fast=False), m.selector))
    by_fast = sorted(catalog_list, key=lambda m: (-_score_model(m, prefer_fast=True), m.selector))

    analyst_model = by_reasoning[0]
    orchestrator_model = by_reasoning[0]
    analyst_family = _model_family_key(analyst_model.selector)

    # Pick an independent @skeptic: prefer different gateway AND different model family first
    skeptic_model = analyst_model
    for cand in by_reasoning:
        if (
            cand.selector != analyst_model.selector
            and cand.gateway != analyst_model.gateway
            and _model_family_key(cand.selector) != analyst_family
            and "deprecated" not in cand.name.lower()
        ):
            skeptic_model = cand
            break
    if skeptic_model.selector == analyst_model.selector:
        for cand in by_reasoning:
            if cand.selector != analyst_model.selector and cand.gateway != analyst_model.gateway:
                skeptic_model = cand
                break
    if skeptic_model.selector == analyst_model.selector:
        for cand in by_reasoning:
            if cand.selector != analyst_model.selector:
                skeptic_model = cand
                break

    fast_model = by_fast[0]

    return {
        "orchestrator": orchestrator_model.selector,
        "analyst": analyst_model.selector,
        "skeptic": skeptic_model.selector,
        "verifier": fast_model.selector,
        "collector": fast_model.selector,
    }


def match_model_query(query: str, models: Iterable[OMPModel]) -> OMPModel:
    """Resolve an exact selector or unambiguous substring query against the OMP model catalog."""
    q = query.strip()
    if not q:
        raise OMPDiscoveryError("Query model tidak boleh kosong.")

    pool = list(models)
    for m in pool:
        if m.selector == q:
            return m
    for m in pool:
        if m.selector.lower() == q.lower():
            return m

    q_tokens = [t for t in re.split(r"[\s/]+", q.lower()) if t]
    matches = [
        m for m in pool
        if all(tok in m.selector.lower() or tok in m.name.lower() for tok in q_tokens)
    ]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise OMPDiscoveryError(f"Tidak ada model OMP yang cocok dengan {query!r}.")
    ranked = sorted(matches, key=lambda m: (len(m.selector), m.selector))
    return ranked[0]
