"""Persistent 5-role assignment, token budget policy, and `.omp/config.yml` synchronization."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from ..errors import SwampFenceError
from .discovery import OMPModel, discover_omp_models, match_model_query, select_default_role_models

ROLES: tuple[str, ...] = (
    "orchestrator",
    "analyst",
    "skeptic",
    "verifier",
    "collector",
)

ROLE_ALIASES: dict[str, str] = {
    "hunter": "analyst",
    "explorer": "analyst",
    "judge": "skeptic",
    "reviewer": "skeptic",
}


class ConfigError(SwampFenceError):
    """Raised on invalid role names or missing model bindings."""


def normalize_role_name(raw_role: str) -> str:
    clean = (raw_role or "").strip().lower()
    clean = ROLE_ALIASES.get(clean, clean)
    if clean not in ROLES:
        raise ConfigError(
            f"Role tidak dikenal: {raw_role!r}. Pilihan valid: {', '.join(ROLES)} (alias: hunter, judge)."
        )
    return clean


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


@dataclass
class TokenBudgetPolicy:
    """Hard token, call, and slice caps preventing runaway costs during Wordfence bounty runs."""

    max_tokens_per_run: int = 400_000
    max_llm_calls_per_run: int = 60
    max_slices_per_plugin: int = 25
    min_slice_priority_score: float = 25.0
    allow_one_hop_symbol_expansion: bool = True
    max_spec_repairs_per_hypothesis: int = 1
    max_seconds_per_plugin: float = 480.0
    max_campaign_seconds: float = 7200.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_tokens_per_run": self.max_tokens_per_run,
            "max_llm_calls_per_run": self.max_llm_calls_per_run,
            "max_slices_per_plugin": self.max_slices_per_plugin,
            "min_slice_priority_score": self.min_slice_priority_score,
            "allow_one_hop_symbol_expansion": self.allow_one_hop_symbol_expansion,
            "max_spec_repairs_per_hypothesis": self.max_spec_repairs_per_hypothesis,
            "max_seconds_per_plugin": self.max_seconds_per_plugin,
            "max_campaign_seconds": self.max_campaign_seconds,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> TokenBudgetPolicy:
        d = raw or {}
        base = cls()
        return cls(
            max_tokens_per_run=max(5_000, int(d.get("max_tokens_per_run", base.max_tokens_per_run))),
            max_llm_calls_per_run=max(2, int(d.get("max_llm_calls_per_run", base.max_llm_calls_per_run))),
            max_slices_per_plugin=max(1, int(d.get("max_slices_per_plugin", base.max_slices_per_plugin))),
            min_slice_priority_score=float(d.get("min_slice_priority_score", base.min_slice_priority_score)),
            allow_one_hop_symbol_expansion=bool(
                d.get("allow_one_hop_symbol_expansion", base.allow_one_hop_symbol_expansion)
            ),
            max_spec_repairs_per_hypothesis=max(
                0, int(d.get("max_spec_repairs_per_hypothesis", base.max_spec_repairs_per_hypothesis))
            ),
            max_seconds_per_plugin=max(
                0.0, float(d.get("max_seconds_per_plugin", base.max_seconds_per_plugin))
            ),
            max_campaign_seconds=max(
                0.0, float(d.get("max_campaign_seconds", base.max_campaign_seconds))
            ),
        )


@dataclass
class SwampFenceConfig:
    """Canonical multi-agent model assignment & hunting policy."""

    version: int = 1
    active_project: str = ""
    active_target_source: str = ""
    roles: dict[str, str] = field(default_factory=dict)
    require_independent_skeptic: bool = True
    budget: TokenBudgetPolicy = field(default_factory=TokenBudgetPolicy)

    def distinct_models_count(self) -> int:
        return len({s for s in self.roles.values() if s})

    def enforce_independent_skeptic(self, catalog_models: Iterable[OMPModel]) -> bool:
        """Rotate `skeptic` away from `analyst` when >=2 models exist (preferring a distinct gateway)."""
        if not self.require_independent_skeptic:
            return False
        analyst_sel = self.roles.get("analyst", "")
        if not analyst_sel or self.roles.get("skeptic") != analyst_sel:
            return False

        analyst_gw = analyst_sel.split("/", 1)[0] if "/" in analyst_sel else ""
        pool = list(catalog_models)
        for m in pool:
            if m.selector != analyst_sel and m.gateway != analyst_gw:
                self.roles["skeptic"] = m.selector
                return True
        for m in pool:
            if m.selector != analyst_sel:
                self.roles["skeptic"] = m.selector
                return True
        return False

    def assign_role(self, role_or_alias: str, model_query: str, catalog_models: list[OMPModel] | None = None) -> str:
        if role_or_alias.strip().lower() == "all":
            matched = (
                match_model_query(model_query, catalog_models).selector
                if catalog_models
                else model_query.strip()
            )
            for r in ROLES:
                self.roles[r] = matched
            if catalog_models:
                self.enforce_independent_skeptic(catalog_models)
            return matched

        canonical = normalize_role_name(role_or_alias)
        matched = (
            match_model_query(model_query, catalog_models).selector
            if catalog_models
            else model_query.strip()
        )
        if not matched:
            raise ConfigError(f"Selector model untuk role {canonical!r} kosong.")
        self.roles[canonical] = matched
        return matched

    def to_omp_overlay(self) -> dict[str, Any]:
        """Generate `.omp/config.yml` JSON-compatible overlay resolving all Swamp Fence & OMP roles."""
        primary = self.roles.get("orchestrator") or self.roles.get("analyst") or ""
        deep = self.roles.get("skeptic") or primary
        fast = self.roles.get("collector") or primary

        model_roles: dict[str, str] = {
            "default": primary,
            "plan": primary,
            "slow": deep,
            "smol": fast,
        }
        for r in ROLES:
            if self.roles.get(r):
                model_roles[r] = self.roles[r]
        if self.roles.get("analyst"):
            model_roles["hunter"] = self.roles["analyst"]
        if self.roles.get("skeptic"):
            model_roles["judge"] = self.roles["skeptic"]

        enabled = sorted({v for v in model_roles.values() if v})
        return {
            "modelRoleStorage": "project",
            "modelRoles": model_roles,
            "enabledModels": enabled,
        }

    def sync_omp_overlay(self, repo_root: Path) -> Path:
        overlay_file = Path(repo_root).resolve() / ".omp" / "config.yml"
        _atomic_write_json(overlay_file, self.to_omp_overlay())
        return overlay_file

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "active_project": self.active_project,
            "active_target_source": self.active_target_source,
            "roles": {r: self.roles.get(r, "") for r in ROLES},
            "require_independent_skeptic": self.require_independent_skeptic,
            "budget": self.budget.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SwampFenceConfig:
        raw_roles = data.get("roles") or {}
        return cls(
            version=int(data.get("version") or 1),
            active_project=str(data.get("active_project") or ""),
            active_target_source=str(data.get("active_target_source") or ""),
            roles={r: str(raw_roles.get(r) or "") for r in ROLES},
            require_independent_skeptic=bool(data.get("require_independent_skeptic", True)),
            budget=TokenBudgetPolicy.from_dict(data.get("budget")),
        )

    @staticmethod
    def default_config_path(repo_root: Path) -> Path:
        override = os.environ.get("SF_CONFIG_PATH", "").strip()
        if override:
            return Path(override).resolve()
        return Path(repo_root).resolve() / ".omp" / "sf_config.json"

    def save(self, repo_root: Path) -> Path:
        cfg_file = self.default_config_path(repo_root)
        _atomic_write_json(cfg_file, self.to_dict())
        self.sync_omp_overlay(repo_root)
        return cfg_file

    @classmethod
    def load_or_bootstrap(cls, repo_root: Path, *, auto_discover: bool = True) -> SwampFenceConfig:
        cfg_file = cls.default_config_path(repo_root)
        if cfg_file.is_file():
            raw = json.loads(cfg_file.read_text(encoding="utf-8"))
            cfg = cls.from_dict(raw)
            needs_bootstrap = not cfg.roles.get("analyst") or not cfg.roles.get("orchestrator")
            if not (auto_discover and needs_bootstrap):
                return cfg
            models = discover_omp_models()
            selected = select_default_role_models(models)
            for role_key in ROLES:
                if not cfg.roles.get(role_key):
                    cfg.roles[role_key] = selected[role_key]
            cfg.enforce_independent_skeptic(models)
            cfg.save(repo_root)
            return cfg

        if not auto_discover:
            return cls(roles={r: "" for r in ROLES})

        models = discover_omp_models()
        selected = select_default_role_models(models)
        cfg = cls(roles=selected)
        cfg.enforce_independent_skeptic(models)
        cfg.save(repo_root)
        return cfg
