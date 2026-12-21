"""Unified Swamp Fence readiness aggregation (`doctor`) and one-command `auto_up_all()` bootstrap."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..errors import SwampFenceError
from ..intake.wordfence import WordfenceAdvisoryIndex
from ..lab.config import LabConfig
from ..lab.manager import DockerLabManager
from .config import SwampFenceConfig
from .discovery import OMPDiscoveryError, locate_omp_binary
from .omp_bridge import OMPHeadlessBridge


def _default_wf_db_path(lab_cfg: LabConfig) -> Path:
    return lab_cfg.repo_root / "cache" / "wordfence_index.sqlite3"


def evaluate_doctor_readiness(
    lab_doc: dict[str, Any],
    wf_stats: dict[str, Any],
    omp_doc: dict[str, Any],
    *,
    require_independent_skeptic: bool = True,
    require_wordfence: bool = True,
    require_runtime_models: bool = False,
) -> list[str]:
    """Return deterministic list of failed/missing doctor checks (empty list == 100% green)."""
    missing: list[str] = []

    for lab_flag in (
        "compose_file_exists",
        "mu_plugin_exists",
        "docker_cli_available",
        "compose_config_valid",
        "docker_daemon_running",
        "env_initialized",
        "actors_bootstrapped",
        "containers_running",
    ):
        if not lab_doc.get(lab_flag):
            missing.append(f"lab.{lab_flag}")

    if require_wordfence and int(wf_stats.get("total_rows") or 0) <= 0:
        missing.append("wordfence_index.empty")

    if not omp_doc.get("omp_binary_found"):
        missing.append("omp.omp_binary_found")
    if not omp_doc.get("extension_exists"):
        missing.append("omp.extension_exists")

    roles = omp_doc.get("roles") or {}
    if not str(roles.get("orchestrator") or "").strip():
        missing.append("omp.roles.orchestrator")
    if not str(roles.get("analyst") or "").strip():
        missing.append("omp.roles.analyst")
    if require_independent_skeptic and not omp_doc.get("independent_skeptic_configured"):
        missing.append("omp.independent_skeptic_configured")

    if require_runtime_models:
        runtime = omp_doc.get("runtime_model_check") or {}
        for role in ("analyst", "skeptic"):
            check = runtime.get(role) or {}
            if not check.get("selector_ok"):
                missing.append(f"omp.runtime_model.{role}")

    return missing


def collect_doctor_report(
    lab_config: LabConfig,
    lab_manager: DockerLabManager | None = None,
    *,
    wf_index: WordfenceAdvisoryIndex | None = None,
    require_wordfence: bool = True,
    runtime_model_check: bool = False,
) -> dict[str, Any]:
    """Collect the complete unified Swamp Fence readiness report shared by `sf doctor` and `sf up`."""
    lab = lab_manager or DockerLabManager(lab_config)
    wf_idx = wf_index or WordfenceAdvisoryIndex(_default_wf_db_path(lab_config))
    sf_cfg = SwampFenceConfig.load_or_bootstrap(lab_config.repo_root, auto_discover=False)

    omp_bin = ""
    try:
        omp_bin = locate_omp_binary()
    except OMPDiscoveryError:
        omp_bin = ""

    lab_doc = lab.doctor()
    wf_stats = wf_idx.stats()
    analyst_sel = sf_cfg.roles.get("analyst", "")
    skeptic_sel = sf_cfg.roles.get("skeptic", "")

    omp_doc: dict[str, Any] = {
        "omp_binary_found": bool(omp_bin),
        "omp_binary_path": omp_bin,
        "extension_exists": (lab_config.repo_root / "omp_ext" / "swamp_fence.ts").is_file(),
        "active_project": sf_cfg.active_project,
        "active_target": sf_cfg.active_target_source,
        "wordfence_scope_mode": sf_cfg.wordfence_scope_mode,
        "holiday_slowdown_active": sf_cfg.is_holiday_slowdown(),
        "roles": sf_cfg.roles,
        "independent_skeptic_configured": bool(
            analyst_sel and skeptic_sel and analyst_sel != skeptic_sel
        ),
        "budget": sf_cfg.budget.to_dict(),
    }

    if runtime_model_check:
        bridge = OMPHeadlessBridge(
            lab_config.repo_root / "cache" / "doctor_llm_cache",
            timeout_sec=30,
            max_json_retries=2,
            transient_retries=0,
        )
        checks: dict[str, Any] = {}
        for role in ("analyst", "skeptic"):
            selector = str(sf_cfg.roles.get(role) or "").strip()
            if not selector:
                checks[role] = {"selector_ok": False, "error": "selector kosong"}
                continue
            try:
                response = bridge.ask_structured(
                    role=f"doctor-{role}",
                    model=selector,
                    system_prompt=(
                        "You are answering a transport health probe. Do not call tools, inspect files, "
                        "or add prose. Return exactly one JSON object: {\"ok\":true}."
                    ),
                    user_prompt="Return the required JSON health response now.",
                    use_cache=False,
                )
                checks[role] = {
                    "selector_ok": bool(
                        response.parsed_json
                        and not response.fatal_gateway_error
                        and response.model == selector
                    ),
                    "configured_model": selector,
                    "effective_model": response.model,
                    "attempted_models": list(response.attempted_models),
                    "error": response.error,
                }
            except Exception as exc:  # doctor must report a failed probe, not crash the CLI
                checks[role] = {
                    "selector_ok": False,
                    "configured_model": selector,
                    "error": str(exc),
                }
        omp_doc["runtime_model_check"] = checks

    missing = evaluate_doctor_readiness(
        lab_doc,
        wf_stats,
        omp_doc,
        require_independent_skeptic=sf_cfg.require_independent_skeptic,
        require_wordfence=require_wordfence,
        require_runtime_models=runtime_model_check,
    )

    return {
        "all_ready": len(missing) == 0,
        "missing_checks": missing,
        "lab": lab_doc,
        "wordfence_index": wf_stats,
        "omp": omp_doc,
    }


def auto_up_all(
    lab_config: LabConfig | None = None,
    *,
    lab_manager: DockerLabManager | None = None,
    wf_index: WordfenceAdvisoryIndex | None = None,
    rebuild_lab: bool = False,
    verify_isolation: bool = False,
    docker_timeout_sec: int = 180,
    skip_wf_sync: bool = False,
    force_wf_sync: bool = False,
    wf_api_key: str | None = None,
) -> dict[str, Any]:
    """
    One-command full-stack bring-up (`sf up`):
    1. Start Docker Desktop/Engine if stopped & bring up WP + MariaDB lab + golden snapshots.
    2. Sync Wordfence Intelligence v3 SQLite index (unless `skip_wf_sync=True`).
    3. Auto-discover OMP models and assign cross-gateway roles (`analyst`, independent `skeptic`, etc.).
    4. Run final unified `doctor` gate verifying `all_ready == True`.
    """
    cfg = lab_config or LabConfig()
    lab = lab_manager or DockerLabManager(cfg)
    wf_idx = wf_index or WordfenceAdvisoryIndex(_default_wf_db_path(cfg))

    if wf_api_key and wf_api_key.strip():
        wf_idx.save_api_key(wf_api_key.strip())

    steps: dict[str, dict[str, Any]] = {}

    # 1. Docker Daemon + Isolated WP Lab
    try:
        steps["lab"] = lab.ensure_lab_ready(
            rebuild=rebuild_lab,
            verify_isolation=verify_isolation,
            docker_timeout_sec=docker_timeout_sec,
        )
    except SwampFenceError as exc:
        steps["lab"] = {"ok": False, "error": str(exc)}

    # 2. Wordfence Advisory SQLite Index
    if skip_wf_sync:
        steps["wordfence_index"] = {"ok": True, "skipped": True, **wf_idx.stats()}
    else:
        prior_stats = wf_idx.stats()
        try:
            steps["wordfence_index"] = wf_idx.sync_from_wordfence_api(
                api_key=wf_api_key,
                force=force_wf_sync,
            )
        except SwampFenceError as exc:
            if not force_wf_sync and int(prior_stats.get("total_rows") or 0) > 0:
                steps["wordfence_index"] = {
                    "ok": True,
                    "cached_fallback": True,
                    "warning": str(exc),
                    **prior_stats,
                }
            else:
                steps["wordfence_index"] = {"ok": False, "error": str(exc), **prior_stats}

    # 3. OMP Roles Auto-Bootstrap
    try:
        sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=True)
        steps["omp_roles"] = {
            "ok": bool(sf_cfg.roles.get("analyst") and sf_cfg.roles.get("orchestrator")),
            "roles": sf_cfg.roles,
            "independent_skeptic": bool(
                sf_cfg.roles.get("analyst")
                and sf_cfg.roles.get("skeptic")
                and sf_cfg.roles.get("analyst") != sf_cfg.roles.get("skeptic")
            ),
        }
    except SwampFenceError as exc:
        steps["omp_roles"] = {"ok": False, "error": str(exc)}

    # 4. Final Doctor Verification
    final_doctor = collect_doctor_report(
        cfg,
        lab,
        wf_index=wf_idx,
        require_wordfence=not skip_wf_sync,
    )
    return {
        "ok": bool(final_doctor["all_ready"]),
        "steps": steps,
        "doctor": final_doctor,
    }
