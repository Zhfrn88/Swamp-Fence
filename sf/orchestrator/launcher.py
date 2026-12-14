"""Interactive OMP cockpit launcher (`sf omp`) with crash-safe session tail repair."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from ..lab.config import LabConfig
from ..store.ledger import EngagementStore
from .config import SwampFenceConfig
from .discovery import locate_omp_binary


def _latest_session_file(sessions_dir: Path) -> Path | None:
    if not sessions_dir.is_dir():
        return None
    files = sorted(sessions_dir.glob("*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
    return files[0] if files else None


def repair_session_tail(session_file: Path) -> int:
    """Trim a dangling trailing `stopReason=error` turn before `omp --restore` (saves backup first)."""
    if not session_file.is_file():
        return 0
    try:
        lines = session_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0
    if not lines:
        return 0

    cut_idx: int | None = None
    for i in range(len(lines) - 1, max(-1, len(lines) - 20), -1):
        try:
            ev = json.loads(lines[i])
        except json.JSONDecodeError:
            continue
        msg = ev.get("message") if isinstance(ev.get("message"), dict) else ev
        role = msg.get("role")
        stop = msg.get("stopReason")
        if role == "assistant" and stop == "error":
            cut_idx = i
            break
        if role == "assistant" and stop not in ("error", "aborted", None):
            break

    if cut_idx is None:
        return 0

    backup_dir = session_file.parent.parent / "sessions_backup"
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_file = backup_dir / session_file.name
    if not backup_file.is_file():
        shutil.copy2(session_file, backup_file)

    trimmed = lines[:cut_idx]
    tmp = session_file.with_suffix(".jsonl.tmp")
    tmp.write_text("\n".join(trimmed) + ("\n" if trimmed else ""), encoding="utf-8")
    os.replace(tmp, session_file)
    return len(lines) - len(trimmed)


def build_omp_cockpit_command(
    lab_cfg: LabConfig,
    sf_cfg: SwampFenceConfig,
    *,
    project: str = "",
    resume: bool = False,
    initial_prompt: str = "",
) -> tuple[list[str], dict[str, str], Path]:
    """Construct pure, unit-testable `(argv, env, overlay_path)` for launching interactive OMP."""
    repo_root = lab_cfg.repo_root
    ext_file = repo_root / "omp_ext" / "swamp_fence.ts"
    prompt_file = repo_root / "prompts" / "orchestrator_append.md"

    overlay_path = sf_cfg.sync_omp_overlay(repo_root)
    active_proj = project or sf_cfg.active_project

    if active_proj:
        store = EngagementStore.for_project(repo_root, active_proj)
        sessions_dir = store.sessions_dir
    else:
        sessions_dir = repo_root / ".omp" / "sessions"
        sessions_dir.mkdir(parents=True, exist_ok=True)

    argv = [
        locate_omp_binary(),
        "--config",
        str(overlay_path),
        "--extension",
        str(ext_file),
        "--session-dir",
        str(sessions_dir),
    ]
    if prompt_file.is_file():
        argv.extend(["--append-system-prompt", str(prompt_file)])
    if sf_cfg.roles.get("orchestrator"):
        argv.extend(["--model", sf_cfg.roles["orchestrator"]])

    if resume:
        latest = _latest_session_file(sessions_dir)
        if latest is not None:
            repair_session_tail(latest)
            argv.extend(["--restore", str(latest)])
        else:
            argv.append("--continue")

    if initial_prompt and not resume:
        argv.append(initial_prompt)

    env = dict(os.environ)
    env["SF_ROOT"] = str(repo_root)
    env["SF_PYTHON"] = sys.executable
    if active_proj:
        env["SF_PROJECT"] = active_proj

    return argv, env, overlay_path


def launch_omp_cockpit(
    *,
    project: str = "",
    resume: bool = False,
    initial_prompt: str = "",
) -> int:
    """Bootstrap OMP role config if needed and launch the interactive Swamp Fence OMP terminal."""
    lab_cfg = LabConfig()
    sf_cfg = SwampFenceConfig.load_or_bootstrap(lab_cfg.repo_root, auto_discover=True)
    if project and project != sf_cfg.active_project:
        sf_cfg.active_project = project
        sf_cfg.save(lab_cfg.repo_root)

    argv, env, _ = build_omp_cockpit_command(
        lab_cfg,
        sf_cfg,
        project=project,
        resume=resume,
        initial_prompt=initial_prompt,
    )
    proc = subprocess.run(argv, cwd=str(lab_cfg.repo_root), env=env, shell=False)
    return int(proc.returncode)
