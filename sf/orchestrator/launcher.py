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


def _resolve_staged_source_dir(store: EngagementStore, repo_root: Path) -> Path:
    src_root = store.engagement_dir / "source"
    if src_root.is_dir():
        if any(src_root.glob("*.php")):
            return src_root
        children = [d for d in src_root.iterdir() if d.is_dir()]
        if len(children) == 1:
            return children[0]
        return src_root
    return repo_root


def build_engagement_chat_command(
    lab_cfg: LabConfig,
    sf_cfg: SwampFenceConfig,
    *,
    project: str,
    fresh: bool = False,
    initial_prompt: str = "",
) -> tuple[list[str], dict[str, str], Path]:
    """Build interactive OMP command resumed directly on the engagement's investigator session & plugin tree."""
    repo_root = lab_cfg.repo_root
    ext_file = repo_root / "omp_ext" / "swamp_fence.ts"
    overlay_path = sf_cfg.sync_omp_overlay(repo_root)
    store = EngagementStore.for_project(repo_root, project)
    chat_cwd = _resolve_staged_source_dir(store, repo_root)

    # Generate concise interactive briefing pointing to traces, ledger, and Docker lab testing command
    brief_file = store.traces_dir / "interactive_chat_prompt.md"
    summary_file = store.traces_dir / "latest_summary.md"
    latest_summ = store.summary()
    hyps = store.list_hypotheses()
    lines = [
        f"# Swamp Fence Interactive Q&A Session — `{project}`",
        f"- Swamp Fence root (`SF_ROOT`): `{repo_root}`",
        f"- Target plugin source (`cwd`): `{chat_cwd}` (READ-ONLY — never edit target plugin files!)",
        f"- Latest run status: `{latest_summ.get('run_status')}` | Hypotheses: `{len(hyps)}` | Confirmed: `{latest_summ.get('confirmed_count', 0)}`",
        f"- Research summary & traces: `{summary_file}`",
        "",
        "CAPABILITIES DURING THIS INTERACTIVE Q&A:",
        "1. Answer the user's questions clearly in their language about any file, guard, trust boundary, hypothesis, or maximum privilege-escalation chain.",
        "2. Inspect any PHP/JS file directly using `read`, `grep`, `glob` in `.` without guessing.",
        f"3. If the user asks to LIVE-TEST a new idea or escalation payload against the isolated `127.0.0.1` Docker WordPress lab, write a benign VerificationSpec JSON (`unauthenticated`/`subscriber`/`contributor` + explicit non-vacuous `assertions`, NEVER `editor`/`create_users`) under `{store.evidence_dir}/interactive_spec.json` and probe via `bash`: `cd \"{repo_root}\" && python -m sf.cli oracle probe \"{store.evidence_dir}/interactive_spec.json\"`. Only promote via `python -m sf.cli oracle promote` after `@wp-skeptic` review + `wordfence_eligibility.eligible == true`; never force a report if 0 eligible bugs exist.",
        "4. If an autonomous run is active, the researcher can use `/sf-status`, `/sf-pause`, `/sf-resume`, `/sf-steer <note>`, and `/sf-stop`. Steering notes are advisory and are passed to the next bounded investigator round. Pause and stop are recorded in the supervisor control plane.",
    ]
    if summary_file.is_file():
        lines.extend(["", "## Saved Research Summary", summary_file.read_text(encoding="utf-8", errors="replace")[:8000]])
    brief_file.write_text("\n".join(lines), encoding="utf-8")

    argv = [
        locate_omp_binary(),
        "--config",
        str(overlay_path),
        "--extension",
        str(ext_file),
        "--add-dir",
        str(repo_root),
        "--session-dir",
        str(store.sessions_dir),
        "--thinking",
        "high",
        "--append-system-prompt",
        str(brief_file),
    ]
    model_sel = sf_cfg.roles.get("orchestrator") or sf_cfg.roles.get("analyst") or ""
    if model_sel:
        argv.extend(["--model", model_sel])

    if not fresh:
        latest = _latest_session_file(store.sessions_dir)
        if latest is not None:
            repair_session_tail(latest)
            argv.extend(["--resume", str(latest)])

    if initial_prompt:
        argv.append(initial_prompt)

    env = dict(os.environ)
    env["SF_ROOT"] = str(repo_root)
    env["SF_PYTHON"] = sys.executable
    env["SF_PROJECT"] = project

    return argv, env, chat_cwd


def launch_engagement_chat(
    *,
    project: str = "",
    fresh: bool = False,
    initial_prompt: str = "",
) -> int:
    """Open interactive OMP chat bound to the active plugin's saved investigation session, traces, and source."""
    lab_cfg = LabConfig()
    sf_cfg = SwampFenceConfig.load_or_bootstrap(lab_cfg.repo_root, auto_discover=True)
    active_proj = (project or sf_cfg.active_project).strip()
    if not active_proj:
        raise ValueError("Belum ada project aktif. Jalankan `sf target <slug>` atau `sf chat <project_slug>`.")

    argv, env, chat_cwd = build_engagement_chat_command(
        lab_cfg,
        sf_cfg,
        project=active_proj,
        fresh=fresh,
        initial_prompt=initial_prompt,
    )
    proc = subprocess.run(argv, cwd=str(chat_cwd), env=env, shell=False)
    return int(proc.returncode)
