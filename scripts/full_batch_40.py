"""Sequential autonomous 40-plugin Full-Scope Wordfence batch runner (submit non-Holiday after Jan 15).

Features:
- Uses `wordfence_scope_mode: standard` so SQLi, SSRF, XSS, IDOR, Missing Auth, Info Disclosure,
  CSRF, File Op, Options Update, Auth Bypass, PrivEsc, and RCE are ALL probed & confirmed.
- Resumable live scoreboard in `engagements/full_batch_40/scoreboard.{json,md}`.
- Prints every CONFIRMED_FINDING immediately and optionally keeps collecting (--continue-on-finding)
  so we can pile up multiple ready-to-submit reports overnight!
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
QUEUE_JSON = REPO_ROOT / "targets_full_40.json"
BATCH_DIR = REPO_ROOT / "engagements" / "full_batch_40"
SCORE_JSON = BATCH_DIR / "scoreboard.json"
SCORE_MD = BATCH_DIR / "scoreboard.md"


def load_scoreboard(score_json: Path) -> dict[str, Any]:
    if score_json.is_file():
        return json.loads(score_json.read_text(encoding="utf-8"))
    return {"started_at": datetime.now(timezone.utc).isoformat(), "results": {}}


def save_scoreboard(sb: dict[str, Any], batch_dir: Path, score_json: Path, score_md: Path) -> None:
    batch_dir.mkdir(parents=True, exist_ok=True)
    score_json.write_text(json.dumps(sb, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    confirmed_total = sum(len(r.get("confirmed") or []) for r in sb.get("results", {}).values())
    rows = [
        f"# Batch Scoreboard: {batch_dir.name} (Confirmed Findings: {confirmed_total})",
        "",
        "Scope: ALL Wordfence classes (`standard` mode — hold non-Holiday bugs for Jan 15 submission).",
        "",
        "| # | Slug | Inst | Adv | Status | Rounds | Cov (Focus/Raw) | Probes | Hyps | Elapsed | Notes |",
        "| - | :--- | ---: | --: | :----- | -----: | :-------------- | -----: | ---: | ------: | :---- |",
    ]
    for idx, (slug, r) in enumerate(sb.get("results", {}).items(), 1):
        rows.append(
            f"| {idx} | `{slug}` | {r.get('active_installs', '-')} | {r.get('adv_count', '-')} | "
            f"**{r.get('status', '?')}** | {r.get('rounds', 0)} | {r.get('focus_cov', '-')}/{r.get('raw_cov', '-')} | "
            f"{r.get('lab_probes', 0)} | {r.get('hypotheses', 0)} | {r.get('elapsed_min', 0):.1f}m | {str(r.get('note', ''))[:95]} |"
        )
    score_md.write_text("\n".join(rows) + "\n", encoding="utf-8")


def summarize_project(slug: str, proj: str, rc: int, wall_min: float) -> dict[str, Any]:
    pdir = REPO_ROOT / "engagements" / proj
    hyps_files = sorted(glob.glob(str(pdir / "hypotheses" / "*.json")))
    confirmed: list[str] = []
    rejected: list[str] = []
    pending: list[str] = []
    for hf in hyps_files:
        try:
            d = json.loads(Path(hf).read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        st = str(d.get("status") or "").upper()
        title = str(d.get("title") or "")[:95]
        if st == "CONFIRMED_FINDING":
            confirmed.append(title)
        elif "REJECT" in st or st == "OUT_OF_SCOPE":
            rejected.append(f"{st}:{title}")
        else:
            pending.append(f"{st}:{title}")

    states = sorted(glob.glob(str(pdir / "traces" / "run_*_audit_state.json")), key=os.path.getmtime)
    rounds = 0
    focus_cov = "-"
    raw_cov = "-"
    probes = 0
    valid_json = 0
    rotations = 0
    if states:
        s = json.loads(Path(states[-1]).read_text(encoding="utf-8"))
        rounds = int(s.get("round") or 0)
        focus_cov = f"{float(s.get('focus_coverage_ratio') or 0.0):.0%}"
        raw_cov = f"{float(s.get('coverage_ratio') or 0.0):.0%}"
        diag = s.get("diagnostics") or {}
        probes = int(diag.get("lab_probes") or 0)
        valid_json = int(diag.get("agent_valid_json_rounds") or 0)
        rotations = int(diag.get("session_rotations") or 0)

    if confirmed:
        status = "CONFIRMED_FINDING"
        note = "; ".join(confirmed)[:130]
    elif pending:
        status = "PENDING_HYP"
        note = "; ".join(pending)[:130]
    elif rejected:
        status = "SKEPTIC_REJECTED"
        note = f"valid={valid_json}/{rounds} rot={rotations} | {rejected[0][:75]}"
    elif rc != 0:
        status = f"ERROR_RC_{rc}"
        note = f"valid={valid_json}/{rounds} rot={rotations}"
    else:
        status = "CLEAN"
        note = f"valid={valid_json}/{rounds} rot={rotations}"

    return {
        "slug": slug,
        "project": proj,
        "status": status,
        "rc": rc,
        "rounds": rounds,
        "focus_cov": focus_cov,
        "raw_cov": raw_cov,
        "lab_probes": probes,
        "hypotheses": len(hyps_files),
        "confirmed": confirmed,
        "elapsed_min": round(wall_min, 1),
        "note": note,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-minutes", type=int, default=28)
    ap.add_argument("--limit", type=int, default=40)
    ap.add_argument("--start-at", type=int, default=1)
    ap.add_argument("--continue-on-finding", action="store_true")
    ap.add_argument("--queue", type=str, default=str(QUEUE_JSON))
    ap.add_argument("--out-dir", type=str, default=str(BATCH_DIR))
    ap.add_argument("--prefix", type=str, default="fb40")
    args = ap.parse_args()

    queue_path = Path(args.queue)
    batch_dir = Path(args.out_dir)
    score_json = batch_dir / "scoreboard.json"
    score_md = batch_dir / "scoreboard.md"

    queue = json.loads(queue_path.read_text(encoding="utf-8"))[: args.limit]
    sb = load_scoreboard(score_json)
    done_results = sb.setdefault("results", {})

    print(f"=== FULL-SCOPE BATCH START ({batch_dir.name}): {len(queue)} plugins (max {args.max_minutes}m each, standard scope) ===", flush=True)
    for idx, item in enumerate(queue, 1):
        if idx < args.start_at:
            continue
        slug = str(item["slug"])
        if slug in done_results and done_results[slug].get("status") not in (None, "RUNNING"):
            print(f"[{idx:2d}/{len(queue)}] SKIP {slug} (already {done_results[slug]['status']})", flush=True)
            continue
        proj = f"{args.prefix}-{slug}"
        print(
            f"\n[{idx:2d}/{len(queue)}] >>> START {slug} (v{item.get('version')}, {item.get('active_installs')} inst, "
            f"adv={item.get('adv_count')}, php={item.get('php_files')}, def={item.get('def_ratio')}, score={item.get('score')})",
            flush=True,
        )
        t0 = time.monotonic()
        cmd = [sys.executable, "-m", "sf.cli", "deep", slug, "--project", proj, "--max-minutes", str(args.max_minutes)]
        proc = subprocess.run(cmd, cwd=str(REPO_ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        wall_min = (time.monotonic() - t0) / 60.0
        batch_dir.mkdir(parents=True, exist_ok=True)
        (batch_dir / f"{idx:02d}_{slug}.log").write_text(proc.stdout or "", encoding="utf-8")

        summary = summarize_project(slug, proj, proc.returncode, wall_min)
        summary["active_installs"] = item.get("active_installs")
        summary["adv_count"] = item.get("adv_count")
        summary["score"] = item.get("score")
        done_results[slug] = summary
        save_scoreboard(sb, batch_dir, score_json, score_md)

        print(
            f"[{idx:2d}/{len(queue)}] <<< DONE {slug} | {summary['status']} | rounds={summary['rounds']} "
            f"| cov={summary['focus_cov']}/{summary['raw_cov']} | probes={summary['lab_probes']} | hyps={summary['hypotheses']} | {wall_min:.1f}m",
            flush=True,
        )
        if summary["status"] == "CONFIRMED_FINDING":
            print(f"\n=== CONFIRMED_FINDING: {slug} -> {summary['confirmed']} ===", flush=True)
            if not args.continue_on_finding:
                return 0
    print("\n=== FULL-SCOPE BATCH FINISHED ===", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
