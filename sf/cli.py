"""Swamp Fence CLI (`sf`) — Unified Control Plane (Lab, Intake, AST Slicer, Oracle, & OMP Orchestrator)."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import uuid
from pathlib import Path
from typing import Any

from .adapters.base import select_adapter_for_target
from .adapters.detector import WordPressEcosystemDetector
from .errors import InvariantViolationError, SwampFenceError
from .eval.ablation import ABLATION_VARIANTS, BENCHMARK_VARIANTS, AblationEvaluator
from .eval.corpus import CorpusManifest
from .intake.patch_diff import PatchDiffAnalyzer
from .intake.wordfence import WordfenceAdvisoryIndex
from .intake.wp_org import (
    WordPressOrgClient,
    classify_bounty_viability,
    detect_plugin_version_from_source,
    load_target_meta,
    save_target_meta,
)
from .invariants.engine import SecurityInvariantDiscoveryEngine
from .lab.config import LabConfig
from .lab.manager import DockerLabManager
from .novelty.assessor import PostFreezeNoveltyAssessor
from .oracle.evaluator import DeterministicOracle, VerificationSpec
from .orchestrator.config import ROLES, SwampFenceConfig
from .orchestrator.deep_research import (
    DeepResearchEngine,
    collect_plugin_file_inventory,
    stage_blind_plugin_source,
)
from .orchestrator.discovery import OMPDiscoveryError, discover_omp_models
from .orchestrator.launcher import launch_engagement_chat, launch_omp_cockpit
from .orchestrator.preflight import auto_up_all, collect_doctor_report
from .orchestrator.prompts import DEFAULT_LAB_FIXTURES, normalize_verification_spec_dict
from .orchestrator.runner import SwampFenceOrchestrator
from .orchestrator.supervisor import SupervisorControl
from .pkg.graph_store import PKGGraphStore
from .pkg.retriever import AdaptiveContextRetriever
from .report.cvss import derive_cvss31_for_finding
from .report.dossier import WordfenceDossierGenerator
from .scope.intelligence import ScopeIntelligence
from .scope.wordfence_eligibility import WordfenceEligibilityGate
from .store.ledger import STATUS_CONFIRMED, STATUS_OUT_OF_SCOPE, EngagementStore, LLMCallRecord
from .wp_slicer.analyzer import StaticSliceAnalyzer
from .wp_slicer.models import SymbolLookupStore
from .wp_slicer.runner import PhpAstRunner, SlicerExecutionError


def _resolve_atlas_entrypoint(atlas_file: Path, probe_request: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Match an interactive probe's action/route against `attack_surface_atlas.json` for accurate dossier metadata."""
    path_str = str(probe_request.get("path") or "")
    form = probe_request.get("form") if isinstance(probe_request.get("form"), dict) else {}
    query = probe_request.get("query") if isinstance(probe_request.get("query"), dict) else {}
    action_name = str(form.get("action") or query.get("action") or "").strip()

    fallback_ep = {"kind": "omp_interactive", "hook_or_route": path_str, "registered_file": "?", "registered_line": 0, "callback": "?"}
    if not atlas_file.is_file():
        return fallback_ep, [path_str]

    try:
        atlas = json.loads(atlas_file.read_text(encoding="utf-8"))
        eps = atlas.get("all_entrypoints") or []
    except (OSError, json.JSONDecodeError):
        return fallback_ep, [path_str]

    for ep in eps:
        hook = str(ep.get("hook_or_route") or "")
        if action_name and hook in (f"wp_ajax_{action_name}", f"wp_ajax_nopriv_{action_name}", f"wc_ajax_{action_name}", f"admin_post_{action_name}", f"admin_post_nopriv_{action_name}"):
            return (
                {
                    "kind": str(ep.get("kind") or "wp_ajax"),
                    "hook_or_route": hook,
                    "registered_file": str(ep.get("file") or "?"),
                    "registered_line": int(ep.get("line") or 0),
                    "callback": str(ep.get("callback") or "?"),
                    "permission_callback": ep.get("permission_callback"),
                },
                [hook, str(ep.get("callback") or path_str)],
            )
        if "/wp-json/" in path_str and hook and hook.strip("/") in path_str:
            return (
                {
                    "kind": str(ep.get("kind") or "rest_route"),
                    "hook_or_route": hook,
                    "registered_file": str(ep.get("file") or "?"),
                    "registered_line": int(ep.get("line") or 0),
                    "callback": str(ep.get("callback") or "?"),
                    "permission_callback": ep.get("permission_callback"),
                },
                [hook, str(ep.get("callback") or path_str)],
            )

    return fallback_ep, [path_str]


def _default_wf_db(cfg: LabConfig) -> Path:
    return cfg.repo_root / "cache" / "wordfence_index.sqlite3"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sf",
        description="Swamp Fence — OMP-Orchestrated White-Box WordPress Vulnerability Research Framework",
    )
    sub = parser.add_subparsers(dest="domain", required=True)

    # Top-level cockpit & orchestration commands
    up_p = sub.add_parser(
        "up",
        aliases=["start"],
        help="One-command auto-run-all: start Docker, init lab, sync Wordfence, bootstrap OMP roles, and verify full doctor readiness",
    )
    up_p.add_argument("target", nargs="?", default="", help="Optional WordPress.org slug or local plugin .zip/dir")
    up_p.add_argument("--project", default="", help="Optional engagement project slug when target is set")
    up_p.add_argument("--rebuild", action="store_true", help="Force rebuild WordPress Docker image")
    up_p.add_argument("--verify-isolation", action="store_true", help="Also run P0-A container isolation verification")
    up_p.add_argument("--docker-timeout", type=int, default=180, help="Max seconds waiting for Docker Daemon startup")
    up_p.add_argument("--skip-wf-sync", action="store_true", help="Skip Wordfence Intelligence network sync")
    up_p.add_argument("--force-wf-sync", action="store_true", help="Force refresh Wordfence SQLite index")
    up_p.add_argument("--wf-api-key", default=None, help="Wordfence Intelligence v3 API key (saved locally to cache/)")
    up_p.add_argument("--hunt", action="store_true", help="Automatically start `sf hunt` right after all doctor checks pass")
    up_p.add_argument("--run", action="store_true", help="Automatically start `sf run` on target right after all doctor checks pass")
    up_p.add_argument("--omp", action="store_true", help="Launch interactive OMP cockpit right after all doctor checks pass")
    up_p.add_argument("--min-installs", type=int, default=50000, help="Min installs when chaining --hunt (Standard Tier >=50k)")
    up_p.add_argument("--max-installs", type=int, default=0, help="Max installs when chaining --hunt (0 = unlimited)")
    up_p.add_argument("--max-plugins", type=int, default=10, help="Max plugins when chaining --hunt")
    up_p.add_argument("--no-cache", action="store_true", help="Disable LLM response cache when chaining --hunt/--run")

    doc_p = sub.add_parser("doctor", help="Unified readiness check: Docker Lab + Wordfence Index + OMP Roles")
    doc_p.add_argument("--strict", action="store_true", help="Exit with code 1 if all_ready is False")
    doc_p.add_argument(
        "--runtime-model-check",
        action="store_true",
        help="Probe analyst and skeptic selectors with a minimal JSON call",
    )

    omp_p = sub.add_parser("omp", help="Launch interactive OMP cockpit with /sf-* slash commands")
    omp_p.add_argument("--project", default="", help="Engagement project slug")
    omp_p.add_argument("--resume", action="store_true", help="Restore latest OMP session safely")
    omp_p.add_argument("--prompt", default="", help="Optional initial prompt for @orchestrator")

    mod_p = sub.add_parser("models", help="List live chat models discovered via `omp models --json`")
    mod_p.add_argument("query", nargs="?", default="", help="Optional substring filter")
    mod_p.add_argument("--json", action="store_true", dest="as_json", help="Emit raw JSON array")

    rol_p = sub.add_parser(
        "roles",
        help="View or update per-role OMP model assignments (e.g. `sf roles analyst=claude skeptic=gemini`)",
    )
    rol_p.add_argument("assignments", nargs="*", help="Role=model assignments")
    rol_p.add_argument("--bootstrap", action="store_true", help="Auto-pick optimal defaults from live OMP catalog")

    tgt_p = sub.add_parser("target", help="Select or inspect the active WordPress plugin target")
    tgt_p.add_argument("source", nargs="?", default="", help="WordPress.org plugin slug or local .zip/directory")
    tgt_p.add_argument("--project", default="", help="Custom engagement project slug")

    stg_p = sub.add_parser(
        "stage",
        help="Stage target plugin source, install vanilla copy into Docker WP lab, & build blind surface atlas for OMP",
    )
    stg_p.add_argument("target", nargs="?", default="", help="WordPress.org slug or local .zip/dir (defaults to active target)")
    stg_p.add_argument("--project", default="", help="Custom engagement project slug")
    stg_p.add_argument("--no-slice", action="store_true", help="Skip PHP AST slicing (still extracts source & PKG)")
    stg_p.add_argument("--no-install", action="store_true", help="Skip installing plugin into Docker WP lab")
    stg_p.add_argument(
        "--hunt",
        action="store_true",
        help="Chain straight into the deep autonomous investigation instead of stopping after staging",
    )

    led_p = sub.add_parser(
        "leads",
        help="Show target-derived attack leads (evidence-cited trust asymmetries) for a staged engagement",
    )
    led_p.add_argument("project", nargs="?", default="", help="Engagement project slug (defaults to active project)")
    led_p.add_argument("--json", action="store_true", dest="as_json", help="Emit raw JSON")
    led_p.add_argument("--limit", type=int, default=60, help="Maximum leads to display")

    run_p = sub.add_parser(
        "run",
        help="Execute autonomous pipeline: Intake -> AST Slicer -> @analyst -> @skeptic -> Docker Oracle",
    )
    run_p.add_argument("target", nargs="?", default="", help="Target slug or local path (defaults to active target)")
    run_p.add_argument("--project", default="", help="Engagement project slug")
    run_p.add_argument("--slug", default=None, help="Explicit plugin slug override for local files")
    run_p.add_argument("--version", default=None, help="Explicit plugin version override for local files")
    run_p.add_argument("--mode", default="bounty_hunt", choices=["bounty_hunt", "benchmark", "ablation_single"])
    run_p.add_argument("--no-verify-lab", action="store_true", help="Stop after @skeptic without running Docker probes")
    run_p.add_argument("--no-skeptic", action="store_true", help="Disable @skeptic gate (for single-agent ablation)")
    run_p.add_argument("--no-patch-diff", action="store_true", help="Skip prior release patch-diff download")
    run_p.add_argument("--no-cache", action="store_true", help="Disable local LLM response cache")
    run_p.add_argument("--auto-up", action="store_true", help="Automatically bring up Docker, lab, Wordfence index, and OMP roles first")
    run_p.add_argument("--resume", default=None, help="Resume an interrupted run_id from SQLite checkpoint")
    run_p.add_argument("--depth", default="deep", choices=["auto", "quick", "deep", "deep_2h"], help="Investigation depth (default: deep tool-enabled autonomous research)")
    run_p.add_argument("--min-minutes", type=int, default=None, help="Minimum deep audit duration in minutes (e.g. 120 for 2-hour audit)")
    run_p.add_argument("--max-minutes", type=int, default=None, help="Hard cap on the deep audit duration per target (minutes)")
    run_p.add_argument("--2h", action="store_true", dest="two_hours", help="Shortcut for --depth deep_2h --min-minutes 120")
    run_p.add_argument("--quiet", action="store_true", help="Suppress live progress lines on stderr")

    deep_p = sub.add_parser(
        "deep",
        aliases=["audit"],
        help="Run deep multi-turn tool-using AI zero-day investigation with iterative Docker telemetry feedback",
    )
    deep_p.add_argument("target", nargs="?", default="", help="Target slug or local .zip/dir (defaults to active target)")
    deep_p.add_argument("--project", default="", help="Engagement project slug")
    deep_p.add_argument("--2h", action="store_true", dest="two_hours", help="Run >=120-minute (2-hour) thorough zero-day audit")
    deep_p.add_argument("--min-minutes", type=int, default=None, help="Minimum deep investigation duration in minutes")
    deep_p.add_argument("--max-minutes", type=int, default=None, help="Hard cap on the deep investigation duration (minutes)")
    deep_p.add_argument("--auto-up", action="store_true", help="Automatically bring up Docker, lab, Wordfence index, and OMP roles first")
    deep_p.add_argument("--no-verify-lab", action="store_true", help="Dry-run without live Docker lab probes")
    deep_p.add_argument("--no-skeptic", action="store_true", help="Disable independent @skeptic check")
    deep_p.add_argument("--quiet", action="store_true", help="Suppress live progress stream on stderr")

    chat_p = sub.add_parser(
        "chat",
        help="Open interactive OMP Q&A resumed on the investigator session & source code to discuss findings/escalations",
    )
    chat_p.add_argument("project", nargs="?", default="", help="Project/engagement slug (defaults to active project)")
    chat_p.add_argument("--fresh", action="store_true", help="Start a fresh interactive chat while keeping saved summary")
    chat_p.add_argument("--prompt", default="", help="Optional question to send immediately")

    exp_p = sub.add_parser(
        "explain",
        help="Inspect saved AI reasoning, thinking blocks, tool traces, dismissed proofs, and lab observations",
    )
    exp_p.add_argument("project", nargs="?", default="", help="Project/engagement slug (defaults to active project)")
    exp_p.add_argument("target_filter", nargs="?", default="", help="Optional substring filter (slice ID, hypothesis ID, or hook)")
    exp_p.add_argument("--limit", type=int, default=40, help="Max calls to display")
    exp_p.add_argument("--show-thinking", action="store_true", help="Include raw <think> reasoning text")
    exp_p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    hunt_p = sub.add_parser(
        "hunt",
        help="Autonomous Wordfence Bug Bounty loop (Step 1 WP.org Search -> PKG/Invariants -> Blind Agents -> Unmodified Docker Proof)",
    )
    hunt_p.add_argument("target", nargs="?", default="", help="Optional single WordPress.org slug or local plugin .zip/dir")
    hunt_p.add_argument("--active", action="store_true", help="Hunt the currently configured active target (`sf target`)")
    hunt_p.add_argument("--targets", default="", help="Comma-separated list of target slugs/paths for multi-plugin hunting")
    hunt_p.add_argument("--targets-file", default="", help="Path to newline-delimited plugin slug queue file (e.g. targets_50k_paid.txt)")
    hunt_p.add_argument("--browse", default="updated", choices=["updated", "popular", "new"])
    hunt_p.add_argument("--query", default="", help="Optional WordPress.org keyword filter")
    hunt_p.add_argument("--min-installs", type=int, default=50000, help="Minimum active installs (Wordfence Standard Tier >= 50,000)")
    hunt_p.add_argument("--max-installs", type=int, default=0, help="Maximum active installs (0 = unlimited)")
    hunt_p.add_argument("--updated-within-days", type=int, default=180)
    hunt_p.add_argument("--max-plugins", type=int, default=10, help="Max candidate plugins to audit in one campaign")
    hunt_p.add_argument("--max-tokens", type=int, default=None, help="Hard campaign LLM token ceiling (defaults by depth: 2.5M deep / 6M 2h)")
    hunt_p.add_argument("--continue-after-hit", action="store_true", help="Continue auditing remaining candidates after 1st novel confirmed bug")
    hunt_p.add_argument("--no-verify-lab", action="store_true", help="Dry-run without live Docker container execution")
    hunt_p.add_argument("--no-cache", action="store_true", help="Disable local LLM response cache")
    hunt_p.add_argument("--auto-up", action="store_true", help="Automatically bring up Docker, lab, Wordfence index, and OMP roles first")
    hunt_p.add_argument("--depth", default="auto", choices=["auto", "quick", "deep", "deep_2h"], help="Hunting depth (default: auto -> deep)")
    hunt_p.add_argument("--min-minutes", type=int, default=None, help="Minimum deep audit duration per plugin in minutes")
    hunt_p.add_argument("--max-minutes", type=int, default=None, help="Hard cap on the deep audit duration per plugin (minutes)")
    hunt_p.add_argument("--2h", action="store_true", dest="two_hours", help="Run >=120-minute deep audit per plugin")
    hunt_p.add_argument("--quiet", action="store_true", help="Suppress live progress lines on stderr")
    hunt_p.add_argument("--retry-incomplete", type=int, default=1, help="Clean retries for incomplete target runs")
    hunt_p.add_argument("--no-auto-preflight", action="store_true", help="Do not auto-verify/start the lab before campaign")

    st_p = sub.add_parser("status", help="Show live engagement telemetry, token usage, and CONFIRMED_FINDING list")
    st_p.add_argument("project", nargs="?", default="", help="Project slug (defaults to active project)")
    st_p.add_argument("--run-id", default=None, help="Specific run_id")

    sup_p = sub.add_parser(
        "supervisor",
        help="Control a running autonomous audit without changing its deterministic proof gates",
    )
    sup_p.add_argument("command", choices=["status", "pause", "resume", "stop", "steer"])
    sup_p.add_argument("project", nargs="?", default="", help="Project slug, defaults to active project")
    sup_p.add_argument("--message", default="", help="Researcher steering note for the next round")

    # 1. `sf lab ...`
    lab_p = sub.add_parser("lab", help="Manage the isolated local Docker WordPress + MariaDB lab")
    lab_sub = lab_p.add_subparsers(dest="lab_cmd", required=True)

    lab_sub.add_parser("doctor", help="Check Docker, Compose syntax, MU-plugin, and container readiness")
    iso_p = lab_sub.add_parser(
        "verify-isolation",
        help="P0-A Readiness Gate: run live container verifying network block, resource limits, & no-new-privileges",
    )
    iso_p.add_argument("--image", default="alpine:3.20", help="Probe container image (default: alpine:3.20)")

    init_p = lab_sub.add_parser("init", help="Generate secrets, start containers, and bootstrap golden baseline")
    init_p.add_argument("--no-build", action="store_true", help="Skip image rebuild if already built")

    stop_p = lab_sub.add_parser("stop", help="Stop lab containers")
    stop_p.add_argument("--purge-volumes", action="store_true", help="Remove database and WP core volumes")

    snap_p = lab_sub.add_parser("snapshot", help="Save a named DB + filesystem snapshot")
    snap_p.add_argument("name", nargs="?", default="active", help="Snapshot name (default: active)")

    rst_p = lab_sub.add_parser("reset", help="Restore lab to a named snapshot in ~1s")
    rst_p.add_argument("name", nargs="?", default="active", help="Snapshot name (default: active)")
    rst_p.add_argument("--clear-traces", action="store_true", help="Delete accumulated trace JSON files")

    lab_sub.add_parser("state", help="Export current authoritative DB & filesystem state JSON")

    inst_p = lab_sub.add_parser("install-plugin", help="Reset to core_baseline, install plugin, and snapshot active")
    inst_p.add_argument("source", help="Path to plugin .zip file or plugin directory")
    inst_p.add_argument("--slug", default=None, help="Explicit plugin slug override")
    inst_p.add_argument("--no-activate", action="store_true", help="Install without activating")

    # 2. `sf intake ...`
    int_p = sub.add_parser("intake", help="WordPress.org target discovery, Wordfence dedup, and patch-diff monitor")
    int_sub = int_p.add_subparsers(dest="intake_cmd", required=True)

    info_p = int_sub.add_parser("info", help="Fetch WordPress.org plugin metadata and prior version")
    info_p.add_argument("slug", help="WordPress.org plugin slug")

    srch_p = int_sub.add_parser("search", help="Search candidate plugins filtered by active installs & recency")
    srch_p.add_argument("--browse", default="updated", choices=["updated", "popular", "new"])
    srch_p.add_argument("--query", default="", help="Optional keyword search")
    srch_p.add_argument("--min-installs", type=int, default=50000)
    srch_p.add_argument("--max-installs", type=int, default=None)
    srch_p.add_argument("--updated-within-days", type=int, default=180)
    srch_p.add_argument("--limit", type=int, default=25)

    dl_p = int_sub.add_parser("download", help="Download official plugin .zip (and optionally prior release)")
    dl_p.add_argument("slug", help="WordPress.org plugin slug")
    dl_p.add_argument("--version", default=None, help="Specific version tag (default: latest)")
    dl_p.add_argument("--with-previous", action="store_true", help="Also download immediate previous release")
    dl_p.add_argument("--dest", default="cache/downloads", help="Destination directory")

    wfs_p = int_sub.add_parser("wf-sync", help="Sync or import Wordfence Intelligence advisory index into SQLite")
    wfs_p.add_argument("--from-file", default=None, help="Import from local JSON/.json.gz instead of network API")
    wfs_p.add_argument("--api-key", default=None, help="Wordfence Intelligence v3 Bearer API key (saved to cache/)")
    wfs_p.add_argument("--force", action="store_true", help="Bypass 1-hour sync cache cooldown")

    wfc_p = int_sub.add_parser("wf-check", help="Check known Wordfence advisories for a plugin slug & version")
    wfc_p.add_argument("slug", help="Plugin slug")
    wfc_p.add_argument("--version", default=None, help="Filter advisories affecting this version")

    pd_p = int_sub.add_parser("patch-diff", help="Analyze security guard additions & sibling variants")
    pd_p.add_argument("old_source", help="Old plugin directory or .zip")
    pd_p.add_argument("new_source", help="New plugin directory or .zip")

    # 3. `sf slice ...`
    sl_p = sub.add_parser("slice", help="Run zero-token deterministic PHP AST call-graph slicing")
    sl_sub = sl_p.add_subparsers(dest="slice_cmd", required=True)

    slr_p = sl_sub.add_parser("run", help="Parse PHP AST, prune safe endpoints, and emit CompactSlices")
    slr_p.add_argument("source", help="Path to plugin directory or .zip")
    slr_p.add_argument("--slug", default=None, help="Explicit plugin slug")
    slr_p.add_argument("--patch-base", default=None, help="Optional prior version dir/.zip for variant boost")
    slr_p.add_argument("--out", default=None, help="Directory to persist slice_report.json & symbol_index.json")

    sle_p = sl_sub.add_parser("expand", help="Expand a single helper symbol in O(1) from symbol_index.json")
    sle_p.add_argument("symbol_index", help="Path to symbol_index.json")
    sle_p.add_argument("symbol_id", help="Exact symbol ID")
    sle_p.add_argument("--max-lines", type=int, default=120)

    # 4. `sf oracle ...`
    orc_p = sub.add_parser("oracle", help="Execute deterministic multi-signal verification specs")
    orc_sub = orc_p.add_subparsers(dest="oracle_cmd", required=True)

    ver_p = orc_sub.add_parser("verify", help="Verify a declarative JSON VerificationSpec against the local lab (>=2x clean replay)")
    ver_p.add_argument("spec_file", help="Path to VerificationSpec JSON file")
    ver_p.add_argument(
        "--evidence-dir",
        default="engagements/default/evidence",
        help="Output directory for SHA-256 verification artifacts",
    )

    prb_p = orc_sub.add_parser("probe", help="Run 1 fast exploratory cycle returning full HTTP + white-box sf-telemetry trace + StateDiff")
    prb_p.add_argument("spec_file", help="Path to exploratory VerificationSpec JSON file")

    prm_p = orc_sub.add_parser("promote", help="Run >=2x DeterministicOracle verify, enforce SQLite SHA-256 gate, post-freeze WF check, & emit dossier")
    prm_p.add_argument("spec_file", help="Path to VerificationSpec JSON file")
    prm_p.add_argument("--project", default="", help="Engagement project slug (defaults to active project)")
    prm_p.add_argument("--hypothesis-id", default="", help="Optional hypothesis ID override")
    prm_p.add_argument("--title", default="", help="Finding title for Wordfence dossier")
    prm_p.add_argument("--severity", default="HIGH", choices=["CRITICAL", "HIGH", "MEDIUM"], help="Severity tier")
    prm_p.add_argument("--root-cause", default="", help="Exact file:line root-cause summary")
    prm_p.add_argument("--skeptic-model", default="omp-native-skeptic", help="Independent skeptic model/subagent name")
    prm_p.add_argument("--skeptic-notes", default="Verified via OMP native @wp-skeptic subagent.", help="Skeptic verification summary")
    prm_p.add_argument("--evidence-dir", default="", help="Optional custom evidence root directory")

    # 5. `sf report ...`
    rep_p = sub.add_parser("report", help="Generate or inspect proof-gated Wordfence Bug Bounty Triage Dossiers")
    rep_sub = rep_p.add_subparsers(dest="report_cmd", required=True)

    repg_p = rep_sub.add_parser("generate", help="Generate READY_FOR_HUMAN_REVIEW dossiers for confirmed findings")
    repg_p.add_argument("project", nargs="?", default="", help="Project slug (defaults to active project)")
    repg_p.add_argument("--include-drafts", action="store_true", help="Also emit DRAFT_BLOCKED dossiers for non-confirmed hypotheses")

    reps_p = rep_sub.add_parser("show", help="Display a rendered Markdown dossier for a hypothesis")
    reps_p.add_argument("hypothesis_id", help="Hypothesis ID (e.g. H-001-deadbeef)")
    reps_p.add_argument("--project", default="", help="Project slug (defaults to active project)")

    # 6. `sf eval ...`
    ev_p = sub.add_parser("eval", help="Run frozen benchmark corpus validation & multi-agent ablation studies")
    ev_sub = ev_p.add_subparsers(dest="eval_cmd", required=True)

    evs_p = ev_sub.add_parser("stats", help="Validate a frozen benchmark corpus manifest and inspect balance")
    evs_p.add_argument("manifest", help="Path to corpus manifest JSON")
    evs_p.add_argument("--split", default="all", choices=["all", "dev", "held_out_test"])

    evr_p = ev_sub.add_parser("run", help="Execute multi-configuration ablation study on a frozen corpus")
    evr_p.add_argument("manifest", help="Path to corpus manifest JSON")
    evr_p.add_argument("--split", default="held_out_test", choices=["all", "dev", "held_out_test"])
    evr_p.add_argument("--repeats", type=int, default=1, help="Independent repetitions per variant")
    evr_p.add_argument("--variants", nargs="+", default=list(ABLATION_VARIANTS), choices=list(BENCHMARK_VARIANTS))
    evr_p.add_argument("--no-verify-lab", action="store_true", help="Dry-run without live Docker container execution")
    evr_p.add_argument("--out", default="reports/eval", help="Output directory for JSON/CSV/Markdown tables")
    evr_p.add_argument("--agent-timeout", type=int, default=180, help="Equal per-case agent deadline for framework and raw baseline")
    evr_p.add_argument("--compare-raw-agent", action="store_true", help="Add the direct raw_agent_direct baseline to the comparison")

    # 7. `sf pkg ...` (v2 WordPress Plugin & Theme Program Knowledge Graph)
    pkg_p = sub.add_parser("pkg", help="v2 WordPress Plugin & Theme Program Knowledge Graph & Surface Detector")
    pkg_sub = pkg_p.add_subparsers(dest="pkg_cmd", required=True)

    pkgd_p = pkg_sub.add_parser("detect", help="Verify target is a WordPress Plugin/Theme and map its attack surfaces")
    pkgd_p.add_argument("source", help="Path to WordPress plugin/theme directory or .zip")

    pkgb_p = pkg_sub.add_parser("build", help="Build SQLite WordPress Program Knowledge Graph + ScopeManifest")
    pkgb_p.add_argument("source", help="Path to WordPress plugin/theme directory or .zip")
    pkgb_p.add_argument("--target-id", default=None, help="Explicit plugin/theme slug identifier")
    pkgb_p.add_argument("--out-dir", default="engagements/default/pkg", help="Output directory for pkg.sqlite3 & scope.json")

    pkgr_p = pkg_sub.add_parser("retrieve", help="Retrieve blind token-budgeted context around focal symbols")
    pkgr_p.add_argument("pkg_db", help="Path to pkg.sqlite3")
    pkgr_p.add_argument("symbols", nargs="+", help="Focal symbol IDs")
    pkgr_p.add_argument("--entity-id", default=None, help="Optional state entity ID for peer & reconciler expansion")
    pkgr_p.add_argument("--token-budget", type=int, default=6000)

    pkgq_p = pkg_sub.add_parser("query", help="Query 100% of pkg.sqlite3 graph (callers, writers, readers, entity, chains)")
    pkgq_p.add_argument("project_or_db", help="Engagement project slug or direct path to pkg.sqlite3")
    pkgq_p.add_argument("--symbol", default="", help="Find callers/callees/guards for a symbol substring")
    pkgq_p.add_argument("--entity", default="", help="Find all writers/readers of a state entity substring")
    pkgq_p.add_argument("--sink", default="", help="List symbols matching a Holiday High-Threat sink substring")
    pkgq_p.add_argument("--chains", action="store_true", help="Return synthesized multi-hop unguarded chains")
    pkgq_p.add_argument("--limit", type=int, default=25)

    # 8. `sf invariants ...` (v2 Pattern-Free Security Invariant Discovery)
    inv_p = sub.add_parser("invariants", help="v2 Pattern-Free Security Invariant Discovery Engine")
    inv_sub = inv_p.add_subparsers(dest="inv_cmd", required=True)

    invd_p = inv_sub.add_parser("discover", help="Infer DOCUMENTED, PEER_INFERRED, & Cross-Component invariants from PKG")
    invd_p.add_argument("pkg_db", help="Path to pkg.sqlite3")
    invd_p.add_argument("--min-peer-ratio", type=float, default=0.60)
    invd_p.add_argument("--only-deviations", action="store_true", help="Return only invariants having deviating symbols")

    return parser


def _apply_target_selection(
    cfg: LabConfig,
    sf_cfg: SwampFenceConfig,
    source: str,
    *,
    project_override: str = "",
) -> dict[str, Any]:
    """Resolve and persist active local or WordPress.org target into `.omp/sf_config.json`."""
    import re

    src_str = source.strip()
    p_cand = Path(src_str)
    if p_cand.exists():
        resolved = p_cand.resolve()
        raw_slug = re.sub(r"\.[0-9].*$", "", resolved.stem).lower() if resolved.is_file() else resolved.name.lower()
        clean_local = re.sub(r"[^a-z0-9_-]", "-", raw_slug).strip("-") or "target-plugin"
        proj_slug = project_override or clean_local
        sf_cfg.active_target_source = str(resolved)
        sf_cfg.active_project = proj_slug
        sf_cfg.save(cfg.repo_root)
        wf_hits = WordfenceAdvisoryIndex(_default_wf_db(cfg)).lookup_plugin(proj_slug)
        EngagementStore.for_project(cfg.repo_root, proj_slug)
        return {
            "ok": True,
            "target_type": "local_path",
            "active_project": proj_slug,
            "active_target_source": sf_cfg.active_target_source,
            "known_wordfence_advisories": len(wf_hits),
        }

    meta = WordPressOrgClient().fetch_plugin_info(src_str)
    proj_slug = project_override or meta.slug
    sf_cfg.active_target_source = meta.slug
    sf_cfg.active_project = proj_slug
    sf_cfg.save(cfg.repo_root)
    eng_store = EngagementStore.for_project(cfg.repo_root, proj_slug)
    save_target_meta(
        eng_store.engagement_dir,
        plugin_slug=meta.slug,
        plugin_version=meta.version,
        active_installs=meta.active_installs,
        is_closed=False,
    )
    return {
        "ok": True,
        "target_type": "wordpress_org_slug",
        "active_project": proj_slug,
        "plugin": meta.to_dict(),
        "blind_discovery_preserved": True,
    }


def _ensure_preflight_up(cfg: LabConfig, lab: DockerLabManager) -> dict[str, Any]:
    """Run one-command auto_up_all() and raise SwampFenceError if any doctor gate fails."""
    up_res = auto_up_all(cfg, lab_manager=lab)
    if not up_res["ok"]:
        missing = ", ".join((up_res.get("doctor") or {}).get("missing_checks") or [])
        raise SwampFenceError(f"Auto-up preflight belum lolos semua check doctor: [{missing}]")
    return up_res


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    cfg = LabConfig()
    lab = DockerLabManager(cfg)

    try:
        if args.domain == "omp":
            return launch_omp_cockpit(
                project=args.project,
                resume=args.resume,
                initial_prompt=args.prompt,
            )

        if args.domain in ("up", "start"):
            up_res = auto_up_all(
                cfg,
                lab_manager=lab,
                rebuild_lab=args.rebuild,
                verify_isolation=args.verify_isolation,
                docker_timeout_sec=args.docker_timeout,
                skip_wf_sync=args.skip_wf_sync,
                force_wf_sync=args.force_wf_sync,
                wf_api_key=args.wf_api_key,
            )
            if not up_res["ok"]:
                print(json.dumps(up_res, indent=2, ensure_ascii=False))
                return 1

            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
            target_info: dict[str, Any] | None = None
            if args.target.strip():
                target_info = _apply_target_selection(
                    cfg,
                    sf_cfg,
                    args.target,
                    project_override=args.project,
                )
                up_res["doctor"] = collect_doctor_report(
                    cfg,
                    lab,
                    require_wordfence=not args.skip_wf_sync,
                )

            if args.omp:
                print(json.dumps({**up_res, **({"target": target_info} if target_info else {})}, indent=2, ensure_ascii=False))
                return launch_omp_cockpit(project=args.project or sf_cfg.active_project)

            if args.run:
                chosen_target = (args.target or sf_cfg.active_target_source).strip()
                if not chosen_target:
                    raise SwampFenceError("Flag `--run` membutuhkan target (`sf up <slug_or_path> --run` atau `sf target`).")
                orchestrator = SwampFenceOrchestrator(lab_config=cfg, sf_config=sf_cfg, lab_manager=lab)
                run_res = orchestrator.run_target(
                    chosen_target,
                    project_slug=args.project or sf_cfg.active_project or None,
                    verify_in_lab=True,
                    enable_skeptic=True,
                    enable_patch_diff=True,
                    use_llm_cache=not args.no_cache,
                )
                payload: dict[str, Any] = {"up": up_res, "run": run_res.to_dict()}
                if target_info is not None:
                    payload["target"] = target_info
                print(json.dumps(payload, indent=2, ensure_ascii=False))
                return 0

            if args.hunt:
                orchestrator = SwampFenceOrchestrator(lab_config=cfg, sf_config=sf_cfg, lab_manager=lab)
                explicit_target = args.target.strip()
                max_inst = None if (args.max_installs is not None and int(args.max_installs) <= 0) else args.max_installs
                camp = orchestrator.run_campaign(
                    candidate_targets=[explicit_target] if explicit_target else None,
                    min_installs=args.min_installs,
                    max_installs=max_inst,
                    max_plugins=1 if explicit_target else args.max_plugins,
                    verify_in_lab=True,
                    use_llm_cache=not args.no_cache,
                )
                payload = {"up": up_res, "hunt": camp.to_dict()}
                if target_info is not None:
                    payload["target"] = target_info
                print(json.dumps(payload, indent=2, ensure_ascii=False))
                return 0

            if target_info is not None:
                up_res["target"] = target_info
            print(json.dumps(up_res, indent=2, ensure_ascii=False))
            return 0

        if args.domain == "doctor":
            doc_out = collect_doctor_report(cfg, lab, runtime_model_check=args.runtime_model_check)
            print(json.dumps(doc_out, indent=2, ensure_ascii=False))
            if args.strict and not doc_out["all_ready"]:
                return 1
            return 0

        if args.domain == "models":
            models = discover_omp_models(query=args.query)
            if args.as_json:
                print(json.dumps([m.to_dict() for m in models], indent=2, ensure_ascii=False))
            else:
                print(json.dumps({"count": len(models), "models": [m.to_dict() for m in models]}, indent=2, ensure_ascii=False))
            return 0

        if args.domain == "roles":
            if args.bootstrap:
                sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=True)
            else:
                sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)

            if args.assignments:
                try:
                    live_catalog = discover_omp_models()
                except OMPDiscoveryError:
                    live_catalog = None

                for expr in args.assignments:
                    if "=" not in expr:
                        raise SwampFenceError(f"Format assignment harus role=model, diterima: {expr!r}")
                    r_key, m_val = expr.split("=", 1)
                    sf_cfg.assign_role(r_key, m_val, catalog_models=live_catalog)

                if live_catalog:
                    sf_cfg.enforce_independent_skeptic(live_catalog)
                sf_cfg.save(cfg.repo_root)
            elif not any(sf_cfg.roles.values()):
                # Auto-bootstrap from live OMP catalog if config is still blank
                try:
                    sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=True)
                except OMPDiscoveryError:
                    pass

            print(
                json.dumps(
                    {
                        "roles": {r: sf_cfg.roles.get(r, "") for r in ROLES},
                        "independent_skeptic": bool(
                            sf_cfg.roles.get("analyst")
                            and sf_cfg.roles.get("skeptic")
                            and sf_cfg.roles.get("analyst") != sf_cfg.roles.get("skeptic")
                        ),
                        "budget": sf_cfg.budget.to_dict(),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0

        if args.domain == "target":
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
            if args.source:
                out_tgt = _apply_target_selection(
                    cfg,
                    sf_cfg,
                    args.source,
                    project_override=args.project,
                )
                print(json.dumps(out_tgt, indent=2, ensure_ascii=False))
                return 0

            print(
                json.dumps(
                    {
                        "active_project": sf_cfg.active_project,
                        "active_target_source": sf_cfg.active_target_source,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0

        if args.domain == "stage":
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
            chosen = (args.target or sf_cfg.active_target_source).strip()
            if not chosen:
                raise SwampFenceError("Target plugin belum diisi. Jalankan `sf stage <slug_or_path>`.")

            sel = _apply_target_selection(cfg, sf_cfg, chosen, project_override=args.project)
            proj = str(sel["active_project"])
            store = EngagementStore.for_project(cfg.repo_root, proj)

            p_cand = Path(chosen)
            active_installs_meta: int | None = None
            if p_cand.exists():
                primary_source = p_cand.resolve()
                resolved_slug = proj
                resolved_ver = "local"
            else:
                wp_meta = WordPressOrgClient().fetch_plugin_info(chosen)
                resolved_slug = wp_meta.slug
                resolved_ver = wp_meta.version
                active_installs_meta = wp_meta.active_installs
                primary_source, _ = WordPressOrgClient().download_plugin_zip(
                    wp_meta.slug,
                    version=wp_meta.version,
                    dest_dir=cfg.repo_root / "cache" / "downloads",
                    download_url=wp_meta.download_link or None,
                )

            staged_source = stage_blind_plugin_source(primary_source, store.engagement_dir / "source")
            if resolved_ver == "local":
                detected_ver = detect_plugin_version_from_source(staged_source)
                if detected_ver:
                    resolved_ver = detected_ver
            save_target_meta(
                store.engagement_dir,
                plugin_slug=resolved_slug,
                plugin_version=resolved_ver,
                active_installs=active_installs_meta,
                is_closed=False,
            )
            files_inv = collect_plugin_file_inventory(staged_source)

            wp_adapter = select_adapter_for_target(staged_source)
            pkg_doc, eff_accesses = wp_adapter.build_pkg(staged_source, target_id=resolved_slug)
            pkg_store = PKGGraphStore(store.slices_dir / "pkg.sqlite3")
            pkg_store.save_document(pkg_doc, eff_accesses)
            ScopeIntelligence.build_for_target(
                staged_source,
                target_id=pkg_doc.target_id,
                detected_stacks=pkg_doc.detected_stacks,
                primary_adapter=pkg_doc.adapter_name,
                authorized_ports=[cfg.wp_port],
            ).save(store.slices_dir / "scope_manifest.json")
            invs = SecurityInvariantDiscoveryEngine(pkg_store).discover_all()

            ast_inv: dict[str, Any] | None = None
            pruned_recs: list[dict[str, Any]] = []
            slice_report_path = ""
            slicer_status = "not_requested"
            if not args.no_slice:
                try:
                    _, ast_inv = PhpAstRunner(cfg).extract_ast_inventory(staged_source, slug=resolved_slug)
                    s_rep = StaticSliceAnalyzer().analyze_inventory(ast_inv, plugin_slug=resolved_slug)
                    saved_meta = s_rep.save(store.slices_dir, ast_inv.get("symbols") or {})
                    pruned_recs = list(s_rep.pruned_entrypoints)
                    slice_report_path = saved_meta.get("slice_report_path", "")
                    slicer_status = "ok"
                except (SwampFenceError, SlicerExecutionError) as exc:
                    ast_inv = None
                    slicer_status = f"degraded_to_pkg_only: {type(exc).__name__}: {str(exc)[:300]}"
                    print(
                        f"[stage] WARNING: AST slicer failed, falling back to the PKG-only surface "
                        f"({slicer_status}). The audit surface is incomplete.",
                        file=sys.stderr,
                    )

            fixtures = dict(DEFAULT_LAB_FIXTURES)
            install_info: dict[str, Any] = {"skipped": True}
            if not args.no_install:
                install_info = lab.install_plugin(primary_source, slug=resolved_slug, activate=True, snapshot_as_active=True)
                actors_meta = cfg.load_actors()
                if isinstance(actors_meta.get("fixtures"), dict):
                    fixtures.update(actors_meta["fixtures"])

            atlas = DeepResearchEngine._build_blind_surface_atlas(
                plugin_slug=resolved_slug,
                plugin_version=resolved_ver,
                files_inventory=files_inv,
                pkg_doc=pkg_doc,
                invariants=invs,
                ast_inventory=ast_inv,
                pruned_records=pruned_recs,
                staged_source_dir=staged_source,
                slicer_status=slicer_status,
            )
            atlas["lab_fixtures"] = fixtures
            atlas_path = store.slices_dir / "attack_surface_atlas.json"
            atlas_path.write_text(json.dumps(atlas, indent=2, ensure_ascii=False), encoding="utf-8")

            print(
                json.dumps(
                    {
                        "ok": True,
                        "project_slug": proj,
                        "plugin_slug": resolved_slug,
                        "plugin_version": resolved_ver,
                        "source_dir": str(staged_source),
                        "files_count": len(files_inv),
                        "entrypoints_count": len(atlas.get("all_entrypoints") or []),
                        "total_entrypoints": atlas.get("total_entrypoints"),
                        "entrypoint_kind_counts": atlas.get("entrypoint_kind_counts"),
                        "derived_attack_leads": {
                            "count": len(atlas.get("derived_attack_leads") or []),
                            "command": f"python -m sf.cli leads {proj}",
                        },
                        "attack_surface_atlas": str(atlas_path),
                        "slice_report": slice_report_path,
                        "static_slicer_status": slicer_status,
                        "lab_install": install_info,
                        "lab_fixtures": fixtures,
                        "next_command": (
                            f"python -m sf.cli deep {resolved_slug} --project {proj}   "
                            f"# or simply: python -m sf.cli stage {resolved_slug} --hunt"
                        ),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            if not args.hunt:
                return 0
            print("[stage] --hunt set: chaining into the deep autonomous investigation...", file=sys.stderr)
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=True)
            hunt_orchestrator = SwampFenceOrchestrator(lab_config=cfg, sf_config=sf_cfg, lab_manager=lab)
            hunt_result = hunt_orchestrator.run_target(
                str(primary_source),
                project_slug=proj,
                plugin_slug=resolved_slug,
                plugin_version=resolved_ver if resolved_ver != "local" else None,
                mode="bounty_hunt",
                verify_in_lab=True,
                enable_skeptic=True,
                depth="deep",
                live_stream=True,
            )
            print(json.dumps(hunt_result.to_dict(), indent=2, ensure_ascii=False))
            return 0

        if args.domain == "leads":
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
            proj = (args.project or sf_cfg.active_project).strip()
            if not proj:
                raise SwampFenceError("Belum ada project aktif. Gunakan `sf leads <project_slug>`.")
            store = EngagementStore.for_project(cfg.repo_root, proj)
            atlas_file = store.slices_dir / "attack_surface_atlas.json"
            if not atlas_file.is_file():
                raise SwampFenceError(
                    f"Atlas belum dibangun untuk {proj!r}. Jalankan `sf stage <target> --project {proj}` dahulu."
                )
            atlas = json.loads(atlas_file.read_text(encoding="utf-8"))
            leads = list(atlas.get("derived_attack_leads") or [])[: max(1, int(args.limit))]
            if args.as_json:
                print(json.dumps({"project": proj, "leads": leads}, indent=2, ensure_ascii=False))
                return 0
            print(f"=== Target-derived attack leads: {proj} ({len(leads)} shown) ===")
            print(
                f"Entrypoints: {atlas.get('total_entrypoints')} | kinds: "
                f"{json.dumps(atlas.get('entrypoint_kind_counts') or {}, ensure_ascii=False)}"
            )
            for lead in leads:
                print(
                    f"\n[{lead.get('lead_id')}] {lead.get('kind')} (score={lead.get('score')}, "
                    f"reachable_by={lead.get('reachable_by')}) @ {lead.get('evidence')}"
                )
                print(f"  {lead.get('statement')}")
                print(
                    f"  entrypoint: {lead.get('entrypoint_kind')} {lead.get('hook_or_route')} -> "
                    f"{lead.get('callback')} | suggested invariants: {lead.get('suggested_invariants')}"
                )
            return 0

        if args.domain == "run":
            if args.auto_up and not args.no_verify_lab:
                _ensure_preflight_up(cfg, lab)
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
            if not any(sf_cfg.roles.values()):
                sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=True)

            chosen_target = (args.target or sf_cfg.active_target_source).strip()
            if not chosen_target:
                raise SwampFenceError(
                    "Target plugin belum dipilih. Gunakan `sf target <slug_or_path>` atau `sf run <slug_or_path>`."
                )

            orchestrator = SwampFenceOrchestrator(lab_config=cfg, sf_config=sf_cfg, lab_manager=lab)
            use_skeptic = (not args.no_skeptic) and (args.mode != "ablation_single")
            eff_depth = "deep_2h" if args.two_hours else args.depth
            eff_min_m = 120 if (args.two_hours and args.min_minutes is None) else args.min_minutes
            result = orchestrator.run_target(
                chosen_target,
                project_slug=args.project or sf_cfg.active_project or None,
                plugin_slug=args.slug,
                plugin_version=args.version,
                mode=args.mode,
                verify_in_lab=not args.no_verify_lab,
                enable_skeptic=use_skeptic,
                enable_patch_diff=not args.no_patch_diff,
                use_llm_cache=not args.no_cache,
                resume_run_id=args.resume,
                depth=eff_depth,
                min_duration_minutes=eff_min_m,
                max_duration_minutes=args.max_minutes,
                live_stream=not args.quiet,
                retry_incomplete=max(0, int(args.retry_incomplete)),
                auto_preflight=not args.no_auto_preflight,
            )
            print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
            return 2 if str(result.run_status).startswith("INCOMPLETE") else 0

        if args.domain in ("deep", "audit"):
            if args.auto_up and not args.no_verify_lab:
                _ensure_preflight_up(cfg, lab)
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
            if not any(sf_cfg.roles.values()):
                sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=True)

            chosen_target = (args.target or sf_cfg.active_target_source).strip()
            if not chosen_target:
                raise SwampFenceError("Target plugin belum dipilih. Berikan slug/path: `sf deep <slug>`.")

            orchestrator = SwampFenceOrchestrator(lab_config=cfg, sf_config=sf_cfg, lab_manager=lab)
            eff_depth = "deep_2h" if args.two_hours else "deep"
            eff_min_m = 120 if (args.two_hours and args.min_minutes is None) else args.min_minutes
            result = orchestrator.run_target(
                chosen_target,
                project_slug=args.project or sf_cfg.active_project or None,
                mode="bounty_hunt",
                verify_in_lab=not args.no_verify_lab,
                enable_skeptic=not args.no_skeptic,
                use_llm_cache=False,
                depth=eff_depth,
                min_duration_minutes=eff_min_m,
                max_duration_minutes=args.max_minutes,
                live_stream=not args.quiet,
            )
            print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
            print(
                f"\n[TIP] Tanya jawab interaktif dengan sesi AI investigasi ini:\n"
                f"  python -m sf.cli chat {result.project_slug}",
                file=sys.stderr,
            )
            return 2 if str(result.run_status).startswith("INCOMPLETE") else 0

        if args.domain == "chat":
            return launch_engagement_chat(
                project=args.project,
                fresh=args.fresh,
                initial_prompt=args.prompt,
            )

        if args.domain == "supervisor":
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
            project = (args.project or sf_cfg.active_project).strip()
            if not project:
                raise SwampFenceError("Project aktif belum tersedia untuk supervisor control.")
            store = EngagementStore.for_project(cfg.repo_root, project)
            control = SupervisorControl(store.traces_dir)
            if args.command == "status":
                print(json.dumps(control.read_status(), indent=2, ensure_ascii=False))
            else:
                path = control.publish(args.command, text=args.message)
                print(json.dumps({"ok": True, "command": args.command, "control_file": str(path)}, indent=2, ensure_ascii=False))
            return 0

        if args.domain == "explain":
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
            proj = (args.project or sf_cfg.active_project).strip()
            if not proj:
                raise SwampFenceError("Belum ada project aktif. Gunakan `sf explain <project_slug>`.")
            store = EngagementStore.for_project(cfg.repo_root, proj)
            calls = store.list_llm_calls(limit=max(1, int(args.limit)))
            hyps = store.list_hypotheses()
            cache_dir = cfg.repo_root / "cache" / "llm_cache"
            qfilter = (args.target_filter or "").strip().lower()

            items: list[dict[str, Any]] = []
            for c in calls:
                reason_text = ""
                cfile = cache_dir / f"{str(c.get('prompt_sha256') or '')[:36]}.json"
                if cfile.is_file():
                    try:
                        cdoc = json.loads(cfile.read_text(encoding="utf-8"))
                        pj = cdoc.get("parsed_json") or {}
                        reason_text = str(pj.get("reason") or pj.get("root_cause_summary") or pj.get("analysis_summary") or "")
                        if not c.get("reasoning_text") and cdoc.get("thinking_text"):
                            c["reasoning_text"] = cdoc["thinking_text"]
                    except (OSError, json.JSONDecodeError):
                        pass
                hay = f"{c.get('slice_id')} {c.get('hypothesis_id')} {c.get('decision')} {reason_text}".lower()
                if qfilter and qfilter not in hay:
                    continue
                items.append(
                    {
                        "call_id": c.get("call_id"),
                        "role": c.get("agent_role"),
                        "model": c.get("model_selector"),
                        "slice_id": c.get("slice_id"),
                        "hypothesis_id": c.get("hypothesis_id"),
                        "decision": c.get("decision"),
                        "tokens": c.get("total_tokens"),
                        "reason_or_summary": reason_text,
                        "thinking_text": str(c.get("reasoning_text") or "") if args.show_thinking else "",
                        "tool_calls_count": len(json.loads(str(c.get("tool_trace_json") or "[]"))),
                        "session_path": c.get("session_path") or "",
                    }
                )

            out_doc = {
                "project": proj,
                "summary": store.summary(),
                "hypotheses_count": len(hyps),
                "calls": items,
                "latest_summary_md": str(store.traces_dir / "latest_summary.md") if (store.traces_dir / "latest_summary.md").is_file() else "",
            }
            if args.as_json:
                print(json.dumps(out_doc, indent=2, ensure_ascii=False))
                return 0

            print(f"=== Swamp Fence Reasoning & Trace Explorer: {proj} ===")
            print(f"Run status: {out_doc['summary'].get('run_status')} | Hypotheses: {len(hyps)} | Calls shown: {len(items)}")
            for it in items:
                print(
                    f"\n[{it['slice_id'] or '-'}] role={it['role']} decision={it['decision']} "
                    f"tokens={it['tokens']} tools={it['tool_calls_count']}"
                )
                if it["reason_or_summary"]:
                    print(f"  Summary: {it['reason_or_summary']}")
                if args.show_thinking and it["thinking_text"]:
                    print(f"  <think>: {it['thinking_text'][:1500]}")
            for h in hyps:
                if qfilter and qfilter not in json.dumps(h, ensure_ascii=False).lower():
                    continue
                print(
                    f"\n[HYPOTHESIS {h['hypothesis_id']}] {h['status']} ({h['severity_tier']}): {h['title']}\n"
                    f"  Root cause: {h['root_cause_summary']}\n"
                    f"  Skeptic: {h['attribution'].get('skeptic_decision')} {h['attribution'].get('skeptic_reasons')}"
                )
            if out_doc["latest_summary_md"]:
                print(f"\nJournal summary: {out_doc['latest_summary_md']}")
            print(f"Interactive chat: python -m sf.cli chat {proj}")
            return 0

        if args.domain == "hunt":
            if args.auto_up and not args.no_verify_lab:
                _ensure_preflight_up(cfg, lab)
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
            if not any(sf_cfg.roles.values()):
                sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=True)

            orchestrator = SwampFenceOrchestrator(lab_config=cfg, sf_config=sf_cfg, lab_manager=lab)
            explicit_target = args.target.strip()
            queued_targets: list[str | Path] | None = None
            if args.targets_file:
                tf = Path(args.targets_file)
                if not tf.is_file():
                    tf = (cfg.repo_root / args.targets_file).resolve()
                if not tf.is_file():
                    raise SwampFenceError(f"Targets file tidak ditemukan: {args.targets_file}")
                parsed_lines: list[str] = []
                for raw_line in tf.read_text(encoding="utf-8").splitlines():
                    stripped = raw_line.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    # Inline comments after the slug (`slug  # tier | version | notes`) are annotations.
                    entry = stripped.split("#", 1)[0].strip()
                    if entry:
                        parsed_lines.append(entry)
                if not parsed_lines:
                    raise SwampFenceError(f"Targets file kosong: {tf}")
                queued_targets = parsed_lines
            elif args.targets.strip():
                queued_targets = [t.strip() for t in args.targets.split(",") if t.strip()]
            elif not explicit_target and args.active:
                explicit_target = sf_cfg.active_target_source.strip()
                if not explicit_target:
                    raise SwampFenceError("Belum ada target aktif. Pilih dulu dengan `sf target <slug_or_path>`.")
            if explicit_target and queued_targets is None:
                queued_targets = [explicit_target]

            max_inst = None if (args.max_installs is not None and int(args.max_installs) <= 0) else args.max_installs
            eff_depth = "deep_2h" if args.two_hours else args.depth
            eff_min_m = 120 if (args.two_hours and args.min_minutes is None) else args.min_minutes
            plugin_cap = len(queued_targets) if queued_targets is not None and not explicit_target else (1 if explicit_target else args.max_plugins)
            if args.targets_file or args.targets.strip():
                plugin_cap = max(plugin_cap, len(queued_targets or []))
            per_plugin_tokens = 6_000_000 if eff_depth == "deep_2h" else (800_000 if eff_depth == "quick" else 2_500_000)
            default_camp_tokens = per_plugin_tokens * max(1, int(plugin_cap))
            camp_tokens = int(args.max_tokens) if args.max_tokens is not None else default_camp_tokens
            camp = orchestrator.run_campaign(
                candidate_targets=queued_targets,
                browse=args.browse,
                query=args.query,
                min_installs=args.min_installs,
                max_installs=max_inst,
                updated_within_days=args.updated_within_days,
                max_plugins=plugin_cap,
                max_campaign_tokens=camp_tokens,
                stop_on_first_novel_confirmed=not args.continue_after_hit,
                verify_in_lab=not args.no_verify_lab,
                use_llm_cache=not args.no_cache,
                depth=eff_depth,
                min_duration_minutes=eff_min_m,
                max_duration_minutes=args.max_minutes,
                live_stream=not args.quiet,
            )
            print(json.dumps(camp.to_dict(), indent=2, ensure_ascii=False))
            return 0

        if args.domain == "status":
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
            proj = (args.project or sf_cfg.active_project).strip()
            if not proj:
                raise SwampFenceError("Belum ada project aktif. Berikan `sf status <project_slug>`.")
            store = EngagementStore.for_project(cfg.repo_root, proj)
            summ = store.summary(run_id=args.run_id)
            rid = summ.get("run_id")
            confirmed = store.list_hypotheses(run_id=rid, status=STATUS_CONFIRMED) if rid else []
            print(
                json.dumps(
                    {
                        "summary": summ,
                        "confirmed_findings": confirmed,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0

        if args.domain == "lab":
            if args.lab_cmd == "doctor":
                res = lab.doctor()
            elif args.lab_cmd == "verify-isolation":
                res = lab.verify_container_isolation(probe_image=args.image)
            elif args.lab_cmd == "init":
                res = lab.init_lab(build=not args.no_build)
            elif args.lab_cmd == "stop":
                lab.stop_lab(remove_volumes=args.purge_volumes)
                res = {"ok": True, "stopped": True, "purged_volumes": bool(args.purge_volumes)}
            elif args.lab_cmd == "snapshot":
                res = lab.snapshot(args.name)
            elif args.lab_cmd == "reset":
                res = lab.reset(args.name, clear_traces=args.clear_traces)
            elif args.lab_cmd == "state":
                res = lab.capture_state()
            elif args.lab_cmd == "install-plugin":
                res = lab.install_plugin(
                    Path(args.source),
                    slug=args.slug,
                    activate=not args.no_activate,
                )
            else:
                parser.error(f"Subcommand lab tidak dikenal: {args.lab_cmd}")
                return 2

            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0

        if args.domain == "intake":
            wp_client = WordPressOrgClient()
            wf_idx = WordfenceAdvisoryIndex(_default_wf_db(cfg))

            if args.intake_cmd == "info":
                meta = wp_client.fetch_plugin_info(args.slug)
                advisories = wf_idx.lookup_plugin(meta.slug, version=meta.version)
                out = {
                    **meta.to_dict(),
                    "known_advisories_affecting_current": [a.to_dict() for a in advisories],
                }
            elif args.intake_cmd == "search":
                items = wp_client.search_candidates(
                    browse=args.browse,
                    search=args.query,
                    min_installs=args.min_installs,
                    max_installs=args.max_installs,
                    updated_within_days=args.updated_within_days,
                    limit=args.limit,
                )
                candidates_out = []
                for m in items:
                    adv_cnt = len(wf_idx.lookup_plugin(m.slug))
                    viability = classify_bounty_viability(m.active_installs, known_advisories_count=adv_cnt)
                    candidates_out.append({**m.to_dict(), "bounty_viability": viability})
                out = {
                    "holiday_slowdown_active": SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False).is_holiday_slowdown(),
                    "count": len(candidates_out),
                    "candidates": candidates_out,
                }
            elif args.intake_cmd == "download":
                dest = Path(args.dest)
                if not dest.is_absolute():
                    dest = cfg.repo_root / dest
                zip_path, sha = wp_client.download_plugin_zip(args.slug, version=args.version, dest_dir=dest)
                out = {"slug": args.slug, "zip_path": str(zip_path), "sha256": sha}
                if args.with_previous:
                    meta = wp_client.fetch_plugin_info(args.slug)
                    prev_ver = meta.previous_release_version()
                    if prev_ver:
                        p_zip, p_sha = wp_client.download_plugin_zip(args.slug, version=prev_ver, dest_dir=dest)
                        out["previous_version"] = prev_ver
                        out["previous_zip_path"] = str(p_zip)
                        out["previous_sha256"] = p_sha
            elif args.intake_cmd == "wf-sync":
                if args.from_file:
                    out = wf_idx.ingest_json_file(Path(args.from_file))
                else:
                    if args.api_key:
                        wf_idx.save_api_key(args.api_key)
                    out = wf_idx.sync_from_wordfence_api(api_key=args.api_key, force=args.force)
            elif args.intake_cmd == "wf-check":
                matches = wf_idx.lookup_plugin(args.slug, version=args.version)
                out = {
                    "slug": args.slug,
                    "version": args.version,
                    "match_count": len(matches),
                    "advisories": [m.to_dict() for m in matches],
                }
            elif args.intake_cmd == "patch-diff":
                report = PatchDiffAnalyzer().analyze(Path(args.old_source), Path(args.new_source))
                out = report.to_dict()
            else:
                parser.error(f"Subcommand intake tidak dikenal: {args.intake_cmd}")
                return 2

            print(json.dumps(out, indent=2, ensure_ascii=False))
            return 0

        if args.domain == "slice":
            if args.slice_cmd == "run":
                wf_idx = WordfenceAdvisoryIndex(_default_wf_db(cfg))
                runner = PhpAstRunner(cfg)
                src_path = Path(args.source).resolve()
                inferred_slug = args.slug or src_path.stem.split(".")[0].lower()
                known = wf_idx.lookup_plugin(inferred_slug)
                patch_base = Path(args.patch_base).resolve() if args.patch_base else None
                out_dir = Path(args.out).resolve() if args.out else None

                slice_rep, saved = runner.slice_plugin(
                    src_path,
                    slug=args.slug,
                    out_dir=out_dir,
                    patch_base_source=patch_base,
                    known_advisories=known,
                )
                payload = slice_rep.to_dict()
                if saved:
                    payload["saved_artifacts"] = saved
                print(json.dumps(payload, indent=2, ensure_ascii=False))
                return 0

            if args.slice_cmd == "expand":
                store = SymbolLookupStore.from_file(Path(args.symbol_index))
                expanded = store.expand_symbol(args.symbol_id, max_lines=args.max_lines)
                if expanded is None:
                    print(
                        json.dumps({"ok": False, "error": f"Symbol tidak ditemukan: {args.symbol_id!r}"}),
                        file=sys.stderr,
                    )
                    return 1
                print(json.dumps(expanded, indent=2, ensure_ascii=False))
                return 0

        if args.domain == "oracle":
            if args.oracle_cmd == "verify":
                sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
                spec_path = Path(args.spec_file).resolve()
                raw_spec = json.loads(spec_path.read_text(encoding="utf-8"))
                slug_hint = str(raw_spec.get("plugin_slug") or sf_cfg.active_project or "target-plugin")
                hyp_hint = str(raw_spec.get("hypothesis_id") or f"VERIFY-{uuid.uuid4().hex[:6]}")
                inv_hint = str(raw_spec.get("invariant_class") or raw_spec.get("violated_invariant") or "unauthorized_state_mutation")
                spec = normalize_verification_spec_dict(
                    raw_spec,
                    hypothesis_id=hyp_hint,
                    plugin_slug=slug_hint,
                    violated_invariant=inv_hint,
                    strict_assertions=True,
                )
                oracle = DeterministicOracle(lab)
                result = oracle.verify(spec, evidence_root=Path(args.evidence_dir))
                tmeta: dict[str, Any] = {}
                try:
                    tmeta = load_target_meta(EngagementStore.for_project(cfg.repo_root, slug_hint).engagement_dir)
                except ValueError:
                    pass
                cand_check = {
                    "violated_invariant": inv_hint,
                    "verification_spec": {
                        "actor": spec.actor,
                        "assertions": spec.assertions,
                        "probe_request": spec.probe_request,
                        "readback_request": spec.readback_request,
                    },
                    "oracle": {
                        "passed": bool(result.passed),
                        "detail": {"signals": list(result.signals or [])},
                    },
                }
                cvss_est = derive_cvss31_for_finding(cand_check)
                elig = WordfenceEligibilityGate.evaluate(
                    cand_check,
                    cvss_base_score=cvss_est.base_score,
                    active_installs=int(tmeta["active_installs"]) if tmeta.get("active_installs") is not None else None,
                    is_closed=bool(tmeta.get("is_closed")),
                    holiday_slowdown=sf_cfg.is_holiday_slowdown(),
                )
                out_payload = result.to_dict()
                out_payload["cvss_preview"] = cvss_est.to_dict()
                out_payload["wordfence_eligibility"] = elig.to_dict()
                print(json.dumps(out_payload, indent=2, ensure_ascii=False))
                return 0 if (result.passed and elig.eligible) else 1

            if args.oracle_cmd == "probe":
                sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
                spec_path = Path(args.spec_file).resolve()
                raw_spec = json.loads(spec_path.read_text(encoding="utf-8"))
                slug_hint = str(raw_spec.get("plugin_slug") or sf_cfg.active_project or "target-plugin")
                hyp_hint = str(raw_spec.get("hypothesis_id") or f"PROBE-{uuid.uuid4().hex[:6]}")
                inv_hint = str(raw_spec.get("invariant_class") or raw_spec.get("violated_invariant") or "unauthorized_state_mutation")
                spec = normalize_verification_spec_dict(
                    raw_spec,
                    hypothesis_id=hyp_hint,
                    plugin_slug=slug_hint,
                    violated_invariant=inv_hint,
                    strict_assertions=True,
                )
                obs = DeterministicOracle(lab).run_single_experiment(spec)
                tmeta: dict[str, Any] = {}
                try:
                    tmeta = load_target_meta(EngagementStore.for_project(cfg.repo_root, slug_hint).engagement_dir)
                except ValueError:
                    pass
                cand_check = {
                    "violated_invariant": inv_hint,
                    "verification_spec": {
                        "actor": spec.actor,
                        "assertions": spec.assertions,
                        "probe_request": spec.probe_request,
                        "readback_request": spec.readback_request,
                    },
                    "oracle": {"passed": bool(obs.get("violated")), "detail": {"signals": obs.get("signals") or []}},
                }
                cvss_est = derive_cvss31_for_finding(cand_check)
                elig = WordfenceEligibilityGate.evaluate(
                    cand_check,
                    cvss_base_score=cvss_est.base_score,
                    active_installs=int(tmeta["active_installs"]) if tmeta.get("active_installs") is not None else None,
                    is_closed=bool(tmeta.get("is_closed")),
                    holiday_slowdown=sf_cfg.is_holiday_slowdown(),
                )
                obs["cvss_preview"] = cvss_est.to_dict()
                obs["wordfence_eligibility"] = elig.to_dict()
                print(json.dumps(obs, indent=2, ensure_ascii=False))
                return 0

            if args.oracle_cmd == "promote":
                sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
                spec_path = Path(args.spec_file).resolve()
                raw_spec = json.loads(spec_path.read_text(encoding="utf-8"))
                proj = (args.project or str(raw_spec.get("plugin_slug") or sf_cfg.active_project)).strip()
                if not proj:
                    raise SwampFenceError("Project slug kosong. Berikan `--project <slug>` atau isi `plugin_slug` pada spec.")
                hyp_id = (args.hypothesis_id or str(raw_spec.get("hypothesis_id") or f"H-OMP-{uuid.uuid4().hex[:8]}")).strip()
                inv_cls = str(raw_spec.get("invariant_class") or raw_spec.get("violated_invariant") or "unauthorized_state_mutation")
                spec = normalize_verification_spec_dict(
                    raw_spec,
                    hypothesis_id=hyp_id,
                    plugin_slug=proj,
                    violated_invariant=inv_cls,
                    strict_assertions=True,
                )

                store = EngagementStore.for_project(cfg.repo_root, proj)
                tmeta = load_target_meta(store.engagement_dir)
                t_installs = int(tmeta["active_installs"]) if tmeta.get("active_installs") is not None else None
                t_closed = bool(tmeta.get("is_closed"))

                ev_root = Path(args.evidence_dir) if args.evidence_dir else store.evidence_dir
                res = DeterministicOracle(lab).verify(spec, evidence_root=ev_root)
                if not res.passed:
                    print(json.dumps({"promoted": False, "oracle": res.to_dict()}, indent=2, ensure_ascii=False))
                    return 1

                ver_str = str(tmeta.get("plugin_version") or "").strip() or "interactive"
                atlas_f = store.slices_dir / "attack_surface_atlas.json"
                if ver_str == "interactive" and atlas_f.is_file():
                    try:
                        ver_str = str(json.loads(atlas_f.read_text(encoding="utf-8")).get("plugin_version") or ver_str)
                    except Exception:
                        pass

                resolved_ep, resolved_chain = _resolve_atlas_entrypoint(atlas_f, spec.probe_request)
                orch_model = sf_cfg.roles.get("orchestrator") or "omp-interactive"
                run_id = store.start_run(
                    plugin_slug=proj,
                    plugin_version=ver_str,
                    mode="omp_skill_interactive",
                    require_independent_skeptic=True,
                    distinct_models_configured=max(1, sf_cfg.distinct_models_count()),
                )
                spec_sha = hashlib.sha256(spec_path.read_bytes()).hexdigest()
                c_rec = store.record_llm_call(
                    LLMCallRecord(
                        call_id=f"call_omp_{uuid.uuid4().hex[:12]}",
                        run_id=run_id,
                        slice_id=f"OMP-{hyp_id}",
                        hypothesis_id=hyp_id,
                        agent_role="analyst",
                        model_selector=orch_model,
                        gateway=orch_model.split("/", 1)[0] if "/" in orch_model else "omp",
                        prompt_sha256=spec_sha,
                        response_sha256=res.manifest_sha256,
                        input_tokens=0,
                        output_tokens=0,
                        total_tokens=0,
                        latency_ms=0,
                        cached=False,
                        decision="PROPOSE_HYPOTHESIS",
                    )
                )
                title = (args.title or f"{proj} - {inv_cls}").strip()
                root_cause = (args.root_cause or title).strip()
                store.create_hypothesis(
                    hypothesis_id=hyp_id,
                    run_id=run_id,
                    slice_id=f"OMP-{hyp_id}",
                    plugin_slug=proj,
                    plugin_version=ver_str,
                    track=inv_cls,
                    severity_tier=args.severity,
                    priority_score=90.0 if args.severity == "CRITICAL" else 78.0,
                    title=title,
                    violated_invariant=inv_cls,
                    root_cause_summary=root_cause,
                    entrypoint=resolved_ep,
                    call_chain=resolved_chain,
                    verification_spec=raw_spec,
                    analyst_call_id=c_rec.call_id,
                    analyst_model=orch_model,
                )
                sk_call = store.record_llm_call(
                    LLMCallRecord(
                        call_id=f"call_sk_{uuid.uuid4().hex[:12]}",
                        run_id=run_id,
                        slice_id=f"OMP-{hyp_id}",
                        hypothesis_id=hyp_id,
                        agent_role="skeptic",
                        model_selector=args.skeptic_model,
                        gateway=args.skeptic_model.split("/", 1)[0] if "/" in args.skeptic_model else "omp",
                        prompt_sha256=spec_sha,
                        response_sha256=res.manifest_sha256,
                        input_tokens=0,
                        output_tokens=0,
                        total_tokens=0,
                        latency_ms=0,
                        cached=False,
                        decision="APPROVE_FOR_ORACLE",
                    )
                )
                store.record_skeptic_review(
                    hyp_id,
                    skeptic_call_id=sk_call.call_id,
                    skeptic_model=args.skeptic_model,
                    decision="APPROVE_FOR_ORACLE",
                    reasons=[args.skeptic_notes],
                )
                store.mark_verifying(hyp_id)
                try:
                    promoted = store.promote_confirmed(
                        hyp_id,
                        res,
                        active_installs=t_installs,
                        is_closed=t_closed,
                        holiday_slowdown=sf_cfg.is_holiday_slowdown(),
                    )
                except InvariantViolationError as exc:
                    store.finish_run(run_id, status="COMPLETED")
                    print(
                        json.dumps(
                            {
                                "promoted": False,
                                "hypothesis_id": hyp_id,
                                "status": STATUS_OUT_OF_SCOPE,
                                "report_emitted": False,
                                "error": str(exc),
                            },
                            indent=2,
                            ensure_ascii=False,
                        )
                    )
                    return 1
                store.finish_run(run_id, status="COMPLETED")

                cvss_est = derive_cvss31_for_finding(promoted)
                wf_idx = WordfenceAdvisoryIndex(_default_wf_db(cfg))
                nov = PostFreezeNoveltyAssessor(wordfence_index=wf_idx).assess(
                    promoted,
                    severity_rating=cvss_est.rating,
                    active_installs=t_installs,
                )
                if nov.public_disclosure_status == "PUBLIC_ADVISORY_EXISTS":
                    store.mark_post_freeze_duplicate(hyp_id, nov.related_advisories)
                    print(
                        json.dumps(
                            {
                                "promoted": False,
                                "hypothesis_id": hyp_id,
                                "status": "KNOWN_WORDFENCE_DUPLICATE",
                                "report_emitted": False,
                                "post_freeze_novelty": nov.to_dict(),
                            },
                            indent=2,
                            ensure_ascii=False,
                        )
                    )
                    return 1

                dos = WordfenceDossierGenerator().write_dossier(
                    promoted,
                    store.reports_dir,
                    active_installs=t_installs,
                    is_closed=t_closed,
                    holiday_slowdown=sf_cfg.is_holiday_slowdown(),
                )

                print(
                    json.dumps(
                        {
                            "promoted": True,
                            "hypothesis_id": hyp_id,
                            "status": promoted["status"],
                            "report_emitted": True,
                            "dossier": dos.to_dict(),
                            "post_freeze_novelty": nov.to_dict(),
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0

        if args.domain == "report":
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
            gen = WordfenceDossierGenerator()

            if args.report_cmd == "generate":
                proj = (args.project or sf_cfg.active_project).strip()
                if not proj:
                    raise SwampFenceError("Belum ada project aktif. Gunakan `sf report generate <project_slug>`.")
                store = EngagementStore.for_project(cfg.repo_root, proj)
                tmeta = load_target_meta(store.engagement_dir)
                t_installs = int(tmeta["active_installs"]) if tmeta.get("active_installs") is not None else None
                t_closed = bool(tmeta.get("is_closed"))
                hyps = (
                    store.list_hypotheses()
                    if args.include_drafts
                    else store.list_hypotheses(status=STATUS_CONFIRMED)
                )
                written = [
                    gen.write_dossier(
                        h,
                        store.reports_dir,
                        active_installs=t_installs,
                        is_closed=t_closed,
                    ).to_dict()
                    for h in hyps
                ]
                print(
                    json.dumps(
                        {
                            "project": proj,
                            "reports_dir": str(store.reports_dir),
                            "count": len(written),
                            "dossiers": written,
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0

            if args.report_cmd == "show":
                proj = (args.project or sf_cfg.active_project).strip()
                if not proj:
                    raise SwampFenceError("Belum ada project aktif. Tambahkan `--project <project_slug>`.")
                store = EngagementStore.for_project(cfg.repo_root, proj)
                tmeta = load_target_meta(store.engagement_dir)
                t_installs = int(tmeta["active_installs"]) if tmeta.get("active_installs") is not None else None
                t_closed = bool(tmeta.get("is_closed"))
                try:
                    hyp = store.get_hypothesis(args.hypothesis_id)
                except KeyError as exc:
                    raise SwampFenceError(str(exc)) from exc
                art = gen.write_dossier(
                    hyp,
                    store.reports_dir,
                    active_installs=t_installs,
                    is_closed=t_closed,
                )
                print(Path(art.markdown_path).read_text(encoding="utf-8"))
                return 0

        if args.domain == "eval":
            manifest = CorpusManifest.from_file(Path(args.manifest))
            if args.eval_cmd == "stats":
                print(json.dumps(manifest.stats(split=args.split), indent=2, ensure_ascii=False))
                return 0

            if args.eval_cmd == "run":
                sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
                if any(v != "static_only" for v in args.variants) and not sf_cfg.roles.get("analyst"):
                    sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=True)
                orchestrator = SwampFenceOrchestrator(lab_config=cfg, sf_config=sf_cfg, lab_manager=lab)
                evaluator = AblationEvaluator(orchestrator)
                out_dir = Path(args.out)
                if not out_dir.is_absolute():
                    out_dir = cfg.repo_root / out_dir
                selected_variants = tuple(args.variants)
                if args.compare_raw_agent and "raw_agent_direct" not in selected_variants:
                    selected_variants = (*selected_variants, "raw_agent_direct")
                eval_res = evaluator.evaluate_manifest(
                    manifest,
                    out_dir=out_dir,
                    split=args.split,
                    variants=selected_variants,
                    repeats=args.repeats,
                    verify_in_lab=not args.no_verify_lab,
                    agent_timeout_sec=args.agent_timeout,
                )
                print(json.dumps(eval_res, indent=2, ensure_ascii=False))
                return 0

        if args.domain == "pkg":
            if args.pkg_cmd == "detect":
                rep = WordPressEcosystemDetector().detect(Path(args.source))
                print(json.dumps(rep.to_dict(), indent=2, ensure_ascii=False))
                return 0

            if args.pkg_cmd == "build":
                src = Path(args.source).resolve()
                adapter = select_adapter_for_target(src)
                pkg_doc, eff_accesses = adapter.build_pkg(src, target_id=args.target_id)
                out_dir = Path(args.out_dir)
                if not out_dir.is_absolute():
                    out_dir = cfg.repo_root / out_dir
                out_dir.mkdir(parents=True, exist_ok=True)

                pkg_db_path = out_dir / "pkg.sqlite3"
                pkg_store = PKGGraphStore(pkg_db_path)
                pkg_store.save_document(pkg_doc, eff_accesses)

                scope_manifest = ScopeIntelligence.build_for_target(
                    src,
                    target_id=pkg_doc.target_id,
                    detected_stacks=pkg_doc.detected_stacks,
                    primary_adapter=pkg_doc.adapter_name,
                    authorized_ports=[cfg.wp_port],
                )
                scope_path = scope_manifest.save(out_dir / "scope_manifest.json")

                print(
                    json.dumps(
                        {
                            "ok": True,
                            "pkg_id": pkg_doc.pkg_id,
                            "target_id": pkg_doc.target_id,
                            "adapter": pkg_doc.adapter_name,
                            "provenance_hash": pkg_doc.provenance_hash,
                            "pkg_db_path": str(pkg_db_path),
                            "scope_manifest_path": str(scope_path),
                            "symbol_count": len(pkg_doc.symbols),
                            "state_entity_count": len(pkg_doc.state_entities),
                            "edge_count": len(pkg_doc.edges),
                            "cross_component_flows": len(pkg_store.get_cross_component_flows()),
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0

            if args.pkg_cmd == "retrieve":
                pkg_store = PKGGraphStore(Path(args.pkg_db))
                retriever = AdaptiveContextRetriever(pkg_store, blind_mode=True)
                bundle = retriever.retrieve_context(
                    focal_symbols=list(args.symbols),
                    entity_id=args.entity_id,
                    token_budget=args.token_budget,
                )
                print(json.dumps(bundle.to_dict(), indent=2, ensure_ascii=False))
                return 0

            if args.pkg_cmd == "query":
                import sqlite3 as _sq

                target_arg = str(args.project_or_db or "").strip()
                cand_db = Path(target_arg)
                if not cand_db.is_file():
                    eng_store = EngagementStore.for_project(cfg.repo_root, target_arg)
                    cand_db = eng_store.slices_dir / "pkg.sqlite3"
                    chains_file = eng_store.slices_dir / "multi_chains.json"
                else:
                    chains_file = cand_db.parent / "multi_chains.json"
                if args.chains:
                    if not chains_file.is_file():
                        raise SwampFenceError(f"multi_chains.json tidak ditemukan di {chains_file}")
                    cdata = json.loads(chains_file.read_text(encoding="utf-8"))
                    print(json.dumps({"total_chains": cdata.get("total_chains", 0), "chains": (cdata.get("chains") or [])[: max(1, int(args.limit))]}, indent=2, ensure_ascii=False))
                    return 0
                if not cand_db.is_file():
                    raise SwampFenceError(f"pkg.sqlite3 tidak ditemukan di {cand_db}")
                conn = _sq.connect(str(cand_db))
                conn.row_factory = _sq.Row
                try:
                    out: dict[str, Any] = {"pkg_db": str(cand_db)}
                    lim = max(1, int(args.limit))
                    if args.symbol:
                        pat = f"%{args.symbol}%"
                        syms = [dict(r) for r in conn.execute("SELECT symbol_id, file, line_start, is_entrypoint, entrypoint_route, default_auth, guards_json, calls_json FROM pkg_symbols WHERE symbol_id LIKE ? LIMIT ?", (pat, lim)).fetchall()]
                        callers = [dict(r) for r in conn.execute("SELECT src, dst, relation, file, line FROM pkg_edges WHERE dst LIKE ? LIMIT ?", (pat, lim)).fetchall()]
                        out["symbols"] = syms
                        out["incoming_edges"] = callers
                    if args.entity:
                        pat = f"%{args.entity}%"
                        ents = [dict(r) for r in conn.execute("SELECT * FROM pkg_state_entities WHERE entity_id LIKE ? OR identifier LIKE ? LIMIT ?", (pat, pat, lim)).fetchall()]
                        eff = [dict(r) for r in conn.execute("SELECT root_symbol_id, entity_id, operations_json, chain_json, guard_cats_json FROM pkg_effective_accesses WHERE entity_id LIKE ? LIMIT ?", (pat, lim)).fetchall()]
                        out["entities"] = ents
                        out["effective_accesses"] = eff
                    if args.sink:
                        pat = f"%{args.sink}%"
                        hits = [dict(r) for r in conn.execute("SELECT symbol_id, file, line_start, is_entrypoint, entrypoint_route, default_auth FROM pkg_symbols WHERE code LIKE ? LIMIT ?", (pat, lim)).fetchall()]
                        out["sink_hits"] = hits
                    if not (args.symbol or args.entity or args.sink):
                        out["counts"] = {
                            "symbols": conn.execute("SELECT COUNT(*) FROM pkg_symbols").fetchone()[0],
                            "entrypoints": conn.execute("SELECT COUNT(*) FROM pkg_symbols WHERE is_entrypoint=1").fetchone()[0],
                            "state_entities": conn.execute("SELECT COUNT(*) FROM pkg_state_entities").fetchone()[0],
                            "edges": conn.execute("SELECT COUNT(*) FROM pkg_edges").fetchone()[0],
                            "effective_accesses": conn.execute("SELECT COUNT(*) FROM pkg_effective_accesses").fetchone()[0],
                        }
                    print(json.dumps(out, indent=2, ensure_ascii=False))
                finally:
                    conn.close()
                return 0

        if args.domain == "invariants":
            if args.inv_cmd == "discover":
                pkg_store = PKGGraphStore(Path(args.pkg_db))
                engine = SecurityInvariantDiscoveryEngine(
                    pkg_store,
                    min_peer_support_ratio=args.min_peer_ratio,
                )
                invs = engine.discover_all()
                if args.only_deviations:
                    invs = [i for i in invs if i.deviating_symbols]
                print(
                    json.dumps(
                        {
                            "total_invariants": len(invs),
                            "with_deviations": sum(1 for i in invs if i.deviating_symbols),
                            "invariants": [i.to_dict() for i in invs],
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0

    except SwampFenceError as exc:
        print(json.dumps({"ok": False, "error_type": type(exc).__name__, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
