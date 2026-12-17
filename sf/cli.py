"""Swamp Fence CLI (`sf`) — Unified Control Plane (Lab, Intake, AST Slicer, Oracle, & OMP Orchestrator)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .adapters.base import select_adapter_for_target
from .adapters.detector import WordPressEcosystemDetector
from .errors import LabError, SwampFenceError
from .eval.ablation import ABLATION_VARIANTS, AblationEvaluator
from .eval.corpus import CorpusManifest
from .intake.patch_diff import PatchDiffAnalyzer
from .intake.wordfence import WordfenceAdvisoryIndex
from .intake.wp_org import WordPressOrgClient
from .invariants.engine import SecurityInvariantDiscoveryEngine
from .lab.config import LabConfig
from .lab.manager import DockerLabManager
from .oracle.evaluator import DeterministicOracle, VerificationSpec
from .orchestrator.config import ROLES, SwampFenceConfig
from .orchestrator.discovery import OMPDiscoveryError, discover_omp_models, locate_omp_binary
from .orchestrator.launcher import launch_omp_cockpit
from .orchestrator.runner import SwampFenceOrchestrator
from .pkg.graph_store import PKGGraphStore
from .pkg.retriever import AdaptiveContextRetriever
from .report.dossier import WordfenceDossierGenerator
from .scope.intelligence import ScopeIntelligence
from .store.ledger import STATUS_CONFIRMED, EngagementStore
from .wp_slicer.models import SymbolLookupStore
from .wp_slicer.runner import PhpAstRunner


def _default_wf_db(cfg: LabConfig) -> Path:
    return cfg.repo_root / "cache" / "wordfence_index.sqlite3"


def _preflight_campaign(
    cfg: LabConfig,
    lab: DockerLabManager,
    sf_cfg: SwampFenceConfig,
    *,
    verify_in_lab: bool,
) -> SwampFenceConfig:
    """Self-provision roles, Wordfence index, and Docker lab so OMP-triggered hunts need zero manual setup."""
    if not any(v.strip() for v in sf_cfg.roles.values()) or not sf_cfg.roles.get("analyst", "").strip():
        try:
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=True)
        except SwampFenceError as exc:
            raise SwampFenceError(
                f"Gagal memilih model OMP otomatis: {exc}. "
                "Pastikan `omp` terpasang & punya provider aktif, atau jalankan `sf roles --bootstrap`."
            ) from exc
    if not sf_cfg.roles.get("analyst", "").strip():
        raise SwampFenceError(
            "Model untuk role `analyst` belum dikonfigurasi. Jalankan `sf roles --bootstrap` atau `/sf-pick`."
        )

    wf_idx = WordfenceAdvisoryIndex(_default_wf_db(cfg))
    if int(wf_idx.stats().get("total_rows") or 0) == 0:
        try:
            wf_idx.sync_from_wordfence_api()
        except SwampFenceError as exc:
            print(
                json.dumps({"preflight_warning": f"Wordfence index sync dilewati: {exc}"}),
                file=sys.stderr,
            )

    if verify_in_lab:
        doc = lab.doctor()
        if not doc.get("docker_cli_available"):
            raise LabError("Docker CLI tidak ditemukan. Pasang Docker Desktop terlebih dahulu.")
        if not doc.get("docker_daemon_running"):
            raise LabError("Docker daemon belum berjalan. Nyalakan Docker Desktop lalu jalankan ulang.")
        if not doc.get("compose_config_valid"):
            raise LabError("Konfigurasi lab/docker-compose.yml tidak valid.")
        if not (
            doc.get("env_initialized")
            and doc.get("actors_bootstrapped")
            and doc.get("containers_running")
        ):
            print(
                json.dumps({"preflight": "Menyiapkan lab WordPress + MariaDB otomatis (init/bootstrap)..."}),
                file=sys.stderr,
            )
            lab.init_lab(build=True)
            post = lab.doctor()
            if not post.get("containers_running"):
                raise LabError("Lab gagal berjalan setelah inisialisasi otomatis.")
    return sf_cfg


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sf",
        description="Swamp Fence — OMP-Orchestrated White-Box WordPress Vulnerability Research Framework",
    )
    sub = parser.add_subparsers(dest="domain", required=True)

    # Top-level cockpit & orchestration commands
    sub.add_parser("doctor", help="Unified readiness check: Docker Lab + Wordfence Index + OMP Roles")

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
    run_p.add_argument("--resume", default=None, help="Resume an interrupted run_id from SQLite checkpoint")

    hunt_p = sub.add_parser(
        "hunt",
        help="Autonomous Wordfence Bug Bounty loop (Step 1 WP.org Search -> PKG/Invariants -> Blind Agents -> Unmodified Docker Proof)",
    )
    hunt_p.add_argument("target", nargs="?", default="", help="Optional single WordPress.org slug or local plugin .zip/dir")
    hunt_p.add_argument("--active", action="store_true", help="Hunt the currently configured active target (`sf target`)")
    hunt_p.add_argument("--browse", default="updated", choices=["updated", "popular", "new"])
    hunt_p.add_argument("--query", default="", help="Optional WordPress.org keyword filter")
    hunt_p.add_argument("--min-installs", type=int, default=1000, help="Minimum active installs (Wordfence bounty tier)")
    hunt_p.add_argument("--max-installs", type=int, default=50000, help="Maximum active installs (0 = unlimited)")
    hunt_p.add_argument("--updated-within-days", type=int, default=180)
    hunt_p.add_argument("--max-plugins", type=int, default=5, help="Max candidate plugins to audit in one campaign")
    hunt_p.add_argument("--max-tokens", type=int, default=500000, help="Hard campaign LLM token ceiling")
    hunt_p.add_argument("--continue-after-hit", action="store_true", help="Continue auditing remaining candidates after 1st novel confirmed bug")
    hunt_p.add_argument("--no-verify-lab", action="store_true", help="Dry-run without live Docker container execution")
    hunt_p.add_argument("--no-cache", action="store_true", help="Disable local LLM response cache")

    st_p = sub.add_parser("status", help="Show live engagement telemetry, token usage, and CONFIRMED_FINDING list")
    st_p.add_argument("project", nargs="?", default="", help="Project slug (defaults to active project)")
    st_p.add_argument("--run-id", default=None, help="Specific run_id")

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
    srch_p.add_argument("--min-installs", type=int, default=1000)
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

    ver_p = orc_sub.add_parser("verify", help="Verify a declarative JSON VerificationSpec against the local lab")
    ver_p.add_argument("spec_file", help="Path to VerificationSpec JSON file")
    ver_p.add_argument(
        "--evidence-dir",
        default="engagements/default/evidence",
        help="Output directory for SHA-256 verification artifacts",
    )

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
    evr_p.add_argument("--variants", nargs="+", default=list(ABLATION_VARIANTS), choices=list(ABLATION_VARIANTS))
    evr_p.add_argument("--no-verify-lab", action="store_true", help="Dry-run without live Docker container execution")
    evr_p.add_argument("--out", default="reports/eval", help="Output directory for JSON/CSV/Markdown tables")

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

    # 8. `sf invariants ...` (v2 Pattern-Free Security Invariant Discovery)
    inv_p = sub.add_parser("invariants", help="v2 Pattern-Free Security Invariant Discovery Engine")
    inv_sub = inv_p.add_subparsers(dest="inv_cmd", required=True)

    invd_p = inv_sub.add_parser("discover", help="Infer DOCUMENTED, PEER_INFERRED, & Cross-Component invariants from PKG")
    invd_p.add_argument("pkg_db", help="Path to pkg.sqlite3")
    invd_p.add_argument("--min-peer-ratio", type=float, default=0.60)
    invd_p.add_argument("--only-deviations", action="store_true", help="Return only invariants having deviating symbols")

    return parser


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

        if args.domain == "doctor":
            wf_idx = WordfenceAdvisoryIndex(_default_wf_db(cfg))
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
            omp_bin = ""
            try:
                omp_bin = locate_omp_binary()
            except OMPDiscoveryError:
                omp_bin = ""

            analyst_sel = sf_cfg.roles.get("analyst", "")
            skeptic_sel = sf_cfg.roles.get("skeptic", "")
            doc_out: dict[str, Any] = {
                "lab": lab.doctor(),
                "wordfence_index": wf_idx.stats(),
                "omp": {
                    "omp_binary_found": bool(omp_bin),
                    "omp_binary_path": omp_bin,
                    "extension_exists": (cfg.repo_root / "omp_ext" / "swamp_fence.ts").is_file(),
                    "active_project": sf_cfg.active_project,
                    "active_target": sf_cfg.active_target_source,
                    "roles": sf_cfg.roles,
                    "independent_skeptic_configured": bool(
                        analyst_sel and skeptic_sel and analyst_sel != skeptic_sel
                    ),
                    "budget": sf_cfg.budget.to_dict(),
                },
            }
            print(json.dumps(doc_out, indent=2, ensure_ascii=False))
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
                src_str = args.source.strip()
                p_cand = Path(src_str)
                if p_cand.exists():
                    proj_slug = args.project or p_cand.resolve().stem.split(".")[0].lower()
                    sf_cfg.active_target_source = str(p_cand.resolve())
                    sf_cfg.active_project = proj_slug
                    sf_cfg.save(cfg.repo_root)
                    wf_hits = WordfenceAdvisoryIndex(_default_wf_db(cfg)).lookup_plugin(proj_slug)
                    out_tgt: dict[str, Any] = {
                        "ok": True,
                        "target_type": "local_path",
                        "active_project": proj_slug,
                        "active_target_source": sf_cfg.active_target_source,
                        "known_wordfence_advisories": len(wf_hits),
                    }
                else:
                    meta = WordPressOrgClient().fetch_plugin_info(src_str)
                    proj_slug = args.project or meta.slug
                    sf_cfg.active_target_source = meta.slug
                    sf_cfg.active_project = proj_slug
                    sf_cfg.save(cfg.repo_root)
                    wf_hits = WordfenceAdvisoryIndex(_default_wf_db(cfg)).lookup_plugin(
                        meta.slug, version=meta.version
                    )
                    out_tgt = {
                        "ok": True,
                        "target_type": "wordpress_org_slug",
                        "active_project": proj_slug,
                        "plugin": meta.to_dict(),
                        "known_advisories_affecting_current": [a.to_dict() for a in wf_hits],
                    }
                EngagementStore.for_project(cfg.repo_root, proj_slug)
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

        if args.domain == "run":
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)

            chosen_target = (args.target or sf_cfg.active_target_source).strip()
            if not chosen_target:
                raise SwampFenceError(
                    "Target plugin belum dipilih. Gunakan `sf target <slug_or_path>` atau `sf run <slug_or_path>`."
                )

            sf_cfg = _preflight_campaign(cfg, lab, sf_cfg, verify_in_lab=not args.no_verify_lab)
            orchestrator = SwampFenceOrchestrator(lab_config=cfg, sf_config=sf_cfg, lab_manager=lab)
            use_skeptic = (not args.no_skeptic) and (args.mode != "ablation_single")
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
            )
            print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
            return 0

        if args.domain == "hunt":
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)

            explicit_target = args.target.strip()
            if not explicit_target and args.active:
                explicit_target = sf_cfg.active_target_source.strip()
                if not explicit_target:
                    raise SwampFenceError("Belum ada target aktif. Pilih dulu dengan `sf target <slug_or_path>`.")

            sf_cfg = _preflight_campaign(cfg, lab, sf_cfg, verify_in_lab=not args.no_verify_lab)
            orchestrator = SwampFenceOrchestrator(lab_config=cfg, sf_config=sf_cfg, lab_manager=lab)

            max_inst = None if (args.max_installs is not None and int(args.max_installs) <= 0) else args.max_installs
            camp = orchestrator.run_campaign(
                candidate_targets=[explicit_target] if explicit_target else None,
                browse=args.browse,
                query=args.query,
                min_installs=args.min_installs,
                max_installs=max_inst,
                updated_within_days=args.updated_within_days,
                max_plugins=1 if explicit_target else args.max_plugins,
                max_campaign_tokens=args.max_tokens,
                stop_on_first_novel_confirmed=not args.continue_after_hit,
                verify_in_lab=not args.no_verify_lab,
                use_llm_cache=not args.no_cache,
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
                    per_page=args.limit,
                )
                out = {
                    "count": len(items[: args.limit]),
                    "candidates": [m.to_dict() for m in items[: args.limit]],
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
                    out = wf_idx.sync_from_wordfence_api(force=args.force)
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
                spec_path = Path(args.spec_file).resolve()
                raw_spec = json.loads(spec_path.read_text(encoding="utf-8"))
                spec = VerificationSpec.from_dict(raw_spec)
                oracle = DeterministicOracle(lab)
                result = oracle.verify(spec, evidence_root=Path(args.evidence_dir))
                print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
                return 0 if result.passed else 1

        if args.domain == "report":
            sf_cfg = SwampFenceConfig.load_or_bootstrap(cfg.repo_root, auto_discover=False)
            gen = WordfenceDossierGenerator()

            if args.report_cmd == "generate":
                proj = (args.project or sf_cfg.active_project).strip()
                if not proj:
                    raise SwampFenceError("Belum ada project aktif. Gunakan `sf report generate <project_slug>`.")
                store = EngagementStore.for_project(cfg.repo_root, proj)
                hyps = (
                    store.list_hypotheses()
                    if args.include_drafts
                    else store.list_hypotheses(status=STATUS_CONFIRMED)
                )
                written = [gen.write_dossier(h, store.reports_dir).to_dict() for h in hyps]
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
                try:
                    hyp = store.get_hypothesis(args.hypothesis_id)
                except KeyError as exc:
                    raise SwampFenceError(str(exc)) from exc
                art = gen.write_dossier(hyp, store.reports_dir)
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
                eval_res = evaluator.evaluate_manifest(
                    manifest,
                    out_dir=out_dir,
                    split=args.split,
                    variants=tuple(args.variants),
                    repeats=args.repeats,
                    verify_in_lab=not args.no_verify_lab,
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
