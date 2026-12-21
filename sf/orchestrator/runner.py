"""Bounded multi-agent orchestrator driving Intake -> AST Slicer -> @analyst -> @skeptic -> Lab Oracle -> Hard State Gate."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
import uuid
from typing import Any

from ..adapters.detector import WordPressEcosystemDetector
from ..adapters.wordpress_php import WordPressPhpAdapter
from ..errors import InvariantViolationError, LabError, SwampFenceError
from ..intake.patch_diff import PatchDiffAnalyzer, PatchDiffReport
from ..intake.wordfence import KnownAdvisory, WordfenceAdvisoryIndex
from ..intake.wp_org import WordPressOrgClient, detect_plugin_version_from_source, load_target_meta, save_target_meta
from ..invariants.engine import SecurityInvariantDiscoveryEngine
from ..lab.config import LabConfig
from ..lab.manager import DockerLabManager
from ..novelty.assessor import PostFreezeNoveltyAssessor
from ..oracle.evaluator import (
    INVARIANT_TO_CWES,
    DeterministicOracle,
    OracleResult,
    VerificationSpec,
)
from ..pkg.graph_store import PKGGraphStore
from ..report.dossier import WordfenceDossierGenerator
from ..scope.intelligence import ScopeIntelligence
from ..store.ledger import (
    STATUS_CONFIRMED,
    STATUS_DUPLICATE_SKIPPED,
    STATUS_ERROR,
    STATUS_INCONSISTENT,
    STATUS_OUT_OF_SCOPE,
    STATUS_PENDING,
    STATUS_SAFE_OR_BLOCKED,
    STATUS_SKEPTIC_REJECTED,
    STATUS_SPEC_INVALID,
    EngagementStore,
    LLMCallRecord,
)
from ..wp_slicer.models import CompactSlice, SliceReport, SymbolLookupStore
from ..wp_slicer.runner import PhpAstRunner, SlicerExecutionError
from .config import SwampFenceConfig, TokenBudgetPolicy
from .deep_research import DeepResearchConfig, DeepResearchEngine
from .omp_bridge import LLMResponse, LLMTransport, OMPHeadlessBridge
from .prompts import (
    ANALYST_SYSTEM_PROMPT,
    DEFAULT_LAB_FIXTURES,
    SKEPTIC_SYSTEM_PROMPT,
    SpecValidationError,
    build_analyst_user_prompt,
    build_skeptic_user_prompt,
    parse_analyst_decision,
    parse_skeptic_decision,
)

_INVARIANT_TO_CWES = INVARIANT_TO_CWES


def _match_deterministic_duplicate(
    slice_obj: CompactSlice,
    violated_invariant: str,
    version_advisories: list[KnownAdvisory],
) -> list[dict[str, Any]]:
    """Flag deterministic duplicate ONLY when an existing advisory affects this version, CWE family, and action/file."""
    if not version_advisories:
        return []

    target_cwes = _INVARIANT_TO_CWES.get(violated_invariant, set())
    action_tok = str(slice_obj.entrypoint.get("action_name") or "").strip().lower()
    reg_file = Path(str(slice_obj.entrypoint.get("registered_file") or "")).name.lower()

    matched: list[dict[str, Any]] = []
    for adv in version_advisories:
        title_low = adv.title.lower()
        cwe_match = (adv.cwe_id in target_cwes) if (adv.cwe_id and target_cwes) else False
        component_mentioned = (
            (len(action_tok) >= 4 and action_tok in title_low)
            or (len(reg_file) >= 6 and reg_file in title_low)
        )
        if cwe_match and component_mentioned:
            matched.append(
                {
                    "advisory_id": adv.advisory_id,
                    "cve": adv.cve,
                    "title": adv.title,
                }
            )
    return matched


@dataclass(frozen=True)
class PipelineRunResult:
    """Structured execution summary returned by `SwampFenceOrchestrator.run_target()`."""

    run_id: str
    project_slug: str
    plugin_slug: str
    plugin_version: str
    run_status: str
    confirmed_findings: list[dict[str, Any]]
    dossiers: list[dict[str, Any]]
    post_freeze_novelty: list[dict[str, Any]] = ()  # type: ignore[assignment]
    summary: dict[str, Any] = None  # type: ignore[assignment]

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "project_slug": self.project_slug,
            "plugin_slug": self.plugin_slug,
            "plugin_version": self.plugin_version,
            "run_status": self.run_status,
            "confirmed_count": len(self.confirmed_findings),
            "confirmed_findings": self.confirmed_findings,
            "post_freeze_novelty": list(self.post_freeze_novelty),
            "dossiers": self.dossiers,
            "summary": self.summary or {},
        }


@dataclass(frozen=True)
class CampaignRunResult:
    """Autonomous multi-plugin Wordfence Bug Bounty campaign execution summary."""

    campaign_status: str  # NOVEL_BUG_CONFIRMED | CAMPAIGN_BUDGET_REACHED | EXHAUSTED_CANDIDATES_NO_HIT | INCOMPLETE_TARGETS_PENDING | LAB_NOT_READY
    plugins_audited: int
    total_tokens_spent: int
    winning_plugin_slug: str | None
    winning_plugin_version: str | None
    novel_confirmed_findings: list[dict[str, Any]]
    winning_dossiers: list[dict[str, Any]]
    plugin_runs: list[dict[str, Any]]
    campaign_id: str = ""
    state_path: str = ""
    incomplete_targets: list[dict[str, Any]] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_status": self.campaign_status,
            "plugins_audited": self.plugins_audited,
            "total_tokens_spent": self.total_tokens_spent,
            "winning_plugin_slug": self.winning_plugin_slug,
            "winning_plugin_version": self.winning_plugin_version,
            "novel_confirmed_count": len(self.novel_confirmed_findings),
            "novel_confirmed_findings": list(self.novel_confirmed_findings),
            "winning_dossiers": list(self.winning_dossiers),
            "plugin_runs": list(self.plugin_runs),
            "campaign_id": self.campaign_id,
            "state_path": self.state_path,
            "incomplete_targets": list(self.incomplete_targets or []),
        }


class SwampFenceOrchestrator:
    """Autonomous priority-queue pipeline connecting deterministic AST slicing, bounded agents, and Docker oracle."""

    def __init__(
        self,
        *,
        lab_config: LabConfig | None = None,
        sf_config: SwampFenceConfig | None = None,
        transport: LLMTransport | None = None,
        oracle: DeterministicOracle | None = None,
        lab_manager: DockerLabManager | None = None,
        wp_org_client: WordPressOrgClient | None = None,
    ) -> None:
        self.lab_config = lab_config or LabConfig()
        self.sf_config = sf_config or SwampFenceConfig.load_or_bootstrap(
            self.lab_config.repo_root,
            auto_discover=False,
        )
        self.lab = lab_manager or DockerLabManager(self.lab_config)
        self.oracle = oracle or DeterministicOracle(self.lab)
        self.wp_org = wp_org_client or WordPressOrgClient()
        # Never put the independent `skeptic` model into the analyst fallback pool:
        # it breaks role separation and can be 10x+ slower on multi-tool loops.
        fallback_pool = tuple(
            dict.fromkeys(
                m.strip()
                for m in (
                    self.sf_config.roles.get("orchestrator", ""),
                    self.sf_config.roles.get("verifier", ""),
                )
                if m and m.strip()
                and m.strip() != self.sf_config.roles.get("skeptic", "").strip()
            )
        )
        self.transport = transport or OMPHeadlessBridge(
            self.lab_config.repo_root / "cache" / "llm_cache",
            fallback_models=fallback_pool,
            transient_retries=3,
        )
        self._last_wporg_meta: dict[str, Any] = {}

    def _resolve_target_artifacts(
        self,
        target: str | Path,
        *,
        plugin_slug_override: str | None = None,
        plugin_version_override: str | None = None,
        enable_patch_diff: bool = True,
    ) -> tuple[str, str, Path, Path | None]:
        """Resolve either a local path/.zip or a WordPress.org slug into `(slug, version, primary_path, prev_path)`."""
        candidate_path = Path(str(target))
        if candidate_path.exists():
            resolved = candidate_path.resolve()
            raw_slug = re.sub(r"\.[0-9].*$", "", resolved.stem).lower() if resolved.is_file() else resolved.name.lower()
            clean_local = re.sub(r"[^a-z0-9_-]", "-", raw_slug).strip("-") or "target-plugin"
            slug = plugin_slug_override or clean_local
            version = plugin_version_override or "local"
            return slug, version, resolved, None

        # Treat as WordPress.org plugin slug
        meta = self.wp_org.fetch_plugin_info(str(target))
        self._last_wporg_meta = {
            "plugin_slug": meta.slug,
            "plugin_version": meta.version,
            "active_installs": meta.active_installs,
        }
        dl_dir = self.lab_config.repo_root / "cache" / "downloads"
        primary_zip, _ = self.wp_org.download_plugin_zip(
            meta.slug,
            version=meta.version,
            dest_dir=dl_dir,
            download_url=meta.download_link or None,
        )

        prev_zip: Path | None = None
        if enable_patch_diff:
            prev_ver = meta.previous_release_version()
            if prev_ver:
                try:
                    prev_zip, _ = self.wp_org.download_plugin_zip(meta.slug, version=prev_ver, dest_dir=dl_dir)
                except SwampFenceError:
                    prev_zip = None

        return (
            plugin_slug_override or meta.slug,
            plugin_version_override or meta.version,
            primary_zip,
            prev_zip,
        )

    def _record_turn(
        self,
        store: EngagementStore,
        *,
        run_id: str,
        slice_id: str,
        hypothesis_id: str | None,
        resp: LLMResponse,
        decision: str,
    ) -> LLMCallRecord:
        rec = LLMCallRecord(
            call_id=resp.call_id,
            run_id=run_id,
            slice_id=slice_id,
            hypothesis_id=hypothesis_id,
            agent_role=resp.role,
            model_selector=resp.model,
            gateway=resp.gateway,
            prompt_sha256=resp.prompt_sha256,
            response_sha256=resp.response_sha256,
            input_tokens=resp.input_tokens,
            output_tokens=resp.output_tokens,
            total_tokens=resp.total_tokens,
            latency_ms=resp.latency_ms,
            cached=resp.cached,
            decision=decision,
            error=resp.error,
            reasoning_text=resp.thinking_text,
            tool_trace_json=json.dumps(list(resp.tool_calls), ensure_ascii=False),
            session_path=resp.session_path,
        )
        return store.record_llm_call(rec)

    def run_target(
        self,
        target: str | Path,
        *,
        project_slug: str | None = None,
        plugin_slug: str | None = None,
        plugin_version: str | None = None,
        mode: str = "bounty_hunt",
        verify_in_lab: bool = True,
        enable_skeptic: bool = True,
        enable_patch_diff: bool = True,
        blind_discovery_mode: bool = True,
        use_llm_cache: bool = True,
        resume_run_id: str | None = None,
        precomputed_slices: tuple[SliceReport, SymbolLookupStore] | None = None,
        depth: str = "auto",
        min_duration_minutes: int | None = None,
        max_duration_minutes: int | None = None,
        live_stream: bool = True,
    ) -> PipelineRunResult:
        """Execute the full Swamp Fence hunting & deterministic proof loop."""
        analyst_model = self.sf_config.roles.get("analyst", "").strip()
        if not analyst_model:
            raise SwampFenceError(
                "Model untuk role `analyst` belum dikonfigurasi. Jalankan `sf roles` atau `/sf-pick` di OMP."
            )

        skeptic_active = bool(enable_skeptic and self.sf_config.require_independent_skeptic)
        skeptic_model = self.sf_config.roles.get("skeptic", "").strip() or analyst_model

        if precomputed_slices is not None:
            slice_report, symbol_store = precomputed_slices
            resolved_slug = plugin_slug or slice_report.plugin_slug
            resolved_ver = plugin_version or "precomputed"
            primary_source: Path | None = Path(str(target)).resolve() if Path(str(target)).exists() else None
            prev_source: Path | None = None
        else:
            resolved_slug, resolved_ver, primary_source, prev_source = self._resolve_target_artifacts(
                target,
                plugin_slug_override=plugin_slug,
                plugin_version_override=plugin_version,
                enable_patch_diff=enable_patch_diff,
            )

        proj = project_slug or resolved_slug
        store = EngagementStore.for_project(self.lab_config.repo_root, proj)
        if resolved_ver == "local" and primary_source is not None and Path(primary_source).is_dir():
            det_v = detect_plugin_version_from_source(Path(primary_source))
            if det_v:
                resolved_ver = det_v
        if self._last_wporg_meta.get("plugin_slug") == resolved_slug:
            save_target_meta(
                store.engagement_dir,
                plugin_slug=resolved_slug,
                plugin_version=resolved_ver,
                active_installs=self._last_wporg_meta.get("active_installs"),
                is_closed=False,
            )

        software_type = "plugin"
        if primary_source is not None:
            stack_rep = WordPressEcosystemDetector().assert_wordfence_target(primary_source)
            software_type = "theme" if stack_rep.target_kind == "wordpress_theme" else "plugin"

        # Retain Wordfence SQLite database on disk, but NEVER feed into Blind Discovery!
        wf_db = self.lab_config.repo_root / "cache" / "wordfence_index.sqlite3"
        wf_index = WordfenceAdvisoryIndex(wf_db)
        known_version_advisories = (
            []
            if blind_discovery_mode
            else wf_index.lookup_plugin(
                resolved_slug,
                version=None if resolved_ver in ("local", "precomputed") else resolved_ver,
                software_type=software_type,
            )
        )

        # Provision plugin/theme into Docker lab & load real fixture IDs if runtime verification is enabled
        lab_fixtures = dict(DEFAULT_LAB_FIXTURES)
        if verify_in_lab:
            if primary_source is not None:
                self.lab.install_plugin(primary_source, slug=resolved_slug, activate=True, snapshot_as_active=True)
            actors_meta = self.lab_config.load_actors()
            if isinstance(actors_meta.get("fixtures"), dict):
                lab_fixtures.update(actors_meta["fixtures"])

        raw_depth = (depth or "auto").strip().lower()
        if precomputed_slices is not None or resume_run_id is not None:
            effective_depth = "quick"
            depth_reason = "precomputed_slices_or_resume"
        elif raw_depth in ("quick", "slicer", "fast"):
            effective_depth = "quick"
            depth_reason = "requested_quick"
        elif raw_depth in ("deep", "deep_2h", "2h", "marathon"):
            effective_depth = "deep_2h" if raw_depth in ("deep_2h", "2h", "marathon") else "deep"
            depth_reason = "requested_deep"
        else:
            is_real_omp = isinstance(self.transport, OMPHeadlessBridge)
            cfg_depth = getattr(self.sf_config.budget, "research_depth", "deep")
            if is_real_omp and verify_in_lab and primary_source is not None and hasattr(self.transport, "ask_agentic"):
                effective_depth = cfg_depth
                depth_reason = "auto_omp_bridge_with_lab"
            else:
                effective_depth = "quick"
                missing = []
                if not is_real_omp:
                    missing.append("real_omp_transport")
                if not verify_in_lab:
                    missing.append("verify_in_lab")
                if primary_source is None:
                    missing.append("primary_source")
                if not hasattr(self.transport, "ask_agentic"):
                    missing.append("transport.ask_agentic")
                depth_reason = f"auto_downgraded_to_slice_only_missing={','.join(missing) or 'unknown'}"
                if live_stream:
                    print(
                        f"[depth] auto depth downgraded to slice-only analysis ({depth_reason}). "
                        "Run with --depth deep and the Docker lab up for tool-using zero-day research.",
                        file=sys.stderr,
                    )

        if effective_depth != "quick" and primary_source is not None and hasattr(self.transport, "ask_agentic"):
            pol = (
                TokenBudgetPolicy.for_depth(effective_depth)
                if effective_depth == "deep_2h"
                else self.sf_config.budget
            )
            min_dur = int(min_duration_minutes) if min_duration_minutes is not None else int(pol.min_duration_minutes)
            # Bound each LLM turn so a slow model cannot consume the whole audit
            # budget in one round.  The deep engine applies the final deadline
            # again immediately before each call.  A small floor keeps short
            # smoke audits useful while avoiding the old 150-second minimum
            # that made a one-minute run impossible.
            if max_duration_minutes is not None and int(max_duration_minutes) > 0:
                turn_timeout_sec = min(420, max(30, (int(max_duration_minutes) * 60) // 3))
            else:
                turn_timeout_sec = 420
            deep_cfg = DeepResearchConfig(
                research_depth=effective_depth,
                max_tokens_per_run=max(pol.max_tokens_per_run, 2_500_000),
                max_llm_calls_per_run=max(pol.max_llm_calls_per_run, 200),
                min_duration_minutes=max(0, min_dur),
                max_duration_minutes=(
                    int(max_duration_minutes)
                    if max_duration_minutes is not None
                    else max(max(1, min_dur + 30), int(pol.max_duration_minutes))
                ),
                max_rounds=max(int(pol.max_investigation_rounds), 50 if effective_depth == "deep" else 80),
                turn_timeout_sec=turn_timeout_sec,
                min_code_coverage_ratio=(
                    0.95 if effective_depth == "deep_2h" else float(getattr(pol, "min_code_coverage_ratio", 0.85))
                ),
                live_stream=live_stream,
            )
            engine = DeepResearchEngine(
                transport=self.transport,  # type: ignore[arg-type]
                oracle=self.oracle,
                wp_root_repo=self.lab_config.repo_root,
                analyst_model=analyst_model,
                skeptic_model=skeptic_model,
                require_independent_skeptic=skeptic_active,
                wf_db_path=wf_db,
                config=deep_cfg,
            )
            deep_out = engine.investigate(
                primary_source=primary_source,
                resolved_slug=resolved_slug,
                resolved_ver=resolved_ver,
                store=store,
                mode=mode,
                verify_in_lab=verify_in_lab,
                enable_skeptic=skeptic_active,
                enable_patch_diff=enable_patch_diff,
                blind_discovery_mode=blind_discovery_mode,
                prev_source=prev_source,
                ast_slicer=PhpAstRunner(self.lab_config),
                lab_fixtures=lab_fixtures,
            )
            return PipelineRunResult(
                run_id=str(deep_out["run_id"]),
                project_slug=str(deep_out["project_slug"]),
                plugin_slug=str(deep_out["plugin_slug"]),
                plugin_version=str(deep_out["plugin_version"]),
                run_status=str(deep_out["run_status"]),
                confirmed_findings=list(deep_out["confirmed_findings"]),
                dossiers=list(deep_out["dossiers"]),
                post_freeze_novelty=list(deep_out["post_freeze_novelty"]),
                summary=dict(deep_out["summary"]),
            )

        # Execute v2 WordPress PKG + Security Invariant Discovery + PHP AST Slicer (0 LLM tokens, strictly blind)
        if precomputed_slices is None:
            assert primary_source is not None
            store.slices_dir.mkdir(parents=True, exist_ok=True)

            wp_adapter = WordPressPhpAdapter()
            pkg_doc, eff_accesses = wp_adapter.build_pkg(primary_source, target_id=resolved_slug)
            pkg_store = PKGGraphStore(store.slices_dir / "pkg.sqlite3")
            pkg_store.save_document(pkg_doc, eff_accesses)
            ScopeIntelligence.build_for_target(
                primary_source,
                target_id=pkg_doc.target_id,
                detected_stacks=pkg_doc.detected_stacks,
                primary_adapter=pkg_doc.adapter_name,
                authorized_ports=[self.lab_config.wp_port],
            ).save(store.slices_dir / "scope_manifest.json")

            discovered_invs = SecurityInvariantDiscoveryEngine(pkg_store).discover_all()
            inv_slices = WordPressPhpAdapter.synthesize_invariant_slices(
                pkg_store,
                discovered_invs,
                plugin_slug=resolved_slug,
            )
            pkg_symbols_map: dict[str, dict[str, Any]] = {
                sid: {
                    "file": sym.file,
                    "start_line": sym.line_start,
                    "end_line": sym.line_end,
                    "guards": [g.to_dict() for g in sym.guards],
                    "sinks": [a.to_dict() for a in sym.state_accesses],
                    "code": sym.code,
                }
                for sid, sym in pkg_doc.symbols.items()
            }

            slicer = PhpAstRunner(self.lab_config)
            try:
                ast_report, saved_meta = slicer.slice_plugin(
                    primary_source,
                    slug=resolved_slug,
                    out_dir=store.slices_dir,
                    patch_base_source=None if blind_discovery_mode else prev_source,
                    known_advisories=None if blind_discovery_mode else known_version_advisories,
                )
                assert saved_meta is not None
                ast_sym_map = SymbolLookupStore.from_file(Path(saved_meta["symbol_index_path"]))._symbols
                merged_sym_map = {**pkg_symbols_map, **ast_sym_map}
                symbol_store = SymbolLookupStore(merged_sym_map)

                # Deduplicate identical (hook_or_route, callback) slices between PKG Invariants & AST Slicer
                dedup_map: dict[tuple[str, str], CompactSlice] = {}
                for sl in inv_slices:
                    ep_key = (
                        str(sl.entrypoint.get("hook_or_route") or ""),
                        str(sl.entrypoint.get("callback") or ""),
                    )
                    dedup_map[ep_key] = sl
                for sl in ast_report.slices:
                    ep_key = (
                        str(sl.entrypoint.get("hook_or_route") or ""),
                        str(sl.entrypoint.get("callback") or ""),
                    )
                    if ep_key not in dedup_map:
                        dedup_map[ep_key] = sl
                    else:
                        existing = dedup_map[ep_key]
                        merged_flags = list(existing.static_risk_flags)
                        for f in sl.static_risk_flags:
                            if f not in merged_flags:
                                merged_flags.append(f)
                        merged_sinks = list(existing.reachable_sinks) + [
                            snk for snk in sl.reachable_sinks if snk not in existing.reachable_sinks
                        ]
                        merged_sources = list(existing.reachable_sources) + [
                            src for src in sl.reachable_sources if src not in existing.reachable_sources
                        ]
                        seen_block_syms = {str(b.get("symbol") or "") for b in existing.code_blocks}
                        merged_blocks = list(existing.code_blocks)
                        merged_lines = existing.total_code_lines
                        for blk in sl.code_blocks:
                            bsym = str(blk.get("symbol") or "")
                            if bsym and bsym not in seen_block_syms:
                                seen_block_syms.add(bsym)
                                merged_blocks.append(blk)
                                merged_lines += len(str(blk.get("code") or "").splitlines())
                        merged_exp = list(existing.expandable_callees) + [
                            cal for cal in sl.expandable_callees
                            if cal not in existing.expandable_callees and cal not in seen_block_syms
                        ]
                        merged_ep = dict(existing.entrypoint)
                        if not merged_ep.get("permission_callback") and sl.entrypoint.get("permission_callback"):
                            merged_ep["permission_callback"] = sl.entrypoint.get("permission_callback")
                        high_impact = ("code_exec", "deserialization", "sqli", "file_ops")
                        best_track = sl.track if (sl.track in high_impact and existing.track not in high_impact) else existing.track
                        dedup_map[ep_key] = CompactSlice(
                            slice_id=existing.slice_id,
                            plugin_slug=existing.plugin_slug,
                            track=best_track,
                            severity_tier=existing.severity_tier,
                            priority_score=max(existing.priority_score, sl.priority_score),
                            entrypoint=merged_ep,
                            call_chain=sl.call_chain if len(sl.call_chain) > len(existing.call_chain) else existing.call_chain,
                            reachable_sinks=merged_sinks,
                            reachable_sources=merged_sources,
                            effective_guards=existing.effective_guards,
                            static_risk_flags=merged_flags,
                            code_blocks=merged_blocks,
                            total_code_lines=merged_lines,
                            expandable_callees=merged_exp,
                            prior_patch_context=sl.prior_patch_context or existing.prior_patch_context,
                            known_advisory_overlap=sl.known_advisory_overlap or existing.known_advisory_overlap,
                        )

                merged_slices = sorted(
                    dedup_map.values(),
                    key=lambda s: (-s.priority_score, s.slice_id),
                )
                slice_report = SliceReport(
                    plugin_slug=ast_report.plugin_slug,
                    php_files_scanned=ast_report.php_files_scanned,
                    php_files_parsed=ast_report.php_files_parsed,
                    parse_error_count=ast_report.parse_error_count,
                    total_symbols=max(ast_report.total_symbols, len(pkg_doc.symbols)),
                    total_entrypoints_found=max(
                        ast_report.total_entrypoints_found,
                        sum(1 for sym in pkg_doc.symbols.values() if sym.is_entrypoint),
                    ),
                    safe_pruned_count=ast_report.safe_pruned_count,
                    no_sink_or_input_pruned_count=ast_report.no_sink_or_input_pruned_count,
                    candidate_slice_count=len(merged_slices),
                    static_reduction_pct=ast_report.static_reduction_pct,
                    pruned_entrypoints=ast_report.pruned_entrypoints,
                    slices=merged_slices,
                )
                slice_report.save(store.slices_dir, merged_sym_map)
            except (LabError, SlicerExecutionError):
                if verify_in_lab:
                    raise
                ep_total = sum(1 for sym in pkg_doc.symbols.values() if sym.is_entrypoint)
                safe_cnt = max(0, ep_total - len(inv_slices))
                red_pct = round((safe_cnt / ep_total) * 100.0, 2) if ep_total > 0 else 0.0
                symbol_store = SymbolLookupStore(pkg_symbols_map)
                slice_report = SliceReport(
                    plugin_slug=resolved_slug,
                    php_files_scanned=stack_rep.php_file_count,
                    php_files_parsed=stack_rep.php_file_count,
                    parse_error_count=0,
                    total_symbols=len(pkg_doc.symbols),
                    total_entrypoints_found=ep_total,
                    safe_pruned_count=safe_cnt,
                    no_sink_or_input_pruned_count=0,
                    candidate_slice_count=len(inv_slices),
                    static_reduction_pct=red_pct,
                    pruned_entrypoints=[],
                    slices=inv_slices,
                )
                slice_report.save(store.slices_dir, pkg_symbols_map)

        distinct_models = len({m for m in (analyst_model, skeptic_model) if m})
        if resume_run_id:
            run_id = resume_run_id
            already_done = store.get_processed_slices(run_id)
        else:
            run_id = store.start_run(
                plugin_slug=resolved_slug,
                plugin_version=resolved_ver,
                mode=mode,
                require_independent_skeptic=skeptic_active,
                distinct_models_configured=distinct_models,
                config_snapshot={
                    **self.sf_config.to_dict(),
                    "resolved_depth": effective_depth,
                    "resolved_depth_reason": depth_reason,
                },
            )
            already_done = set()

        store.update_run_slice_metrics(
            run_id,
            entrypoints_total=slice_report.total_entrypoints_found,
            slices_candidate=slice_report.candidate_slice_count,
            static_reduction_pct=slice_report.static_reduction_pct,
        )

        budget = self.sf_config.budget
        eligible_slices = [
            s for s in slice_report.slices
            if s.priority_score >= budget.min_slice_priority_score
        ][: budget.max_slices_per_plugin]

        tokens_spent = int(store.summary(run_id).get("budget_usage", {}).get("tokens_used") or 0)
        calls_spent = int(store.summary(run_id).get("budget_usage", {}).get("llm_calls_made") or 0)
        final_run_status = "COMPLETED"

        for idx_num, slice_obj in enumerate(eligible_slices, start=1):
            if slice_obj.slice_id in already_done:
                continue

            if tokens_spent >= budget.max_tokens_per_run or calls_spent >= budget.max_llm_calls_per_run:
                final_run_status = "BUDGET_EXHAUSTED"
                break

            run_tag = run_id.rsplit("_", 1)[-1][:6]
            base_hyp_id = f"H-{idx_num:03d}-{run_tag}-{slice_obj.slice_id.split('-')[-1]}"
            hyp_id = base_hyp_id
            rev = 2
            while store.hypothesis_exists(hyp_id):
                hyp_id = f"{base_hyp_id}-r{rev}"
                rev += 1

            # --- Stage 4A: @analyst Turn 1 ---
            allow_exp = bool(budget.allow_one_hop_symbol_expansion and slice_obj.expandable_callees)
            analyst_prompt_1 = build_analyst_user_prompt(
                slice_obj,
                lab_fixtures=lab_fixtures,
                allow_expansion=allow_exp,
                blind_mode=blind_discovery_mode,
            )
            resp_1 = self.transport.ask_structured(
                role="analyst",
                model=analyst_model,
                system_prompt=ANALYST_SYSTEM_PROMPT,
                user_prompt=analyst_prompt_1,
                use_cache=use_llm_cache,
            )
            if not resp_1.cached:
                tokens_spent += resp_1.total_tokens
                calls_spent += 1

            if resp_1.fatal_gateway_error or resp_1.parsed_json is None:
                self._record_turn(
                    store,
                    run_id=run_id,
                    slice_id=slice_obj.slice_id,
                    hypothesis_id=None,
                    resp=resp_1,
                    decision="LLM_ERROR",
                )
                if resp_1.fatal_gateway_error:
                    final_run_status = "GATEWAY_ERROR_PAUSED"
                    break
                store.mark_slice_processed(run_id, slice_obj.slice_id, "ANALYST_LLM_ERROR")
                continue

            try:
                decision_1 = parse_analyst_decision(
                    resp_1.parsed_json,
                    hypothesis_id=hyp_id,
                    slice_obj=slice_obj,
                    allow_expansion=allow_exp,
                )
            except SpecValidationError as exc:
                call_rec = self._record_turn(
                    store,
                    run_id=run_id,
                    slice_id=slice_obj.slice_id,
                    hypothesis_id=None,
                    resp=resp_1,
                    decision="INVALID_SCHEMA",
                )
                store.create_hypothesis(
                    hypothesis_id=hyp_id,
                    run_id=run_id,
                    slice_id=slice_obj.slice_id,
                    plugin_slug=resolved_slug,
                    plugin_version=resolved_ver,
                    track=slice_obj.track,
                    severity_tier=slice_obj.severity_tier,
                    priority_score=slice_obj.priority_score,
                    title=f"Invalid Analyst Spec ({slice_obj.entrypoint.get('hook_or_route')})",
                    violated_invariant="unauthorized_state_mutation",
                    root_cause_summary=str(exc),
                    entrypoint=slice_obj.entrypoint,
                    call_chain=slice_obj.call_chain,
                    verification_spec=None,
                    analyst_call_id=call_rec.call_id,
                    analyst_model=analyst_model,
                    initial_status=STATUS_SPEC_INVALID,
                )
                store.mark_slice_processed(run_id, slice_obj.slice_id, STATUS_SPEC_INVALID)
                continue

            analyst_final_decision = decision_1
            analyst_final_call = self._record_turn(
                store,
                run_id=run_id,
                slice_id=slice_obj.slice_id,
                hypothesis_id=None,
                resp=resp_1,
                decision=decision_1.decision,
            )
            expanded_helper_doc: dict[str, Any] | None = None

            # --- Optional Bounded 1-Hop Helper Symbol Expansion (O(1), Zero Wild Grep) ---
            if decision_1.decision == "EXPAND_SYMBOL" and decision_1.expand_symbol:
                expanded_helper_doc = symbol_store.expand_symbol(decision_1.expand_symbol)
                analyst_prompt_2 = build_analyst_user_prompt(
                    slice_obj,
                    lab_fixtures=lab_fixtures,
                    expanded_helper=expanded_helper_doc,
                    allow_expansion=False,
                    blind_mode=blind_discovery_mode,
                )
                resp_2 = self.transport.ask_structured(
                    role="analyst_expand",
                    model=analyst_model,
                    system_prompt=ANALYST_SYSTEM_PROMPT,
                    user_prompt=analyst_prompt_2,
                    use_cache=use_llm_cache,
                )
                if not resp_2.cached:
                    tokens_spent += resp_2.total_tokens
                    calls_spent += 1

                if resp_2.fatal_gateway_error or resp_2.parsed_json is None:
                    self._record_turn(
                        store,
                        run_id=run_id,
                        slice_id=slice_obj.slice_id,
                        hypothesis_id=None,
                        resp=resp_2,
                        decision="LLM_ERROR",
                    )
                    if resp_2.fatal_gateway_error:
                        final_run_status = "GATEWAY_ERROR_PAUSED"
                        break
                    store.mark_slice_processed(run_id, slice_obj.slice_id, "ANALYST_EXPAND_ERROR")
                    continue

                try:
                    analyst_final_decision = parse_analyst_decision(
                        resp_2.parsed_json,
                        hypothesis_id=hyp_id,
                        slice_obj=slice_obj,
                        allow_expansion=False,
                    )
                except SpecValidationError as exc:
                    call_2 = self._record_turn(
                        store,
                        run_id=run_id,
                        slice_id=slice_obj.slice_id,
                        hypothesis_id=None,
                        resp=resp_2,
                        decision="INVALID_SCHEMA",
                    )
                    store.create_hypothesis(
                        hypothesis_id=hyp_id,
                        run_id=run_id,
                        slice_id=slice_obj.slice_id,
                        plugin_slug=resolved_slug,
                        plugin_version=resolved_ver,
                        track=slice_obj.track,
                        severity_tier=slice_obj.severity_tier,
                        priority_score=slice_obj.priority_score,
                        title=f"Invalid Expanded Spec ({slice_obj.entrypoint.get('hook_or_route')})",
                        violated_invariant="unauthorized_state_mutation",
                        root_cause_summary=str(exc),
                        entrypoint=slice_obj.entrypoint,
                        call_chain=slice_obj.call_chain,
                        verification_spec=None,
                        analyst_call_id=call_2.call_id,
                        analyst_model=analyst_model,
                        initial_status=STATUS_SPEC_INVALID,
                    )
                    store.mark_slice_processed(run_id, slice_obj.slice_id, STATUS_SPEC_INVALID)
                    continue

                analyst_final_call = self._record_turn(
                    store,
                    run_id=run_id,
                    slice_id=slice_obj.slice_id,
                    hypothesis_id=None,
                    resp=resp_2,
                    decision=analyst_final_decision.decision,
                )

            if analyst_final_decision.decision == "DISMISS_SAFE":
                if live_stream:
                    print(
                        f"[SLICE {idx_num}/{len(eligible_slices)}] {slice_obj.slice_id} "
                        f"({slice_obj.entrypoint.get('hook_or_route')}) -> DISMISS_SAFE",
                        file=sys.stderr,
                        flush=True,
                    )
                store.mark_slice_processed(run_id, slice_obj.slice_id, "DISMISSED_SAFE_BY_ANALYST")
                continue

            if live_stream:
                print(
                    f"[SLICE {idx_num}/{len(eligible_slices)}] {slice_obj.slice_id} -> PROPOSE_HYPOTHESIS: "
                    f"{analyst_final_decision.title}",
                    file=sys.stderr,
                    flush=True,
                )

            assert analyst_final_decision.verification_spec is not None
            assert analyst_final_decision.verification_spec_raw is not None

            # Deterministic Wordfence duplicate check
            dup_matches = _match_deterministic_duplicate(
                slice_obj,
                analyst_final_decision.violated_invariant,
                known_version_advisories,
            )

            store.create_hypothesis(
                hypothesis_id=hyp_id,
                run_id=run_id,
                slice_id=slice_obj.slice_id,
                plugin_slug=resolved_slug,
                plugin_version=resolved_ver,
                track=slice_obj.track,
                severity_tier=analyst_final_decision.severity_tier,
                priority_score=slice_obj.priority_score,
                title=analyst_final_decision.title,
                violated_invariant=analyst_final_decision.violated_invariant,
                root_cause_summary=analyst_final_decision.root_cause_summary,
                entrypoint=slice_obj.entrypoint,
                call_chain=slice_obj.call_chain,
                verification_spec=analyst_final_decision.verification_spec_raw,
                analyst_call_id=analyst_final_call.call_id,
                analyst_model=analyst_model,
                initial_status=STATUS_PENDING,
                is_known_duplicate=bool(dup_matches),
                duplicate_advisories=dup_matches,
            )

            if dup_matches:
                store.mark_slice_processed(run_id, slice_obj.slice_id, STATUS_DUPLICATE_SKIPPED)
                continue

            active_spec: VerificationSpec = analyst_final_decision.verification_spec

            # --- Stage 4B: Independent @skeptic Cross-Model Audit ---
            if skeptic_active:
                skeptic_prompt = build_skeptic_user_prompt(
                    slice_obj,
                    analyst_proposal={
                        "title": analyst_final_decision.title,
                        "severity_tier": analyst_final_decision.severity_tier,
                        "violated_invariant": analyst_final_decision.violated_invariant,
                        "root_cause_summary": analyst_final_decision.root_cause_summary,
                        "verification_spec": analyst_final_decision.verification_spec_raw,
                    },
                    lab_fixtures=lab_fixtures,
                    expanded_helper=expanded_helper_doc,
                    blind_mode=blind_discovery_mode,
                )
                sk_resp = self.transport.ask_structured(
                    role="skeptic",
                    model=skeptic_model,
                    system_prompt=SKEPTIC_SYSTEM_PROMPT,
                    user_prompt=skeptic_prompt,
                    use_cache=use_llm_cache,
                )
                if not sk_resp.cached:
                    tokens_spent += sk_resp.total_tokens
                    calls_spent += 1

                if sk_resp.fatal_gateway_error:
                    self._record_turn(
                        store,
                        run_id=run_id,
                        slice_id=slice_obj.slice_id,
                        hypothesis_id=hyp_id,
                        resp=sk_resp,
                        decision="LLM_ERROR",
                    )
                    final_run_status = "GATEWAY_ERROR_PAUSED"
                    break

                try:
                    sk_dec = parse_skeptic_decision(
                        sk_resp.parsed_json,
                        hypothesis_id=hyp_id,
                        plugin_slug=resolved_slug,
                        violated_invariant=analyst_final_decision.violated_invariant,
                    )
                except SpecValidationError as exc:
                    sk_call = self._record_turn(
                        store,
                        run_id=run_id,
                        slice_id=slice_obj.slice_id,
                        hypothesis_id=hyp_id,
                        resp=sk_resp,
                        decision="SKEPTIC_PARSE_ERROR",
                    )
                    store.record_skeptic_review(
                        hyp_id,
                        skeptic_call_id=sk_call.call_id,
                        skeptic_model=skeptic_model,
                        decision="REJECT_FALSE_POSITIVE",
                        reasons=[f"Skeptic gagal memvalidasi JSON: {exc}"],
                    )
                    store.mark_slice_processed(run_id, slice_obj.slice_id, STATUS_SKEPTIC_REJECTED)
                    continue

                sk_call = self._record_turn(
                    store,
                    run_id=run_id,
                    slice_id=slice_obj.slice_id,
                    hypothesis_id=hyp_id,
                    resp=sk_resp,
                    decision=sk_dec.decision,
                )
                store.record_skeptic_review(
                    hyp_id,
                    skeptic_call_id=sk_call.call_id,
                    skeptic_model=skeptic_model,
                    decision=sk_dec.decision,
                    reasons=sk_dec.reasons,
                    refined_verification_spec=sk_dec.refined_spec_raw,
                )

                if sk_dec.decision == "REJECT_DUPLICATE":
                    store.mark_slice_processed(run_id, slice_obj.slice_id, STATUS_DUPLICATE_SKIPPED)
                    continue
                if sk_dec.decision == "REJECT_FALSE_POSITIVE":
                    store.mark_slice_processed(run_id, slice_obj.slice_id, STATUS_SKEPTIC_REJECTED)
                    continue
                if sk_dec.refined_spec is not None:
                    active_spec = sk_dec.refined_spec

            # --- Stage 5: Deterministic Local Docker Lab Oracle & Hard State Gate ---
            if not verify_in_lab:
                store.mark_slice_processed(run_id, slice_obj.slice_id, "PENDING_ORACLE_DRY_RUN")
                continue

            store.mark_verifying(hyp_id)
            try:
                oracle_res: OracleResult = self.oracle.verify(
                    active_spec,
                    evidence_root=store.evidence_dir,
                )
            except (SwampFenceError, ValueError) as exc:
                store.record_non_confirmed_outcome(
                    hyp_id,
                    status=STATUS_ERROR,
                    reason=str(exc),
                )
                store.mark_slice_processed(run_id, slice_obj.slice_id, STATUS_ERROR)
                continue

            if oracle_res.passed:
                tmeta = load_target_meta(store.engagement_dir)
                t_installs = int(tmeta["active_installs"]) if tmeta.get("active_installs") is not None else None
                t_closed = bool(tmeta.get("is_closed"))
                is_holiday = bool(self.sf_config.is_holiday_slowdown())
                try:
                    promoted_doc = store.promote_confirmed(
                        hyp_id,
                        oracle_res,
                        active_installs=t_installs,
                        is_closed=t_closed,
                        holiday_slowdown=is_holiday,
                    )
                except InvariantViolationError:
                    store.mark_slice_processed(run_id, slice_obj.slice_id, STATUS_OUT_OF_SCOPE)
                    continue
                WordfenceDossierGenerator().write_dossier(
                    promoted_doc,
                    store.reports_dir,
                    active_installs=t_installs,
                    is_closed=t_closed,
                    holiday_slowdown=is_holiday,
                )
                store.mark_slice_processed(run_id, slice_obj.slice_id, STATUS_CONFIRMED)
            else:
                fail_status = (
                    STATUS_INCONSISTENT
                    if oracle_res.verdict == "INCONSISTENT_REPLAY"
                    else STATUS_SAFE_OR_BLOCKED
                )
                store.record_non_confirmed_outcome(
                    hyp_id,
                    status=fail_status,
                    oracle_result=oracle_res,
                )
                store.mark_slice_processed(run_id, slice_obj.slice_id, fail_status)

        store.finish_run(run_id, status=final_run_status)
        confirmed = store.list_hypotheses(run_id=run_id, status=STATUS_CONFIRMED)

        # --- Post-Freeze Novelty & Root-Cause Enrichment (Strictly AFTER Evidence Freeze!) ---
        post_patch_report: PatchDiffReport | None = None
        if prev_source is not None and primary_source is not None:
            post_patch_report = PatchDiffAnalyzer().analyze(prev_source, primary_source)

        novelty_assessor = PostFreezeNoveltyAssessor(wordfence_index=wf_index)
        dossier_gen = WordfenceDossierGenerator()
        emitted_dossiers: list[dict[str, Any]] = []
        novelty_records: list[dict[str, Any]] = []
        is_holiday_post = bool(self.sf_config.is_holiday_slowdown())

        for hyp_doc in confirmed:
            dos = dossier_gen.write_dossier(hyp_doc, store.reports_dir, holiday_slowdown=is_holiday_post)
            nov = novelty_assessor.assess(
                hyp_doc,
                severity_rating=dos.cvss.rating,
                patch_diff=post_patch_report,
                sibling_hypotheses=confirmed,
            )
            novelty_records.append(nov.to_dict())
            if nov.public_disclosure_status == "PUBLIC_ADVISORY_EXISTS":
                updated_dup = store.mark_post_freeze_duplicate(
                    str(hyp_doc["hypothesis_id"]),
                    nov.related_advisories,
                )
                dos = dossier_gen.write_dossier(updated_dup, store.reports_dir, holiday_slowdown=is_holiday_post)
            emitted_dossiers.append(dos.to_dict())

        final_confirmed = store.list_hypotheses(run_id=run_id, status=STATUS_CONFIRMED)
        return PipelineRunResult(
            run_id=run_id,
            project_slug=proj,
            plugin_slug=resolved_slug,
            plugin_version=resolved_ver,
            run_status=final_run_status,
            confirmed_findings=final_confirmed,
            dossiers=emitted_dossiers,
            post_freeze_novelty=novelty_records,
            summary=store.summary(run_id),
        )

    def run_campaign(
        self,
        *,
        candidate_targets: list[str | Path] | None = None,
        browse: str = "updated",
        query: str = "",
        min_installs: int = 1000,
        max_installs: int | None = 50_000,
        updated_within_days: int = 180,
        max_plugins: int = 5,
        max_campaign_tokens: int = 500_000,
        stop_on_first_novel_confirmed: bool = True,
        verify_in_lab: bool = True,
        use_llm_cache: bool = True,
        depth: str = "auto",
        min_duration_minutes: int | None = None,
        max_duration_minutes: int | None = None,
        live_stream: bool = True,
        retry_incomplete: int = 1,
        auto_preflight: bool = True,
    ) -> CampaignRunResult:
        """
        Autonomous Wordfence Bug Bounty loop (Step 1 -> Step 6):
        1. Discovers candidate WordPress.org plugins matching bounty tier (or iterates `candidate_targets`).
        2. Installs vanilla plugin `.zip`, hashes all original files, builds PKG + Security Invariants + AST Slices in Blind Mode.
        3. Audits via `@analyst` + independent `@skeptic` + `DeterministicOracle` (`>=2x` clean-reset replays + counterfactual + unmodified-code proof).
        4. Evaluates Post-Freeze Wordfence novelty: skips already-disclosed CVE duplicates, stops as soon as a genuine novel bug is confirmed!
        """
        if candidate_targets is not None:
            targets_queue: list[str | Path] = list(candidate_targets)[: max(1, int(max_plugins))]
        else:
            candidates = self.wp_org.search_candidates(
                browse=browse,
                search=query,
                min_installs=min_installs,
                max_installs=max_installs,
                updated_within_days=updated_within_days,
                limit=max(1, int(max_plugins)),
            )
            targets_queue = [c.slug for c in candidates[: max(1, int(max_plugins))]]

        campaign_id = f"campaign_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:8]}"
        state_dir = self.lab_config.repo_root / "engagements" / "_campaigns"
        state_dir.mkdir(parents=True, exist_ok=True)
        state_path = state_dir / f"{campaign_id}.json"
        campaign_tokens = 0
        plugin_runs: list[dict[str, Any]] = []
        incomplete_targets: list[dict[str, Any]] = []
        winning_slug: str | None = None
        winning_ver: str | None = None
        novel_hits: list[dict[str, Any]] = []
        winning_dossiers: list[dict[str, Any]] = []
        campaign_status = "EXHAUSTED_CANDIDATES_NO_HIT"

        if verify_in_lab and auto_preflight and hasattr(self.lab, "ensure_lab_ready"):
            try:
                self.lab.ensure_lab_ready()  # type: ignore[attr-defined]
            except SwampFenceError as exc:
                campaign_status = "LAB_NOT_READY"
                payload = {
                    "campaign_id": campaign_id,
                    "campaign_status": campaign_status,
                    "error": str(exc),
                    "plugins_audited": 0,
                    "plugin_runs": [],
                }
                state_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
                return CampaignRunResult(
                    campaign_status=campaign_status,
                    plugins_audited=0,
                    total_tokens_spent=0,
                    winning_plugin_slug=None,
                    winning_plugin_version=None,
                    novel_confirmed_findings=[],
                    winning_dossiers=[],
                    plugin_runs=[],
                    campaign_id=campaign_id,
                    state_path=str(state_path),
                    incomplete_targets=[],
                )

        def persist_state() -> None:
            state_path.write_text(
                json.dumps(
                    {
                        "campaign_id": campaign_id,
                        "campaign_status": campaign_status,
                        "plugins_audited": len(plugin_runs),
                        "total_tokens_spent": campaign_tokens,
                        "winning_plugin_slug": winning_slug,
                        "winning_plugin_version": winning_ver,
                        "plugin_runs": plugin_runs,
                        "incomplete_targets": incomplete_targets,
                        "submission_ready": [
                            d for d in winning_dossiers if d.get("report_status") == "READY_FOR_HUMAN_REVIEW"
                        ],
                        "next_action": (
                            "review_submission_dossiers"
                            if any(d.get("report_status") == "READY_FOR_HUMAN_REVIEW" for d in winning_dossiers)
                            else ("rerun_incomplete_targets" if incomplete_targets else "continue_queue")
                        ),
                    },
                    indent=2,
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

        persist_state()

        for target_item in targets_queue:
            if campaign_tokens >= max_campaign_tokens:
                campaign_status = "CAMPAIGN_BUDGET_REACHED"
                break

            attempts: list[PipelineRunResult] = []
            try:
                for attempt_no in range(max(0, int(retry_incomplete)) + 1):
                    run_res = self.run_target(
                        target_item,
                        mode="bounty_hunt",
                        verify_in_lab=verify_in_lab,
                        enable_skeptic=True,
                        enable_patch_diff=True,
                        blind_discovery_mode=True,
                        # A retry must not replay a stale malformed model response.
                        use_llm_cache=use_llm_cache if attempt_no == 0 else False,
                        depth=depth,
                        min_duration_minutes=min_duration_minutes,
                        max_duration_minutes=max_duration_minutes,
                        live_stream=live_stream,
                    )
                    attempts.append(run_res)
                    if not str(run_res.run_status).startswith("INCOMPLETE"):
                        break
                    if live_stream:
                        print(
                            f"[AUTOPILOT] {target_item}: incomplete attempt {attempt_no + 1}, "
                            f"retrying cleanly ({retry_incomplete - attempt_no} retries left)",
                            file=sys.stderr,
                        )
                run_res = attempts[-1]
            except SwampFenceError as exc:
                plugin_runs.append(
                    {
                        "plugin_slug": str(target_item),
                        "plugin_version": "error",
                        "run_id": "",
                        "run_status": "TARGET_ERROR",
                        "tokens_used": 0,
                        "confirmed_total": 0,
                        "novel_confirmed_count": 0,
                        "outcome": "RUN_ERROR",
                        "error": str(exc),
                    }
                )
                persist_state()
                continue

            if str(run_res.run_status).startswith("INCOMPLETE"):
                incomplete = {
                    "plugin_slug": run_res.plugin_slug,
                    "plugin_version": run_res.plugin_version,
                    "run_id": run_res.run_id,
                    "run_status": run_res.run_status,
                    "attempts": len(attempts),
                    "diagnostics": (run_res.summary or {}).get("diagnostics") or {},
                }
                incomplete_targets.append(incomplete)
                plugin_runs.append({
                    "plugin_slug": run_res.plugin_slug,
                    "plugin_version": run_res.plugin_version,
                    "run_id": run_res.run_id,
                    "run_status": run_res.run_status,
                    "tokens_used": int((run_res.summary or {}).get("budget_usage", {}).get("tokens_used") or 0),
                    "confirmed_total": 0,
                    "novel_confirmed_count": 0,
                    "outcome": "INCOMPLETE_RETRY_EXHAUSTED",
                    "attempts": len(attempts),
                })
                campaign_tokens += int((run_res.summary or {}).get("budget_usage", {}).get("tokens_used") or 0)
                campaign_status = "INCOMPLETE_TARGETS_PENDING"
                persist_state()
                continue

            run_tokens = int((run_res.summary or {}).get("budget_usage", {}).get("tokens_used") or 0)
            campaign_tokens += run_tokens

            nov_by_hyp = {
                str(n.get("hypothesis_id")): n for n in run_res.post_freeze_novelty
            }
            dos_by_hyp = {
                str(d.get("hypothesis_id")): d for d in run_res.dossiers
            }

            eligible_this_plugin: list[dict[str, Any]] = []
            eligible_dossiers_this_plugin: list[dict[str, Any]] = []
            had_known_duplicate = any(
                (n.get("orthogonal_statuses") or {}).get("public_disclosure_status") == "PUBLIC_ADVISORY_EXISTS"
                for n in run_res.post_freeze_novelty
            )

            for hyp in run_res.confirmed_findings:
                hid = str(hyp.get("hypothesis_id") or "")
                nov = nov_by_hyp.get(hid, {})
                nov_statuses = nov.get("orthogonal_statuses") or {}
                pub_status = str(
                    nov_statuses.get("public_disclosure_status")
                    or nov.get("public_disclosure_status")
                    or ""
                )
                oracle_blk = hyp.get("oracle") or {}
                oracle_detail = oracle_blk.get("detail") or {}
                integrity_blk = oracle_blk.get("plugin_integrity") or oracle_detail.get("plugin_integrity") or {}

                # Enforce cryptographic unmodified-plugin proof whenever verified in Docker lab
                if verify_in_lab:
                    if not integrity_blk or not integrity_blk.get("plugin_unmodified_verified", False):
                        continue

                if pub_status == "PUBLIC_ADVISORY_EXISTS":
                    had_known_duplicate = True
                    continue

                enriched = {**hyp, "post_freeze_novelty": nov}
                eligible_this_plugin.append(enriched)
                if hid in dos_by_hyp:
                    eligible_dossiers_this_plugin.append(dos_by_hyp[hid])

            outcome_tag = (
                "NOVEL_CONFIRMED"
                if eligible_this_plugin
                else ("KNOWN_DUPLICATE_SKIPPED" if had_known_duplicate else "NO_CONFIRMED_BUG")
            )
            plugin_runs.append(
                {
                    "plugin_slug": run_res.plugin_slug,
                    "plugin_version": run_res.plugin_version,
                    "run_id": run_res.run_id,
                    "run_status": run_res.run_status,
                    "tokens_used": run_tokens,
                    "confirmed_total": len(run_res.confirmed_findings) + (1 if had_known_duplicate and not run_res.confirmed_findings else 0),
                    "novel_confirmed_count": len(eligible_this_plugin),
                    "outcome": outcome_tag,
                }
            )
            persist_state()

            if eligible_this_plugin:
                novel_hits.extend(eligible_this_plugin)
                winning_dossiers.extend(eligible_dossiers_this_plugin)
                if winning_slug is None:
                    winning_slug = run_res.plugin_slug
                    winning_ver = run_res.plugin_version
                # Point active cockpit target to the winning project so /sf-status & /sf-report inspect it immediately
                self.sf_config.active_project = run_res.project_slug
                self.sf_config.active_target_source = str(target_item)
                self.sf_config.save(self.lab_config.repo_root)
                campaign_status = "NOVEL_BUG_CONFIRMED"
                if stop_on_first_novel_confirmed:
                    break

            if run_res.run_status == "GATEWAY_ERROR_PAUSED":
                campaign_status = "GATEWAY_ERROR_PAUSED"
                break

        if campaign_status == "EXHAUSTED_CANDIDATES_NO_HIT" and incomplete_targets:
            campaign_status = "INCOMPLETE_TARGETS_PENDING"
        persist_state()
        return CampaignRunResult(
            campaign_status=campaign_status,
            plugins_audited=len(plugin_runs),
            total_tokens_spent=campaign_tokens,
            winning_plugin_slug=winning_slug,
            winning_plugin_version=winning_ver,
            novel_confirmed_findings=novel_hits,
            winning_dossiers=winning_dossiers,
            plugin_runs=plugin_runs,
            campaign_id=campaign_id,
            state_path=str(state_path),
            incomplete_targets=incomplete_targets,
        )
