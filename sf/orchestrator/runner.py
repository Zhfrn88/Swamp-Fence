"""Bounded multi-agent orchestrator driving Intake -> AST Slicer -> @analyst -> @skeptic -> Lab Oracle -> Hard State Gate."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import time
from typing import Any

from ..adapters.detector import WordPressEcosystemDetector
from ..adapters.wordpress_php import WordPressPhpAdapter
from ..errors import LabError, SwampFenceError
from ..intake.patch_diff import PatchDiffAnalyzer, PatchDiffReport
from ..intake.wordfence import KnownAdvisory, WordfenceAdvisoryIndex
from ..intake.wp_org import WordPressOrgClient
from ..invariants.engine import SecurityInvariantDiscoveryEngine
from ..lab.config import LabConfig
from ..lab.manager import DockerLabManager
from ..novelty.assessor import (
    INVARIANT_TO_CWES,
    PostFreezeNoveltyAssessor,
    advisory_matches_entrypoint,
)
from ..oracle.evaluator import DeterministicOracle, OracleResult, VerificationSpec
from ..pkg.graph_store import PKGGraphStore
from ..report.dossier import WordfenceDossierGenerator
from ..scope.intelligence import ScopeIntelligence
from ..store.ledger import (
    STATUS_CONFIRMED,
    STATUS_DUPLICATE_SKIPPED,
    STATUS_ERROR,
    STATUS_INCONSISTENT,
    STATUS_PENDING,
    STATUS_SAFE_OR_BLOCKED,
    STATUS_SKEPTIC_REJECTED,
    STATUS_SPEC_INVALID,
    EngagementStore,
    LLMCallRecord,
)
from ..wp_slicer.models import CompactSlice, SliceReport, SymbolLookupStore
from ..wp_slicer.runner import PhpAstRunner, SlicerExecutionError
from .autospec import build_deterministic_fallback_spec
from .config import SwampFenceConfig
from .omp_bridge import LLMResponse, LLMTransport, OMPHeadlessBridge
from .prompts import (
    ANALYST_SYSTEM_PROMPT,
    DEFAULT_LAB_FIXTURES,
    SKEPTIC_SYSTEM_PROMPT,
    SpecValidationError,
    build_analyst_user_prompt,
    build_schema_repair_user_prompt,
    build_skeptic_user_prompt,
    build_spec_repair_user_prompt,
    parse_analyst_decision,
    parse_skeptic_decision,
)

_INVARIANT_TO_CWES: dict[str, set[int]] = INVARIANT_TO_CWES


def _match_deterministic_duplicate(
    slice_obj: CompactSlice,
    violated_invariant: str,
    version_advisories: list[KnownAdvisory],
) -> list[dict[str, Any]]:
    """Flag deterministic duplicate ONLY when an existing advisory affects this version, CWE family, and endpoint."""
    if not version_advisories:
        return []

    matched: list[dict[str, Any]] = []
    for adv in version_advisories:
        if advisory_matches_entrypoint(adv, slice_obj.entrypoint, violated_invariant):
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

    campaign_status: str  # NOVEL_BUG_CONFIRMED | CAMPAIGN_BUDGET_REACHED | EXHAUSTED_CANDIDATES_NO_HIT
    plugins_audited: int
    total_tokens_spent: int
    winning_plugin_slug: str | None
    winning_plugin_version: str | None
    novel_confirmed_findings: list[dict[str, Any]]
    winning_dossiers: list[dict[str, Any]]
    plugin_runs: list[dict[str, Any]]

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
        self.transport = transport or OMPHeadlessBridge(
            self.lab_config.repo_root / "cache" / "llm_cache"
        )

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
                config_snapshot=self.sf_config.to_dict(),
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
        plugin_started = time.monotonic()

        for idx_num, slice_obj in enumerate(eligible_slices, start=1):
            if slice_obj.slice_id in already_done:
                continue

            if budget.max_seconds_per_plugin > 0 and (
                time.monotonic() - plugin_started >= budget.max_seconds_per_plugin
            ):
                final_run_status = "PLUGIN_TIME_BUDGET_REACHED"
                break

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

            schema_exc: SpecValidationError | None = None
            decision_1: Any = None
            try:
                decision_1 = parse_analyst_decision(
                    resp_1.parsed_json,
                    hypothesis_id=hyp_id,
                    slice_obj=slice_obj,
                    allow_expansion=allow_exp,
                )
            except SpecValidationError as exc:
                schema_exc = exc

            schema_call_rec = None
            if decision_1 is None and schema_exc is not None:
                schema_call_rec = self._record_turn(
                    store,
                    run_id=run_id,
                    slice_id=slice_obj.slice_id,
                    hypothesis_id=None,
                    resp=resp_1,
                    decision="INVALID_SCHEMA",
                )
                if tokens_spent < budget.max_tokens_per_run and calls_spent < budget.max_llm_calls_per_run:
                    schema_fix_prompt = build_schema_repair_user_prompt(
                        slice_obj,
                        error_message=str(schema_exc),
                        lab_fixtures=lab_fixtures,
                        blind_mode=blind_discovery_mode,
                    )
                    resp_schema = self.transport.ask_structured(
                        role="analyst_schema_repair",
                        model=analyst_model,
                        system_prompt=ANALYST_SYSTEM_PROMPT,
                        user_prompt=schema_fix_prompt,
                        use_cache=use_llm_cache,
                    )
                    if not resp_schema.cached:
                        tokens_spent += resp_schema.total_tokens
                        calls_spent += 1
                    if resp_schema.fatal_gateway_error:
                        self._record_turn(
                            store,
                            run_id=run_id,
                            slice_id=slice_obj.slice_id,
                            hypothesis_id=None,
                            resp=resp_schema,
                            decision="LLM_ERROR",
                        )
                        final_run_status = "GATEWAY_ERROR_PAUSED"
                        break
                    if resp_schema.parsed_json is not None:
                        try:
                            decision_1 = parse_analyst_decision(
                                resp_schema.parsed_json,
                                hypothesis_id=hyp_id,
                                slice_obj=slice_obj,
                                allow_expansion=allow_exp,
                            )
                            resp_1 = resp_schema
                            schema_exc = None
                        except SpecValidationError as exc2:
                            schema_exc = exc2
                            self._record_turn(
                                store,
                                run_id=run_id,
                                slice_id=slice_obj.slice_id,
                                hypothesis_id=None,
                                resp=resp_schema,
                                decision="INVALID_SCHEMA",
                            )
                if decision_1 is None:
                    assert schema_call_rec is not None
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
                        root_cause_summary=str(schema_exc),
                        entrypoint=slice_obj.entrypoint,
                        call_chain=slice_obj.call_chain,
                        verification_spec=None,
                        analyst_call_id=schema_call_rec.call_id,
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
                fallback_dec = None
                if verify_in_lab:
                    fallback_dec = build_deterministic_fallback_spec(
                        slice_obj,
                        hypothesis_id=hyp_id,
                        lab_fixtures=lab_fixtures,
                    )
                if fallback_dec is None:
                    store.mark_slice_processed(run_id, slice_obj.slice_id, "DISMISSED_SAFE_BY_ANALYST")
                    continue
                analyst_final_decision = fallback_dec
                det_sha = hashlib.sha256(
                    f"{slice_obj.slice_id}|{fallback_dec.violated_invariant}|deterministic_fallback".encode("utf-8")
                ).hexdigest()
                analyst_final_call = store.record_llm_call(
                    LLMCallRecord(
                        call_id=f"{resp_1.call_id}-det",
                        run_id=run_id,
                        slice_id=slice_obj.slice_id,
                        hypothesis_id=None,
                        agent_role="analyst_deterministic_fallback",
                        model_selector=analyst_model,
                        gateway=analyst_model.split("/", 1)[0] if "/" in analyst_model else "default",
                        prompt_sha256=resp_1.prompt_sha256,
                        response_sha256=det_sha,
                        input_tokens=0,
                        output_tokens=0,
                        total_tokens=0,
                        latency_ms=0,
                        cached=True,
                        decision="FALLBACK_DETERMINISTIC_SPEC",
                    )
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
                        entrypoint=slice_obj.entrypoint,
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
                oracle_res: OracleResult | None = self.oracle.verify(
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

            # --- Stage 5B: Bounded Oracle-Feedback Spec Repair (fixes one-shot wrong path/action/params) ---
            max_repairs = max(0, int(getattr(budget, "max_spec_repairs_per_hypothesis", 0)))
            repairs_done = 0
            repair_gateway_down = False
            while (
                oracle_res is not None
                and not oracle_res.passed
                and oracle_res.verdict in ("SAFE_OR_BLOCKED", "BENIGN_INTENDED_BEHAVIOR")
                and repairs_done < max_repairs
                and tokens_spent < budget.max_tokens_per_run
                and calls_spent < budget.max_llm_calls_per_run
            ):
                repairs_done += 1
                prior_doc = store.get_hypothesis(hyp_id)
                repair_prompt = build_spec_repair_user_prompt(
                    slice_obj,
                    prior_spec=prior_doc.get("verification_spec") or {},
                    oracle_feedback=oracle_res.to_dict(),
                    lab_fixtures=lab_fixtures,
                    expanded_helper=expanded_helper_doc,
                    blind_mode=blind_discovery_mode,
                )
                rep_resp = self.transport.ask_structured(
                    role="analyst_repair",
                    model=analyst_model,
                    system_prompt=ANALYST_SYSTEM_PROMPT,
                    user_prompt=repair_prompt,
                    use_cache=use_llm_cache,
                )
                if not rep_resp.cached:
                    tokens_spent += rep_resp.total_tokens
                    calls_spent += 1

                if rep_resp.fatal_gateway_error or rep_resp.parsed_json is None:
                    self._record_turn(
                        store,
                        run_id=run_id,
                        slice_id=slice_obj.slice_id,
                        hypothesis_id=hyp_id,
                        resp=rep_resp,
                        decision="LLM_ERROR",
                    )
                    if rep_resp.fatal_gateway_error:
                        final_run_status = "GATEWAY_ERROR_PAUSED"
                        repair_gateway_down = True
                    break

                try:
                    rep_dec = parse_analyst_decision(
                        rep_resp.parsed_json,
                        hypothesis_id=hyp_id,
                        slice_obj=slice_obj,
                        allow_expansion=False,
                    )
                except SpecValidationError:
                    self._record_turn(
                        store,
                        run_id=run_id,
                        slice_id=slice_obj.slice_id,
                        hypothesis_id=hyp_id,
                        resp=rep_resp,
                        decision="INVALID_SCHEMA",
                    )
                    break

                self._record_turn(
                    store,
                    run_id=run_id,
                    slice_id=slice_obj.slice_id,
                    hypothesis_id=hyp_id,
                    resp=rep_resp,
                    decision=f"SPEC_REPAIR_{rep_dec.decision}",
                )
                if rep_dec.decision != "PROPOSE_HYPOTHESIS" or rep_dec.verification_spec is None:
                    break

                active_spec = rep_dec.verification_spec
                store.update_verification_spec(hyp_id, rep_dec.verification_spec_raw or {})
                store.mark_verifying(hyp_id)
                try:
                    oracle_res = self.oracle.verify(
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
                    oracle_res = None
                    break

            if repair_gateway_down:
                store.record_non_confirmed_outcome(
                    hyp_id,
                    status=STATUS_ERROR,
                    reason="Gateway error while repairing the verification spec.",
                )
                store.mark_slice_processed(run_id, slice_obj.slice_id, STATUS_ERROR)
                break

            if oracle_res is None:
                continue

            if oracle_res.passed:
                try:
                    promoted_doc = store.promote_confirmed(hyp_id, oracle_res)
                except SwampFenceError as exc:
                    store.record_non_confirmed_outcome(
                        hyp_id,
                        status=STATUS_ERROR,
                        reason=str(exc),
                    )
                    store.mark_slice_processed(run_id, slice_obj.slice_id, STATUS_ERROR)
                    continue
                WordfenceDossierGenerator().write_dossier(promoted_doc, store.reports_dir)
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

        for hyp_doc in confirmed:
            dos = dossier_gen.write_dossier(hyp_doc, store.reports_dir)
            nov = novelty_assessor.assess(
                hyp_doc,
                severity_rating=dos.cvss.rating,
                patch_diff=post_patch_report,
            )
            novelty_records.append(nov.to_dict())
            if nov.public_disclosure_status == "PUBLIC_ADVISORY_EXISTS":
                updated_dup = store.mark_post_freeze_duplicate(
                    str(hyp_doc["hypothesis_id"]),
                    nov.related_advisories,
                )
                dos = dossier_gen.write_dossier(updated_dup, store.reports_dir)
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
                per_page=max(25, int(max_plugins) * 4),
            )
            targets_queue = [c.slug for c in candidates[: max(1, int(max_plugins))]]

        campaign_tokens = 0
        plugin_runs: list[dict[str, Any]] = []
        winning_slug: str | None = None
        winning_ver: str | None = None
        novel_hits: list[dict[str, Any]] = []
        winning_dossiers: list[dict[str, Any]] = []
        campaign_status = "EXHAUSTED_CANDIDATES_NO_HIT"
        campaign_started = time.monotonic()
        max_campaign_seconds = float(getattr(self.sf_config.budget, "max_campaign_seconds", 0.0))

        for target_item in targets_queue:
            if max_campaign_seconds > 0 and (
                time.monotonic() - campaign_started >= max_campaign_seconds
            ):
                campaign_status = "CAMPAIGN_TIME_BUDGET_REACHED"
                break
            if campaign_tokens >= max_campaign_tokens:
                campaign_status = "CAMPAIGN_BUDGET_REACHED"
                break

            try:
                run_res = self.run_target(
                    target_item,
                    mode="bounty_hunt",
                    verify_in_lab=verify_in_lab,
                    enable_skeptic=True,
                    enable_patch_diff=True,
                    blind_discovery_mode=True,
                    use_llm_cache=use_llm_cache,
                )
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

        return CampaignRunResult(
            campaign_status=campaign_status,
            plugins_audited=len(plugin_runs),
            total_tokens_spent=campaign_tokens,
            winning_plugin_slug=winning_slug,
            winning_plugin_version=winning_ver,
            novel_confirmed_findings=novel_hits,
            winning_dossiers=winning_dossiers,
            plugin_runs=plugin_runs,
        )
