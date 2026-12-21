"""Deep multi-turn tool-using agentic research engine with iterative Docker lab feedback & live trace journal."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
import time
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol

from ..adapters.wordpress_php import WordPressPhpAdapter
from ..errors import InvariantViolationError, LabError, SwampFenceError
from ..intake.patch_diff import PatchDiffAnalyzer, PatchDiffReport
from ..intake.wordfence import WordfenceAdvisoryIndex
from ..intake.wp_org import load_target_meta, safe_extract_zip
from ..invariants.engine import SecurityInvariantDiscoveryEngine
from ..novelty.assessor import PostFreezeNoveltyAssessor
from ..novelty.blind_guard import BlindLeakageGuard
from ..novelty.chain_synthesizer import synthesize_multi_hop_chains
from ..novelty.lead_factory import derive_attack_leads
from ..novelty.engine import derive_novelty_missions
from ..novelty.scheduler import NoveltyScheduler
from ..novelty.workflow_planner import derive_workflow_plans
from ..novelty.feedback import classify_lab_observation
from ..oracle.evaluator import DeterministicOracle, UNPRIVILEGED_ACTORS, VerificationSpec
from ..pkg.graph_store import PKGGraphStore
from ..report.cvss import derive_cvss31_for_finding
from ..report.dossier import WordfenceDossierGenerator
from ..scope.intelligence import ScopeIntelligence
from ..scope.wordfence_eligibility import WordfenceEligibilityGate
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
from ..wp_slicer.deep_surface import (
    correlate_hook_trust_boundaries,
    extract_js_surface_contracts,
    extract_telemetry_blocking_excerpts,
    rank_files_by_risk,
)
from ..wp_slicer.runner import PhpAstRunner, SlicerExecutionError
from .config import SwampFenceConfig
from .omp_bridge import LLMResponse, OMPHeadlessBridge, _strip_line_range_suffix
from .supervisor import SupervisorControl
from .prompts import (
    DEFAULT_LAB_FIXTURES,
    SKEPTIC_SYSTEM_PROMPT,
    SpecValidationError,
    normalize_verification_spec_dict,
    parse_skeptic_decision,
)

RESEARCH_TRACKS: tuple[tuple[str, str], ...] = (
    (
        "unauth_surface_and_bypass",
        "UNAUTHENTICATED attack surface FIRST: `wp_ajax_nopriv_*`, `admin_post_nopriv_*`, REST `__return_true` / missing `permission_callback`, direct `.php` entrypoints, `init`/`template_redirect`/`parse_request` reading HTTP inputs, authentication/password reset/cookie/token bypasses.",
    ),
    (
        "subscriber_privesc_and_nonce_leaks",
        "SUBSCRIBER/CUSTOMER (`PR:L`) attack surface: `wp_ajax_*`, `wc_ajax_*`, `admin_init`, `is_admin()` trap, `wp_create_nonce` leaked on frontend/profile/shortcodes paired with missing `current_user_can`, filter-weakened auth, IDOR, role/usermeta/critical option injection.",
    ),
    (
        "sqli_file_deser_ssrf",
        "HIGH/CRITICAL SINKS reachable by Unauthenticated or Subscriber (or Contributor/Author ONLY if bypassing boundary): SQL concatenation (`$wpdb->query`/ORDER BY), arbitrary file read/write/delete/upload/zip extraction (`lfi_canary_path`), `maybe_unserialize`/`unserialize`, SSRF (`wp_remote_*`), Open Redirect.",
    ),
    (
        "second_order_and_stored_xss",
        "Second-order stored payloads from Unauthenticated or Subscriber inputs rendered unescaped in Admin UI, templates, previews, emails, CSV exports, or shortcodes/blocks.",
    ),
    (
        "high_impact_csrf_only",
        "Unauthenticated CSRF (`PR:N/UI:R`) ONLY where impact is critical/high (site takeover option update, arbitrary user/admin creation, file upload/delete, SQLi). Strictly IGNORE notice dismissals or cosmetic UI toggles.",
    ),
    (
        "addons_cron_and_logic",
        "Async WP-Cron / ActionScheduler trust boundaries, TOCTOU/race conditions, JSON/array type confusion, and addon hooks strictly reachable from Unauthenticated or Subscriber (NEVER contrived custom admin caps like create_users or Editor settings).",
    ),
    (
        "adversarial_deep_recheck",
        "Re-inspect complex/previously-pruned handlers, unread PHP/JS files, negative controls, alternative HTTP methods, and subtle parameter edge cases.",
    ),
    (
        "async_cron_and_hook_reachability",
        "ASYNC & HOOK-REACHABILITY surface (invisible to request-only scanning): WP-Cron/Action-Scheduler handlers (`wp_schedule_event`, `as_schedule_single_action`), `custom_hook` listeners on 3rd-party/core lifecycle hooks (`save_post`, `personal_options_update`, `authenticate`, `registration_errors`, `woocommerce_*`, `rest_api_init`), and any `do_action`/`apply_filters` emitter whose callback trusts request-agnostic state. Trace WHO can influence the state the async handler later trusts.",
    ),
    (
        "dynamic_dispatch_and_unmodeled_sinks",
        "DYNAMIC INDIRECTION: `$obj->$method()`, `call_user_func`, variable hook/route names, route tables built in variables, filter-injected callbacks, and closures. For each `derived_attack_leads` entry of kind `unmodeled_surface` / `unresolved_callback` / `dynamic_registration` / `dynamic_dispatch`, read the handler in FULL and determine: what attacker-controlled string selects the next hop, and what does the deepest reachable call do with it?",
    ),
    (
        "authorization_model_inversion",
        "AUTHORIZATION-MODEL INVERSION: derive the plugin's own intended trust model and find where reality differs. Ask of every guard: is the capability read through `apply_filters` (overridable)? Is the check on a sibling/admin path only, not the handler? Does `read`/`is_user_logged_in`/`is_admin()` stand in for a real capability? Is a nonce treated as authorization (nonce leak = escalation)? Does a `permission_callback` return true for logged-out callers? Does the handler trust `$_SERVER`/headers/`X-Forwarded-*`? Then state the difference as a falsifiable claim.",
    ),
)

DEEP_INVESTIGATOR_SYSTEM_PROMPT = """You are `@investigator`, an elite Principal WordPress Vulnerability & Zero-Day Researcher conducting a deep, unhurried white-box audit inside an isolated local Docker WordPress lab (`127.0.0.1`) for the **Wordfence Bug Bounty Program**.

YOU HAVE REAL CODE-READING TOOLS (`read`, `grep`, `glob`) INSIDE THE TARGET PLUGIN DIRECTORY (`.`).
Do NOT guess or dismiss functions blindly: READ full files, trace data flow across files, check constructors, filters (`apply_filters` / `do_action`), JS files, templates, addons, and non-hooked PHP handlers.

TURN CONTROL (MANDATORY): Each turn is a bounded research slice. Use at most 8 tool calls, then stop reading and emit the required JSON object. Prefer 3-5 high-value files over exhaustive enumeration. A partial but evidence-cited JSON result is useful because the next round resumes the same session. Never keep calling tools until the transport timeout.

WORDFENCE BUG BOUNTY ELIGIBILITY RULES (RED-LINES):
1. DISCOVERY IS OPEN-ENDED; ONLY *REPORTING* IS FILTERED. Do NOT limit your search to a preset list of
   vulnerability classes. Derive the plugin's own trust model first, then pursue ANY concrete, provable
   security boundary violation you find - including classes nobody listed here. The classes below are the
   ones that survive the Wordfence submission gate, so prefer leads whose *demonstrated impact* lands there:
   - Tier-1 Priority: **`unauthenticated`** (`PR:N`) and **`subscriber`** (`PR:L`), plus high-impact
     Unauthenticated CSRF (`csrf_state_mutation`) to takeover/file/user operations.
   - Mid-Priv Conditional: **`contributor` / `author`** for Privilege Escalation, SQLi, Arbitrary File Op,
     Auth Bypass, or SSRF — plus on `>= 50,000` install targets, genuine Stored XSS and Data Exposure.
   - STRICTLY EXCLUDED FROM SUBMISSION (do not spend effort polishing these): endpoints that genuinely
     require Editor/Shop-Manager/Administrator (`PR:H`) privilege, and cosmetic UI notice toggles.
   - **FULL WORDFENCE SCOPE MODE (when not restricted by Holiday Slow-Down):** Hunt, prove, and submit
     `verification_spec` experiments for **EVERY** real Wordfence-eligible vulnerability class — NOT just
     RCE/file/option bugs! Actively test and confirm: SQL Injection (`sql_structure_anomaly`), SSRF & Open
     Redirect (`open_redirect_or_ssrf`), Stored/Reflected XSS (`unescaped_output_reflection`), Missing
     Authorization / IDOR (`authorization_bypass`), Sensitive Data Exposure (`unauthorized_data_exposure`),
     CSRF (`csrf_state_mutation`), Arbitrary File Upload/Read/Write/Delete (`arbitrary_file_operation`),
     Arbitrary Options Update (`unauthorized_state_mutation`), Auth Bypass & Privilege Escalation
     (`authentication_bypass`), RCE/LFI/Object Injection. (If the runtime explicitly states Holiday Slow-Down
     is active, prioritize the 6 Holiday classes and tag others `DEFERRED_TO_EXPANDED_SCOPE`.)
   - NO NOISE OR COSMETIC BUGS: timestamp/log/history/transient options (`*_timestamp`, `*_log`,
     `*_history`, `_transient_*`) and notice/banner dismissals are not findings.
   - NO VACUOUS ASSERTIONS: register explicit `assertions` for every experiment.
   *Never discard an observation because it does not match a listed class - report it in
   `analysis_summary` and design an experiment for it.*

STRICT SECURITY & ISOLATION RULES:
1. NEVER access files outside `.` (current plugin directory). NEVER look up external advisories or CVE databases.
2. NEVER suggest edits to plugin source code. Original plugin files must remain 100% unmodified.
3. STRICT BENIGN-MARKER LAB POLICY: When proposing `verification_spec`, NEVER use `<script>`, `<?php`, `UNION SELECT`, `SLEEP()`, `DROP TABLE`, `.php` uploads, or external hosts. Use ONLY benign markers:
   - `unauthorized_state_mutation` / `csrf_state_mutation`: mutate `sf_canary_option` or explicit non-noise plugin options/posts/usermeta/custom tables using `"sf_mutated_marker"` AND specify `assertions` explicitly.
   - `authentication_bypass`: trigger auth cookie or user switch as `unauthenticated` / `subscriber`.
   - `authorization_bypass`: `assertions: {"required_capability": "<cap the handler intends to require>"}`. Proves the check is absent or ineffective: fires when the plugin never called `current_user_can(<cap>)` during the request yet returned <400, or when the check ran and was DENIED while the request still proceeded. Use this for missing-authorization / IDOR / privileged-read bugs that leave no DB trace.
   - `unauthorized_data_exposure`: leak `admin_private_post_id` (or private data) -> set `assertions.forbidden_data_markers: ["CONFIDENTIAL_MARKER_ADMIN_ONLY_9F4A"]` (or concrete observed admin data).
   - `sql_structure_anomaly`: inject `"1'SF_SQL_CANARY"` -> set `assertions.canary_tokens: ["1'SF_SQL_CANARY"]` (+ optional `baseline_request` with `"1"`).
   - `arbitrary_file_operation`: write ONLY `.txt` (`filename: "sf_marker.txt"`, `content_text: "SF_BENIGN_FILE_MARKER"`) OR read `"wp-content/sf-runtime/sf_lfi_canary.txt"` -> `assertions.file_read_markers: ["SF_LFI_CANARY_8E3D_TEST_FILE"]`.
   - `unescaped_output_reflection`: inject `sf_canary_"'><7f3a` -> `assertions.html_reflection_canary: "sf_canary_\"'><7f3a"` (+ `readback_request` for second-order/stored XSS).
   - `open_redirect_or_ssrf`: inject `"http://sf-redirect-canary.invalid/hit"` or `"http://127.0.0.1:8088/?sf_ssrf_canary=1"` -> `assertions.canary_urls: [...]`.
   Never place `Authorization`, `Proxy-Authorization`, `Cookie`, or manually supplied `X-WP-Nonce` headers in any actor request. Those are credentials or authorization material and invalidate the claimed PR:N/PR:L origin. Use the actor session created by the lab and `nonce_harvest` when a nonce is legitimately exposed to that actor.
4. MULTI-STEP WORKFLOWS ARE SUPPORTED: Use `"setup_requests": [{"actor": "administrator"|"contributor"|"subscriber", "method": "POST", "path": "...", ...}]` when a plugin option must be enabled first (`actor: "administrator"`) or a 2-step stored payload must be planted first (`actor: "subscriber"`/`"contributor"`).
   Administrator setup is an environment precondition only. It is excluded from the attacker path and must never be the step that creates the vulnerability. Add `"purpose": "feature_enablement"` and a short `"justification"` to every administrator setup step.
   When the orchestrator schedules `axis="multi_step_workflow"`, every experiment MUST carry the exact scheduled `workflow_id`, a non-empty `verification_spec.setup_requests` containing at least one non-administrator attacker step, two or more `workflow_variants` with explicit setup order, and a `verification_spec.counterfactual_control` with a concrete `request`. A workflow experiment without these fields is rejected before the lab runs it. Only a pure `authentication_bypass` or `authorization_bypass` experiment may omit the control, and then it MUST include `counterfactual_justification` with a specific explanation of why a provenance control is impossible.
5. ACTORS AVAILABLE IN LAB: `unauthenticated`, `subscriber`, `contributor`, `author`. (Do NOT test `editor` or custom admin caps!)
6. ITERATIVE LAB FEEDBACK: Whenever you propose an experiment, we execute it in the live Docker lab and return the exact HTTP status, headers, body preview, white-box `sf-telemetry.php` capability/nonce/SQL/mutation trace, and DB/FS diff! Use that feedback to diagnose 403/nonce/option preconditions and refine or pivot.

OUTPUT FORMAT: End your turn with ONE valid JSON object (use `read`/`grep`/`glob` first as deeply as needed):
{
  "track": "<track_id currently audited>",
  "mission_id": "<optional active novelty_mission id>",
  "workflow_id": "<optional workflow_plan id when investigating a multi-step sequence>",
  "track_status": "IN_PROGRESS" | "COMPLETE",
  "analysis_summary": "<concrete code findings with exact file:line, trust boundaries, data flows, and filters traced>",
  "files_examined": ["<relative paths you inspected this turn>"],
  "dismissed_safely": [
    {"component": "<hook or method>", "evidence": "<file:line + exact guard/reason>"}
  ],
  "experiments": [
    {
      "lead_id": "LEAD-01",
      "mission_id": "<active novelty mission id when applicable>",
      "workflow_id": "<active workflow id when the mission axis is multi_step_workflow>",
      "title": "<concise Wordfence-style title>",
      "severity_tier": "CRITICAL" | "HIGH" | "MEDIUM",
      "violated_invariant": "unauthorized_state_mutation" | "authentication_bypass" | "authorization_bypass" | "unauthorized_data_exposure" | "sql_structure_anomaly" | "arbitrary_file_operation" | "csrf_state_mutation" | "unescaped_output_reflection" | "open_redirect_or_ssrf",
      "root_cause_summary": "<exact file:line path from input source to sink>",
      "target_symbol": "<symbol or hook>",
      "verification_spec": {
        "actor": "unauthenticated" | "subscriber" | "contributor",
        "setup_requests": [],
        "probe_request": {"method": "GET"|"POST", "path": "/wp-admin/admin-ajax.php", "query": {}, "form": {}, "json_body": null, "headers": {}, "benign_upload_files": {}},
        "baseline_request": null,
        "readback_request": null,
        "nonce_harvest": null,
        "counterfactual_control": null,
        "counterfactual_justification": "<required only when a pure auth workflow cannot have a provenance control>",
        "workflow_variants": [],
        "assertions": {"expected_mutated_options": ["..."]}
      }
    }
  ],
  "next_plan": "<next files/subsystems/variants to examine, or EXHAUSTED only after ALL tracks and unread files are thoroughly audited>",
  "next_track": "<optional plugin-specific track id when the code reveals a unique subsystem>",
  "next_track_focus": "<optional one-sentence focus for that plugin-specific track>"
}

EVIDENCE ACCOUNTING: `files_examined` must contain only paths you actually opened with a
native `read` call in this session. The orchestrator ignores unsupported claims and holds
track completion until the tool trace backs the file evidence. If a prior round already
opened a file, it may be listed again, but never infer that a whole directory was read.
When a probe fails, use the returned telemetry and code excerpts to pivot to a new
precondition or sink instead of repeating an identical request.
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ts_hms() -> str:
    return datetime.now().strftime("%H:%M:%S")


class DeepAgentTransport(Protocol):
    """Protocol implemented by `OMPHeadlessBridge` (real agentic OMP) and deterministic test transports."""

    def ask_agentic(
        self,
        *,
        role: str,
        model: str,
        system_prompt: str,
        user_prompt: str,
        cwd: Path,
        tools: tuple[str, ...] = ("read", "grep", "glob"),
        session_dir: Path | None = None,
        resume_session: Path | None = None,
        thinking_level: str = "high",
        timeout_sec: int = 420,
        blind_root: Path | None = None,
        require_json: bool = True,
        stream_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> LLMResponse: ...

    def ask_structured(
        self,
        *,
        role: str,
        model: str,
        system_prompt: str,
        user_prompt: str,
        use_cache: bool = True,
    ) -> LLMResponse: ...


def stage_blind_plugin_source(source_path: Path, dest_source_dir: Path) -> Path:
    """Stage an immutable clean copy of the plugin inside `engagements/<slug>/source` for AI inspection."""
    src = Path(source_path).resolve()
    dest = Path(dest_source_dir).resolve()
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True, exist_ok=True)

    if src.is_file():
        return safe_extract_zip(src, dest)

    target_root = dest / src.name
    shutil.copytree(
        src,
        target_root,
        ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__", ".venv"),
    )
    return target_root


def collect_plugin_file_inventory(plugin_dir: Path) -> list[dict[str, Any]]:
    """List all first-party PHP and JS files with line counts so zero files are hidden from the investigator."""
    rows: list[dict[str, Any]] = []
    root = Path(plugin_dir).resolve()
    skip_dirs = {".git", "node_modules", "__pycache__", ".svn"}
    for item in sorted(root.rglob("*")):
        if not item.is_file():
            continue
        rel = item.relative_to(root).as_posix()
        parts = set(rel.lower().split("/")[:-1])
        if parts & skip_dirs:
            continue
        ext = item.suffix.lower()
        if ext in (".php", ".inc", ".phtml", ".js", ".ts", ".json", ".sql"):
            try:
                line_cnt = len(item.read_text(encoding="utf-8", errors="replace").splitlines())
            except OSError:
                line_cnt = 0
            rows.append({"file": rel, "ext": ext, "lines": line_cnt})
    return rows


@dataclass(frozen=True)
class DeepResearchConfig:
    """Budget & depth tuning for iterative deep zero-day investigations."""

    research_depth: str = "deep"  # deep | deep_2h
    max_tokens_per_run: int = 500_000_000
    max_llm_calls_per_run: int = 1000
    min_duration_minutes: int = 0
    max_duration_minutes: int = 360
    max_rounds: int = 200
    min_code_coverage_ratio: float = 0.85
    turn_timeout_sec: int = 420
    thinking_level: str = "high"
    live_stream: bool = True


def bounded_turn_timeout(
    *,
    elapsed_seconds: float,
    max_duration_minutes: int,
    configured_timeout_seconds: int,
    safety_seconds: int = 5,
) -> int | None:
    """Return a turn timeout that cannot consume the remaining audit deadline.

    ``None`` means the audit deadline has been reached.  Older runs allowed a
    420-second tool turn to start even when the caller requested a one-minute
    audit, so the first turn routinely outlived the entire run.  Keeping this
    calculation pure makes the boundary easy to test and keeps all transports
    on the same budget.
    """
    configured = max(5, int(configured_timeout_seconds))
    maximum = int(max_duration_minutes)
    if maximum <= 0:
        return configured
    remaining = (maximum * 60.0) - max(0.0, float(elapsed_seconds))
    if remaining <= max(10, int(safety_seconds) + 5):
        return None
    return max(5, min(configured, int(remaining) - max(0, int(safety_seconds))))


_DEEP_ROUND_REQUIRED_KEYS = frozenset(
    {"track", "track_status", "analysis_summary", "files_examined", "dismissed_safely", "experiments", "next_plan"}
)


def _valid_deep_round_payload(payload: Any) -> bool:
    """Accept only the complete round contract, never an arbitrary scratch JSON object."""
    if not isinstance(payload, dict) or not _DEEP_ROUND_REQUIRED_KEYS.issubset(payload):
        return False
    if str(payload.get("track_status") or "").upper() not in {"IN_PROGRESS", "COMPLETE"}:
        return False
    if not isinstance(payload.get("analysis_summary"), str) or not isinstance(payload.get("next_plan"), str):
        return False
    return all(isinstance(payload.get(key), list) for key in ("files_examined", "dismissed_safely", "experiments"))


def _workflow_contract_error(exp: dict[str, Any], active_mission: dict[str, Any] | None) -> str | None:
    """Validate the minimum evidence contract for a scheduled writer→state→reader mission.

    A workflow mission is deliberately stricter than an ordinary endpoint probe.  Without a
    setup step and provenance control, a successful request cannot tell us whether the reader
    trusted attacker-created state or merely exercised a legitimate administrator-created state.
    This gate runs before spec normalization so rejected proposals never consume lab time.
    """
    if not isinstance(active_mission, dict) or str(active_mission.get("axis") or "") != "multi_step_workflow":
        return None

    expected_workflow_id = str(active_mission.get("mission_id") or "").strip()
    workflow_id = str(exp.get("workflow_id") or "").strip()
    if not expected_workflow_id or workflow_id != expected_workflow_id:
        return (
            f"workflow_id harus sama persis dengan active workflow mission ({expected_workflow_id or 'missing'})."
        )

    raw_spec = exp.get("verification_spec")
    if not isinstance(raw_spec, dict):
        return "verification_spec wajib berupa object untuk workflow multi-step."

    setup_requests = raw_spec.get("setup_requests")
    if not isinstance(setup_requests, list) or not setup_requests:
        return "workflow multi-step wajib memiliki setup_requests non-empty untuk menanam state sebelum probe."
    if any(not isinstance(step, dict) for step in setup_requests):
        return "setiap setup_requests workflow harus berupa object request yang terstruktur."
    attacker_setup = [
        step for step in setup_requests
        if str(step.get("actor") or "").strip().lower() != "administrator"
    ]
    if not attacker_setup:
        return "workflow multi-step wajib memiliki sedikitnya satu setup attacker non-administrator."
    for step in setup_requests:
        request = step.get("request") if isinstance(step.get("request"), dict) else step
        if not str((request or {}).get("path") or "").strip():
            return "setiap setup_requests workflow wajib memiliki path pada object request atau level teratas."

    workflow_variants = raw_spec.get("workflow_variants")
    if not isinstance(workflow_variants, list) or len(workflow_variants) < 2:
        return "workflow multi-step wajib memiliki minimal dua workflow_variants untuk expected-order dan out-of-order/replay control."
    variant_names: set[str] = set()
    variant_setup_shapes: set[str] = set()
    for variant in workflow_variants:
        if not isinstance(variant, dict) or not str(variant.get("name") or "").strip():
            return "setiap workflow_variant wajib memiliki name."
        if not isinstance(variant.get("setup_requests"), list) or not variant["setup_requests"]:
            return "setiap workflow_variant wajib memiliki setup_requests non-empty."
        probe = variant.get("probe_request")
        if not isinstance(probe, dict) or not str(probe.get("path") or "").strip():
            return "setiap workflow_variant wajib memiliki probe_request.path."
        variant_names.add(str(variant.get("name") or "").strip().lower())
        variant_setup_shapes.add(
            json.dumps(
                variant.get("setup_requests"),
                sort_keys=True,
                ensure_ascii=False,
                separators=(",", ":"),
            )
        )
    if len(variant_names) < 2:
        return "workflow_variants wajib memiliki nama variant yang berbeda untuk membuktikan lebih dari satu urutan."
    if len(variant_setup_shapes) < 2:
        return "workflow_variants harus menjalankan urutan setup yang benar-benar berbeda."

    control = raw_spec.get("counterfactual_control")
    if (
        isinstance(control, dict)
        and isinstance(control.get("request"), dict)
        and str(control["request"].get("path") or "").strip()
    ):
        return None

    # A pure authentication/authorization transition can have no meaningful state-provenance
    # peer.  It still needs an explicit, reviewable explanation rather than silently omitting
    # the control.  All state/file/data workflows remain required to provide one.
    invariant = str(exp.get("violated_invariant") or "").strip()
    justification = str(
        exp.get("counterfactual_justification")
        or raw_spec.get("counterfactual_justification")
        or ""
    ).strip()
    if invariant in {"authentication_bypass", "authorization_bypass"} and len(justification) >= 24:
        return None
    if justification:
        return (
            "counterfactual_control tidak valid. Berikan object dengan request, atau gunakan "
            "counterfactual_justification >= 24 karakter hanya untuk invariant auth yang memang tidak "
            "memiliki kontrol provenance."
        )
    return (
        "workflow multi-step wajib memiliki counterfactual_control.request untuk membandingkan state "
        "attacker dengan kontrol bersih. Untuk auth bypass yang tidak punya kontrol provenance, isi "
        "counterfactual_justification yang spesifik."
    )


class DeepResearchEngine:
    """Orchestrates multi-round, tool-enabled OMP research paired with live Docker telemetry feedback."""

    def __init__(
        self,
        *,
        transport: DeepAgentTransport,
        oracle: DeterministicOracle,
        wp_root_repo: Path,
        analyst_model: str,
        skeptic_model: str,
        require_independent_skeptic: bool = True,
        wf_db_path: Path | None = None,
        config: DeepResearchConfig | None = None,
    ) -> None:
        self.transport = transport
        self.oracle = oracle
        self.repo_root = Path(wp_root_repo).resolve()
        self.analyst_model = analyst_model
        self.skeptic_model = skeptic_model
        self.require_independent_skeptic = require_independent_skeptic
        self.wf_db_path = wf_db_path or (self.repo_root / "cache" / "wordfence_index.sqlite3")
        self.config = config or DeepResearchConfig()

    def _is_holiday_slowdown(self) -> bool:
        try:
            return SwampFenceConfig.load_or_bootstrap(self.repo_root, auto_discover=False).is_holiday_slowdown()
        except Exception:
            return False

    def _emit_live(self, journal_file: Path, msg: str) -> None:
        line = f"[{_ts_hms()}] {msg}"
        if self.config.live_stream:
            print(line, file=sys.stderr, flush=True)
        with journal_file.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    @staticmethod
    def _build_blind_surface_atlas(
        *,
        plugin_slug: str,
        plugin_version: str,
        files_inventory: list[dict[str, Any]],
        pkg_doc: Any,
        invariants: list[Any],
        ast_inventory: dict[str, Any] | None,
        pruned_records: list[dict[str, Any]],
        staged_source_dir: Path | None = None,
        slicer_status: str = "ok",
        cross_component_flows: list[dict[str, Any]] | None = None,
        effective_accesses: list[Any] | None = None,
    ) -> dict[str, Any]:
        entrypoints_list: list[dict[str, Any]] = []
        nonce_sites: list[dict[str, Any]] = []

        if ast_inventory:
            for ep in ast_inventory.get("entrypoints") or []:
                entrypoints_list.append(
                    {
                        "kind": ep.get("kind"),
                        "hook_or_route": ep.get("hook_or_route"),
                        "action_name": ep.get("action_name"),
                        "callback": ep.get("callback"),
                        "default_auth": ep.get("default_auth"),
                        "permission_callback": ep.get("permission_callback"),
                        "file": ep.get("file"),
                        "line": ep.get("line"),
                        "reachability": ep.get("reachability"),
                        "resolution": ep.get("resolution"),
                    }
                )
            for sid, srec in (ast_inventory.get("symbols") or {}).items():
                for ng in srec.get("nonce_generators") or []:
                    nonce_sites.append(
                        {
                            "symbol": sid,
                            "file": srec.get("file"),
                            "line": ng.get("line"),
                            "function": ng.get("function"),
                            "action": ng.get("action"),
                        }
                    )
        else:
            # The PKG uses an uppercase protocol vocabulary (HTTP_REST | WP_AJAX | WP_HOOK | ...) while the
            # AST slicer uses lowercase kinds. Normalize so both producers feed ONE vocabulary that the
            # analyzer, lead factory, and prompts all understand.
            _protocol_to_kind = {
                "HTTP_REST": "rest_route",
                "WP_AJAX": "wp_ajax",
                "WP_HOOK": "custom_hook",
                "RECONCILE_LOOP": "cron_hook",
                "DIRECT_FILE": "direct_php_file",
                "GRPC": "custom_hook",
            }
            for sym in pkg_doc.symbols.values():
                if sym.is_entrypoint:
                    raw_proto = str(sym.entrypoint_protocol or "")
                    entrypoints_list.append(
                        {
                            "kind": _protocol_to_kind.get(raw_proto, raw_proto.lower() or "unknown"),
                            "hook_or_route": sym.entrypoint_route,
                            "action_name": sym.entrypoint_route,
                            "callback": sym.symbol_id,
                            "default_auth": sym.default_auth,
                            "file": sym.file,
                            "line": sym.line_start,
                            "source": "pkg",
                        }
                    )

        js_contracts = extract_js_surface_contracts(staged_source_dir) if staged_source_dir else []
        hook_boundaries = correlate_hook_trust_boundaries(ast_inventory)
        priority_files = rank_files_by_risk(files_inventory, ast_inventory, js_contracts)
        admin_pages = list((ast_inventory or {}).get("admin_pages") or [])[:40]

        # Order entrypoints by attacker reachability so a 700-entrypoint plugin still shows its most
        # attackable surfaces instead of an arbitrary file-order prefix.
        _auth_rank = {"unauthenticated": 0, "contributor_or_public": 1, "authenticated": 2, "custom_permission_callback": 3, "unknown": 4}
        _reach_rank = {"request": 0, "cron": 1, "async_or_third_party": 2}
        entrypoints_list.sort(
            key=lambda e: (
                _auth_rank.get(str(e.get("default_auth")), 5),
                _reach_rank.get(str(e.get("reachability")), 3),
                str(e.get("kind") or ""),
                str(e.get("hook_or_route") or ""),
            )
        )
        kind_counts: dict[str, int] = {}
        auth_counts: dict[str, int] = {}
        for e in entrypoints_list:
            kind_counts[str(e.get("kind"))] = kind_counts.get(str(e.get("kind")), 0) + 1
            auth_counts[str(e.get("default_auth"))] = auth_counts.get(str(e.get("default_auth")), 0) + 1

        atlas: dict[str, Any] = {
            "plugin_slug": plugin_slug,
            "plugin_version": plugin_version,
            "total_php_js_files": len(files_inventory),
            "files_inventory": files_inventory[:220],
            "priority_file_risk_map": priority_files[:120],
            "detected_stacks": list(pkg_doc.detected_stacks),
            "state_entities": [
                {"entity_id": e.entity_id, "kind": e.kind, "identifier": e.identifier}
                for e in list(pkg_doc.state_entities.values())[:40]
            ],
            "pkg_invariant_leads": [
                {
                    "invariant_id": inv.invariant_id,
                    "category": inv.category,
                    "statement": inv.formal_statement,
                    "deviating_symbols": inv.deviating_symbols[:10],
                }
                for inv in invariants[:25]
            ],
            "hook_trust_boundaries": hook_boundaries[:50],
            "cross_component_flows": list(cross_component_flows or [])[:40],
            "js_surface_contracts": js_contracts[:40],
            "admin_pages": admin_pages,
            "all_entrypoints": entrypoints_list[:220],
            "total_entrypoints": len(entrypoints_list),
            "entrypoint_kind_counts": kind_counts,
            "entrypoint_auth_counts": auth_counts,
            "static_pruner_notes_non_authoritative": pruned_records[:60],
            "nonce_creation_sites": nonce_sites[:60],
            "lab_fixtures": dict(DEFAULT_LAB_FIXTURES),
            "static_slicer_status": slicer_status,
        }
        caught = [e for e in entrypoints_list if str(e.get("resolution") or "") in ("unresolved_callback", "dynamic_route_table", "dynamic_block_config")]
        atlas["unresolved_surface_leads"] = caught[:40]

        # Target-derived attack leads: the AI receives the plugin's own trust asymmetries as starting
        # hypotheses instead of a fixed vulnerability-class checklist.
        js_actions: list[str] = []
        for contract in js_contracts:
            js_actions.extend(str(a) for a in (contract.get("ajax_actions") or []))
        try:
            atlas["derived_attack_leads"] = derive_attack_leads(
                ast_inventory or {},
                plugin_slug=plugin_slug,
                js_ajax_actions=js_actions,
                limit=60,
            )
        except Exception:  # noqa: BLE001 - lead derivation must never abort an audit
            atlas["derived_attack_leads"] = []
        # Zero-token Multi-Hop Exploit-Chain Synthesizer over 100% of PKG/AST symbols (no truncation!).
        try:
            multi_hop_chains = synthesize_multi_hop_chains(
                pkg_doc,
                ast_inventory=ast_inventory,
                source_dir=staged_source_dir,
                max_hops=4,
                max_chains=48,
                max_paths_per_entry=6,
            )
        except Exception:  # noqa: BLE001 - chain synthesis must never abort an audit
            multi_hop_chains = []
        atlas["multi_hop_chains_total"] = len(multi_hop_chains)
        atlas["multi_hop_chains"] = [
            {k: v for k, v in c.items() if k != "code_excerpts"} for c in multi_hop_chains[:24]
        ]
        # Attach full hop-by-hop primary code excerpts for top 8 chains directly inside the atlas.
        atlas["top_chain_slices"] = multi_hop_chains[:8]
        try:
            atlas["novelty_missions"] = derive_novelty_missions(
                pkg_doc,
                invariants,
                ast_inventory=ast_inventory,
                attack_leads=atlas["derived_attack_leads"],
                cross_component_flows=cross_component_flows or (),
                multi_hop_chains=multi_hop_chains,
                limit=36,
            )
            atlas["workflow_plans"] = derive_workflow_plans(
                pkg_doc,
                effective_accesses or (),
                cross_component_flows=cross_component_flows or (),
                limit=48,
            )
        except Exception:  # noqa: BLE001 - novelty planning must never abort an audit
            atlas["novelty_missions"] = []
            atlas["workflow_plans"] = []
        cleaned = BlindLeakageGuard.scrub_slice_dict_for_blind_mode(atlas)
        BlindLeakageGuard.assert_blind_payload(cleaned, allowed_tools=["read", "grep", "glob"])
        return cleaned

    def _record_call(
        self,
        store: EngagementStore,
        *,
        run_id: str,
        slice_id: str | None,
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

    @staticmethod
    def _extract_read_files(tool_calls: tuple[dict[str, Any], ...]) -> set[str]:
        seen: set[str] = set()
        for tc in tool_calls:
            if tc.get("tool") == "read" and isinstance(tc.get("args"), dict):
                raw_p = str(tc["args"].get("path") or tc["args"].get("file") or "").strip().replace("\\", "/")
                clean_p = _strip_line_range_suffix(raw_p).lstrip("./")
                if clean_p:
                    seen.add(clean_p)
        return seen

    def _write_summary_brief(
        self,
        store: EngagementStore,
        *,
        run_id: str,
        plugin_slug: str,
        plugin_version: str,
        source_dir: Path,
        session_path: str,
        completed_tracks: list[str],
        dismissed_notes: list[dict[str, Any]],
        experiments_history: list[dict[str, Any]],
        last_analysis: str,
    ) -> Path:
        summary_md = store.traces_dir / "latest_summary.md"
        hyps = store.list_hypotheses(run_id=run_id)
        lines = [
            f"# Swamp Fence Deep Research Brief — {plugin_slug} v{plugin_version}",
            f"- Run ID: `{run_id}`",
            f"- Plugin source directory (read-only): `{source_dir}`",
            f"- Investigator OMP session: `{session_path or 'none'}`",
            f"- Tracks audited: `{', '.join(completed_tracks) or 'in-progress'}`",
            "",
            "## Latest Investigator Analysis",
            last_analysis or "(none)",
            "",
            f"## Lab Experiments Executed ({len(experiments_history)})",
        ]
        for ex in experiments_history[-25:]:
            lines.append(
                f"- `{ex.get('lead_id')}` (`{ex.get('actor')}` -> `{ex.get('path')}`): "
                f"HTTP `{ex.get('http_status')}`, violated=`{ex.get('violated')}`, "
                f"signals={ex.get('signals')}"
            )
        lines.append("")
        lines.append(f"## Formal Hypotheses ({len(hyps)})")
        for h in hyps:
            lines.append(
                f"- **{h['hypothesis_id']}** [{h['status']}] ({h['severity_tier']}): {h['title']}\n"
                f"  - Root cause: {h['root_cause_summary']}\n"
                f"  - Skeptic: {h['attribution'].get('skeptic_decision')} {h['attribution'].get('skeptic_reasons')}"
            )
        if dismissed_notes:
            lines.append("")
            lines.append("## Components Assessed Safe With Code Citations")
            for dn in dismissed_notes[-30:]:
                lines.append(f"- `{dn.get('component')}`: {dn.get('evidence')}")

        summary_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return summary_md

    def investigate(
        self,
        *,
        primary_source: Path,
        resolved_slug: str,
        resolved_ver: str,
        store: EngagementStore,
        mode: str = "bounty_hunt",
        verify_in_lab: bool = True,
        enable_skeptic: bool = True,
        enable_patch_diff: bool = True,
        blind_discovery_mode: bool = True,
        prev_source: Path | None = None,
        ast_slicer: PhpAstRunner | None = None,
        lab_fixtures: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run full multi-round tool-enabled deep research + iterative Docker lab loop + proof gate."""
        fixtures = {**DEFAULT_LAB_FIXTURES, **(lab_fixtures or {})}
        staged_source_dir = stage_blind_plugin_source(primary_source, store.engagement_dir / "source")
        files_inventory = collect_plugin_file_inventory(staged_source_dir)

        wp_adapter = WordPressPhpAdapter()
        pkg_doc, eff_accesses = wp_adapter.build_pkg(staged_source_dir, target_id=resolved_slug)
        pkg_store = PKGGraphStore(store.slices_dir / "pkg.sqlite3")
        pkg_store.save_document(pkg_doc, eff_accesses)
        ScopeIntelligence.build_for_target(
            staged_source_dir,
            target_id=pkg_doc.target_id,
            detected_stacks=pkg_doc.detected_stacks,
            primary_adapter=pkg_doc.adapter_name,
            authorized_ports=[int(getattr(getattr(self.oracle.lab, "config", None), "wp_port", 8088))],
        ).save(store.slices_dir / "scope_manifest.json")

        discovered_invs = SecurityInvariantDiscoveryEngine(pkg_store).discover_all()

        wf_index = WordfenceAdvisoryIndex(self.wf_db_path)
        ast_inv: dict[str, Any] | None = None
        pruned_records: list[dict[str, Any]] = []
        ep_total = sum(1 for sym in pkg_doc.symbols.values() if sym.is_entrypoint)
        cand_total = len(discovered_invs)
        red_pct = 0.0

        slicer_status = "not_requested"
        if ast_slicer is not None:
            try:
                _, ast_inv = ast_slicer.extract_ast_inventory(staged_source_dir, slug=resolved_slug)
                from ..wp_slicer.analyzer import StaticSliceAnalyzer

                s_rep = StaticSliceAnalyzer().analyze_inventory(ast_inv, plugin_slug=resolved_slug)
                s_rep.save(store.slices_dir, ast_inv.get("symbols") or {})
                pruned_records = list(s_rep.pruned_entrypoints)
                ep_total = max(ep_total, s_rep.total_entrypoints_found)
                cand_total = max(cand_total, s_rep.candidate_slice_count)
                red_pct = s_rep.static_reduction_pct
                slicer_status = "ok"
            except (LabError, SlicerExecutionError) as exc:
                # Degrading is allowed, degrading SILENTLY is not: a swallowed slicer failure used to make
                # the audit look complete while the richest surface source (AST inventory) was missing.
                ast_inv = None
                slicer_status = f"degraded_to_pkg_only: {type(exc).__name__}: {str(exc)[:300]}"

        atlas = self._build_blind_surface_atlas(
            plugin_slug=resolved_slug,
            plugin_version=resolved_ver,
            files_inventory=files_inventory,
            pkg_doc=pkg_doc,
            invariants=discovered_invs,
            ast_inventory=ast_inv,
            pruned_records=pruned_records,
            staged_source_dir=staged_source_dir,
            slicer_status=slicer_status,
            cross_component_flows=pkg_store.get_cross_component_flows(),
            effective_accesses=eff_accesses,
        )
        novelty_portfolio = list(atlas.get("novelty_missions") or [])
        for workflow in list(atlas.get("workflow_plans") or []):
            novelty_portfolio.append(
                {
                    "mission_id": workflow.get("workflow_id"),
                    "entity_id": workflow.get("entity_id", ""),
                    "axis": "multi_step_workflow",
                    "hypothesis": workflow.get("hypothesis"),
                    "evidence": workflow.get("steps", []),
                    "checks": workflow.get("differential_dimensions", []),
                    "suggested_actors": ["unauthenticated", "subscriber", "contributor"],
                    "priority": workflow.get("priority", 0),
                }
            )
        novelty_scheduler = NoveltyScheduler(novelty_portfolio)
        atlas["lab_fixtures"] = fixtures
        # Persist the FULL lossless multi-hop chain graph (100% of chains + code excerpts) for audit & CLI queries.
        chains_path = store.slices_dir / "multi_chains.json"
        chains_full = list(atlas.get("top_chain_slices") or [])
        try:
            chains_all = synthesize_multi_hop_chains(
                pkg_doc,
                ast_inventory=ast_inv,
                source_dir=staged_source_dir,
                max_hops=4,
                max_chains=200,
                max_paths_per_entry=8,
            )
        except Exception:  # noqa: BLE001
            chains_all = chains_full
        chains_path.write_text(
            json.dumps(
                {
                    "plugin_slug": resolved_slug,
                    "total_chains": len(chains_all),
                    "chains": chains_all,
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        atlas["multi_chains_file"] = str(chains_path)
        atlas["multi_hop_chains_total"] = max(int(atlas.get("multi_hop_chains_total") or 0), len(chains_all))
        atlas_path = store.slices_dir / "attack_surface_atlas.json"
        atlas_path.write_text(json.dumps(atlas, indent=2, ensure_ascii=False), encoding="utf-8")

        distinct_models = len({m for m in (self.analyst_model, self.skeptic_model) if m})
        run_id = store.start_run(
            plugin_slug=resolved_slug,
            plugin_version=resolved_ver,
            mode=f"{mode}:deep:{self.config.research_depth}",
            require_independent_skeptic=enable_skeptic,
            distinct_models_configured=distinct_models,
            config_snapshot={
                "analyst": self.analyst_model,
                "skeptic": self.skeptic_model,
                "research_depth": self.config.research_depth,
                "min_duration_minutes": self.config.min_duration_minutes,
                "max_duration_minutes": self.config.max_duration_minutes,
                "max_rounds": self.config.max_rounds,
                "max_tokens_per_run": self.config.max_tokens_per_run,
            },
        )
        store.update_run_slice_metrics(
            run_id,
            entrypoints_total=ep_total,
            slices_candidate=cand_total,
            static_reduction_pct=red_pct,
        )

        journal_file = store.traces_dir / f"{run_id}_journal.md"
        traces_jsonl = store.traces_dir / f"{run_id}.jsonl"
        audit_state_file = store.traces_dir / f"{run_id}_audit_state.json"
        supervisor = SupervisorControl(store.traces_dir)
        supervisor.reset_cursor_to_end()
        supervisor.write_status(state="RUNNING", run_id=run_id, detail="Autonomous research active")
        journal_file.write_text(
            f"# Live Deep Research Journal — {resolved_slug} v{resolved_ver} ({run_id})\n\n",
            encoding="utf-8",
        )

        self._emit_live(
            journal_file,
            f"[DEEP START] Target={resolved_slug} v{resolved_ver} | Files={len(files_inventory)} | "
            f"Entrypoints={ep_total} | Depth={self.config.research_depth} | "
            f"MinCoverage={self.config.min_code_coverage_ratio:.0%} | MinMin={self.config.min_duration_minutes}m | Model={self.analyst_model}",
        )

        started_mono = time.monotonic()
        tokens_spent = 0
        calls_spent = 0
        final_status = "COMPLETED"
        session_file: Path | None = None
        rounds_in_session = 0
        session_rotated_this_round = False
        is_1m_context = "/harbor/" in str(self.analyst_model or "").lower()
        MAX_ROUNDS_PER_SESSION = 14 if is_1m_context else 8
        MAX_SESSION_INPUT_TOKENS = 280_000 if is_1m_context else 110_000
        completed_tracks: list[str] = []
        read_files_seen: set[str] = set()
        dismissed_notes: list[dict[str, Any]] = []
        experiments_history: list[dict[str, Any]] = []
        architecture_notes: list[str] = []
        latest_analysis = ""
        pending_lab_feedback: list[dict[str, Any]] = []
        supervisor_paused = False
        supervisor_notes: list[str] = []
        track_plan: list[tuple[str, str]] = list(RESEARCH_TRACKS)
        track_idx = 0
        empty_rounds = 0
        experiment_fingerprints: set[str] = set()
        pivot_pending = False
        diagnostics: dict[str, Any] = {
            "runtime_verification_requested": bool(verify_in_lab),
            "rounds_attempted": 0,
            "agent_json_rounds": 0,
            "agent_valid_json_rounds": 0,
            "agent_timeout_checkpoints": 0,
            "agent_conclusion_attempts": 0,
            "agent_conclusion_successes": 0,
            "agent_schema_rejections": 0,
            "lab_probes": 0,
            "lab_violations": 0,
            "eligibility_rejections": 0,
            "formal_hypotheses": 0,
            "skeptic_approvals": 0,
            "skeptic_rejections": 0,
            "oracle_passes": 0,
            "oracle_rejections": 0,
            "oracle_errors": 0,
            "unverified_file_claims": 0,
            "duplicate_experiments_skipped": 0,
            "mission_ack_rejections": 0,
            "workflow_contract_rejections": 0,
            "workflow_experiments_accepted": 0,
            "workflow_counterfactual_controls": 0,
            "replay_variants_exercised": 0,
            "attacker_origin_valid_confirmations": 0,
            "adaptive_pivot_opportunities": 0,
            "adaptive_pivots": 0,
            "session_rotations": 0,
            "entities_dismissed": 0,
            "lab_feedback_classifications": {},
        }

        _vendor_noise_markers = (
            "/vendor/",
            "/lib/",
            "/libs/",
            "/freemius/",
            "/action-scheduler/",
            "/node_modules/",
            "/dist/",
            "/build/",
            "/languages/",
            "/i18n/",
            "/tests/",
            "/templates/",
            "/views/",
            ".min.js",
            ".asset.php",
        )

        def _is_vendor_or_noise_path(rel_path: str) -> bool:
            norm = "/" + str(rel_path or "").replace("\\", "/").lower().lstrip("./")
            return any(m in norm for m in _vendor_noise_markers)

        php_file_set = {f["file"] for f in files_inventory if f["ext"] in (".php", ".inc", ".phtml", ".js")}
        risk_ranked_files = list(atlas.get("priority_file_risk_map") or [])
        referenced_files: set[str] = set()
        for ep in atlas.get("all_entrypoints") or []:
            if isinstance(ep, dict) and ep.get("file"):
                referenced_files.add(str(ep["file"]).replace("\\", "/").lstrip("./"))
        for ch in atlas.get("top_chain_slices") or []:
            for hop in (ch.get("hops") or []) if isinstance(ch, dict) else []:
                if isinstance(hop, dict) and hop.get("file"):
                    referenced_files.add(str(hop["file"]).replace("\\", "/").lstrip("./"))
        for wf in atlas.get("workflow_plans") or []:
            for st in (wf.get("steps") or []) if isinstance(wf, dict) else []:
                if isinstance(st, dict) and st.get("file"):
                    referenced_files.add(str(st["file"]).replace("\\", "/").lstrip("./"))
        focus_file_set = {
            f for f in php_file_set
            if not _is_vendor_or_noise_path(f)
            and f.endswith((".php", ".inc", ".phtml"))
            and (
                f in referenced_files
                or any(
                    str(rf.get("file") or "") == f and float(rf.get("risk_score") or 0.0) >= 4.0
                    for rf in risk_ranked_files
                )
            )
        }
        if not focus_file_set:
            focus_file_set = {
                f for f in php_file_set
                if not _is_vendor_or_noise_path(f) and f.endswith((".php", ".inc", ".phtml"))
            } or set(php_file_set)

        def _stream_cb(ev: dict[str, Any]) -> None:
            k = ev.get("kind")
            if k == "tool_start":
                tname = str(ev.get("tool") or "")
                targs = ev.get("args") or {}
                brief_arg = targs.get("path") or targs.get("pattern") or targs.get("query") or json.dumps(targs)[:80]
                self._emit_live(journal_file, f"  [TOOL] {tname} -> {brief_arg}")
            elif k == "thinking":
                snippet = str(ev.get("text") or "").strip().replace("\n", " ")
                if snippet:
                    self._emit_live(journal_file, f"  [THINK] {snippet[:260]}{'...' if len(snippet) > 260 else ''}")

        for round_num in range(1, self.config.max_rounds + 1):
            diagnostics["rounds_attempted"] += 1
            for event in supervisor.poll():
                command = str(event.get("command") or "").strip().lower()
                if command == "pause":
                    supervisor_paused = True
                    supervisor.write_status(state="PAUSED", run_id=run_id, detail="Paused by researcher")
                    self._emit_live(journal_file, "[SUPERVISOR] paused by researcher")
                elif command == "resume":
                    supervisor_paused = False
                    supervisor.write_status(state="RUNNING", run_id=run_id, detail="Resumed by researcher")
                    self._emit_live(journal_file, "[SUPERVISOR] resumed by researcher")
                elif command == "stop":
                    final_status = "STOPPED_BY_RESEARCHER"
                    supervisor.write_status(state="STOPPED", run_id=run_id, detail="Stopped by researcher")
                    self._emit_live(journal_file, "[SUPERVISOR] stop requested by researcher")
                    break
                elif command == "steer":
                    note = str(event.get("text") or "").strip()
                    if note:
                        supervisor_notes.append(note[:2000])
                        pending_lab_feedback.append(
                            {
                                "status": "RESEARCHER_STEERING_NOTE",
                                "note": note[:2000],
                                "orchestrator_directive": "Incorporate this note if it is supported by source and lab evidence.",
                            }
                        )
                        self._emit_live(journal_file, f"[SUPERVISOR] steering note received: {note[:220]}")
            if final_status == "STOPPED_BY_RESEARCHER":
                break
            while supervisor_paused:
                time.sleep(1.0)
                for event in supervisor.poll():
                    command = str(event.get("command") or "").strip().lower()
                    if command == "resume":
                        supervisor_paused = False
                        supervisor.write_status(state="RUNNING", run_id=run_id, detail="Resumed by researcher")
                        self._emit_live(journal_file, "[SUPERVISOR] resumed by researcher")
                    elif command == "stop":
                        supervisor_paused = False
                        final_status = "STOPPED_BY_RESEARCHER"
                        supervisor.write_status(state="STOPPED", run_id=run_id, detail="Stopped by researcher")
                        self._emit_live(journal_file, "[SUPERVISOR] stop requested by researcher")
                if final_status == "STOPPED_BY_RESEARCHER":
                    break
            if final_status == "STOPPED_BY_RESEARCHER":
                break
            elapsed_min = (time.monotonic() - started_mono) / 60.0
            if tokens_spent >= self.config.max_tokens_per_run or calls_spent >= self.config.max_llm_calls_per_run:
                final_status = "BUDGET_EXHAUSTED"
                self._emit_live(journal_file, f"[STOP] Budget reached ({tokens_spent} tokens / {calls_spent} calls).")
                break
            turn_timeout = bounded_turn_timeout(
                elapsed_seconds=elapsed_min * 60.0,
                max_duration_minutes=self.config.max_duration_minutes,
                configured_timeout_seconds=self.config.turn_timeout_sec,
            )
            if turn_timeout is None:
                final_status = "MAX_DURATION_REACHED"
                self._emit_live(journal_file, f"[STOP] Max duration {self.config.max_duration_minutes}m reached.")
                break

            active_track_id, active_track_desc = track_plan[min(track_idx, len(track_plan) - 1)]
            active_novelty_mission = novelty_scheduler.choose()
            priority_unread = [
                rf
                for rf in risk_ranked_files
                if str(rf.get("file") or "") in php_file_set and str(rf.get("file") or "") not in read_files_seen
            ]
            unread_files = [str(rf["file"]) for rf in priority_unread] + sorted(
                php_file_set - read_files_seen - {str(rf.get("file") or "") for rf in priority_unread}
            )
            coverage_ratio = (len(read_files_seen & php_file_set) / max(1, len(php_file_set)))
            focus_coverage_ratio = (len(read_files_seen & focus_file_set) / max(1, len(focus_file_set)))

            if round_num == 1:
                # Keep the full lossless atlas on disk (`slices/attack_surface_atlas.json`),
                # but send a compact ~15KB-25KB (~4K-6K token) working view to the LLM so
                # 200K-window free gateways never stall 5-10 minutes ingesting a 300KB turn-1 JSON.
                compact_atlas = {
                    "plugin_slug": atlas.get("plugin_slug"),
                    "plugin_version": atlas.get("plugin_version"),
                    "slicer_status": atlas.get("slicer_status"),
                    "entrypoint_kind_counts": atlas.get("entrypoint_kind_counts"),
                    "total_files": len(atlas.get("files_inventory") or []),
                    "total_entrypoints": len(atlas.get("all_entrypoints") or []),
                    "multi_hop_chains_total": int(atlas.get("multi_hop_chains_total") or 0),
                    "priority_file_risk_map": list(atlas.get("priority_file_risk_map") or [])[:25],
                    "derived_attack_leads": list(atlas.get("derived_attack_leads") or [])[:12],
                    "top_unauth_entrypoints": [
                        {
                            "kind": e.get("kind"),
                            "route": e.get("hook_or_route"),
                            "callback": e.get("callback"),
                            "auth": e.get("default_auth"),
                            "permission_callback": e.get("permission_callback"),
                            "file": e.get("file"),
                            "line": e.get("line"),
                        }
                        for e in (atlas.get("all_entrypoints") or [])
                        if str(e.get("default_auth") or "") in ("unauthenticated", "contributor_or_public", "subscriber", "custom_permission_callback")
                    ][:30],
                    "hook_trust_boundaries": list(atlas.get("hook_trust_boundaries") or [])[:8],
                    "unresolved_surface_leads": list(atlas.get("unresolved_surface_leads") or [])[:10],
                    "top_chain_slices": [
                        {
                            "chain_id": c.get("chain_id"),
                            "sink_class": c.get("sink_class"),
                            "entry_auth": c.get("entry_auth"),
                            "entry_route": c.get("entry_route"),
                            "entry_symbol": c.get("entry_symbol"),
                            "sink_file": c.get("sink_file"),
                            "sink_line": c.get("sink_line"),
                            "priority": c.get("priority"),
                            "weakness_flags": c.get("weakness_flags"),
                            "hops": [
                                {"symbol_id": h.get("symbol_id"), "file": h.get("file"), "line": h.get("line"), "edge_kind": h.get("edge_kind")}
                                for h in (c.get("hops") or [])[:4]
                            ],
                        }
                        for c in (atlas.get("top_chain_slices") or [])[:5]
                        if isinstance(c, dict)
                    ],
                    "novelty_missions_index": [
                        {
                            "mission_id": m.get("mission_id"),
                            "axis": m.get("axis"),
                            "priority": m.get("priority"),
                            "hypothesis": str(m.get("hypothesis") or "")[:180],
                        }
                        for m in (atlas.get("novelty_missions") or [])[:12]
                        if isinstance(m, dict)
                    ],
                    "workflow_plans_index": [
                        {
                            "workflow_id": w.get("workflow_id"),
                            "entity_id": w.get("entity_id"),
                            "priority": w.get("priority"),
                            "hypothesis": str(w.get("hypothesis") or "")[:160],
                        }
                        for w in (atlas.get("workflow_plans") or [])[:10]
                        if isinstance(w, dict)
                    ],
                    "lab_fixtures": atlas.get("lab_fixtures"),
                }
                user_prompt = json.dumps(
                    {
                        "mission": "DEEP_WORDFENCE_ZERO_DAY_RESEARCH",
                        "phase": "STAGE_1_ARCHITECTURE_AND_SURFACE_MAPPING",
                        "round": round_num,
                        "active_track": {"id": active_track_id, "focus": active_track_desc},
                        "active_novelty_mission": active_novelty_mission,
                        "all_tracks": [{"id": tid, "focus": td} for tid, td in RESEARCH_TRACKS],
                        "attack_surface_atlas": compact_atlas,
                        "instructions": (
                            "PHASE 1 (ARCHITECT UNDERSTANDING FIRST): Start by reading the main plugin file, "
                            "highest-risk PHP controllers in `priority_file_risk_map`, and both sides of `active_novelty_mission`. "
                            "Use no more than 6 tool calls in this turn, then return the JSON schema even if the track is incomplete. "
                            "`derived_attack_leads` and `top_chain_slices` list the target's strongest multi-hop trust asymmetries — "
                            "read both sides of the boundary before proposing a concrete benign VerificationSpec experiment. "
                            "Return the exact active mission_id (or workflow_id) in your JSON."
                        ),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            else:
                audit_notebook = {
                    "architecture_notes": architecture_notes[-5:],
                    "completed_tracks": completed_tracks,
                    "coverage": {
                        "files_read": len(read_files_seen & php_file_set),
                        "total_code_files": len(php_file_set),
                        "coverage_ratio": round(coverage_ratio, 3),
                        "focus_files_read": len(read_files_seen & focus_file_set),
                        "focus_code_files": len(focus_file_set),
                        "focus_coverage_ratio": round(focus_coverage_ratio, 3),
                        "target_coverage_ratio": self.config.min_code_coverage_ratio,
                    },
                    "session_rotated": session_rotated_this_round,
                    "recent_dismissed_safely": dismissed_notes[-10:],
                    "verified_files_read_sample": sorted(read_files_seen)[-30:],
                    "lab_probes_so_far": diagnostics["lab_probes"],
                    "recent_experiments": experiments_history[-8:],
                    "top_chain_slices": [
                        {
                            "chain_id": c.get("chain_id"),
                            "sink_class": c.get("sink_class"),
                            "entry_auth": c.get("entry_auth"),
                            "entry_route": c.get("entry_route"),
                            "sink_file": c.get("sink_file"),
                            "sink_line": c.get("sink_line"),
                            "priority": c.get("priority"),
                        }
                        for c in (atlas.get("top_chain_slices") or [])[:5]
                        if isinstance(c, dict)
                    ],
                    "multi_chains_total": int(atlas.get("multi_hop_chains_total") or 0),
                    "top_derived_attack_leads": list(atlas.get("derived_attack_leads") or [])[:10],
                    "top_unauth_entrypoints": [
                        {
                            "kind": e.get("kind"),
                            "route": e.get("hook_or_route"),
                            "callback": e.get("callback"),
                            "auth": e.get("default_auth"),
                        }
                        for e in (atlas.get("all_entrypoints") or [])
                        if str(e.get("default_auth") or "") in ("unauthenticated", "contributor_or_public", "subscriber")
                    ][:15],
                    "priority_unread_files": [
                        {"file": rf.get("file"), "risk_score": rf.get("risk_score")}
                        for rf in priority_unread[:15]
                    ],
                    "other_unread_files": unread_files[:12],
                    "novelty_scheduler": {
                        k: novelty_scheduler.snapshot().get(k)
                        for k in ("axis_attempts", "dismissed_entities", "remaining")
                    },
                }
                if verify_in_lab and diagnostics["lab_probes"] == 0 and round_num >= 2:
                    pending_lab_feedback.append(
                        {
                            "status": "LAB_PROBE_REQUIRED_DIRECTIVE",
                            "orchestrator_directive": (
                                "Zero live Docker lab probes have executed yet. Do not stop at static reading only: "
                                "pick the strongest reachable unauthenticated/subscriber endpoint, dynamic dispatch, "
                                "or cross-component writer from `top_derived_attack_leads` / `top_unauth_entrypoints` / "
                                "`active_novelty_mission`, read both sides if multi-step, and propose at least ONE "
                                "concrete benign VerificationSpec experiment to test live in Docker this round."
                            ),
                        }
                    )
                user_prompt = json.dumps(
                    {
                        "round": round_num,
                        "phase": "STAGE_2_DEEP_TRACING_AND_HYPOTHESIS_REFINEMENT",
                        "elapsed_minutes": round(elapsed_min, 1),
                        "min_duration_minutes": self.config.min_duration_minutes,
                        "remaining_minutes": round(max(0.0, self.config.max_duration_minutes - elapsed_min), 1),
                        "remaining_token_budget": max(0, self.config.max_tokens_per_run - tokens_spent),
                        "active_track": {"id": active_track_id, "focus": active_track_desc},
                        "active_novelty_mission": active_novelty_mission,
                        "audit_notebook": audit_notebook,
                        "lab_experiment_observations": pending_lab_feedback,
                        "instructions": (
                            "Examine `blocking_code_excerpts` and white-box `sf-telemetry.php` trace whenever a probe returned 403/400/no-diff: "
                            "either trace how an unauthenticated/subscriber actor can satisfy or bypass that precondition (`setup_requests`/`nonce_harvest`), "
                            "or dismiss safely with exact `file:line` evidence and systematically read the top `priority_unread_files` to hunt cross-file logic flaws, "
                            "state-machine desyncs, cross-component trust relays, peer asymmetry, `apply_filters` overrides, dynamic dispatch, and file/option/auth boundaries. "
                            "Use `novelty_missions` as adaptive hypotheses, not as proof. For a relay or state-machine mission, "
                            "use `workflow_plans` to preserve step order and state provenance. Do not collapse a three-step "
                            "workflow into a single endpoint probe. "
                            + (
                                "During Holiday Slow-Down (Dec 15 - Jan 15), prioritize probes whose impact hits the 6 accepted High-Threat classes "
                                "(Arbitrary File Upload/Read/Delete, Arbitrary Options Update, RCE, Auth Bypass to Admin, PrivEsc to Admin) — "
                                "record SQLi/SSRF/XSS/IDOR/CSRF observations in `analysis_summary` with `DEFERRED_TO_EXPANDED_SCOPE`. "
                                if self._is_holiday_slowdown()
                                else
                                "FULL WORDFENCE SCOPE ACTIVE (all bugs saved to submit after Jan 15 if non-Holiday): "
                                "PROPOSE AND VERIFY live Docker experiments for ANY real security bug — SQLi (`sql_structure_anomaly`), "
                                "SSRF/Open Redirect (`open_redirect_or_ssrf`), Stored/Reflected XSS (`unescaped_output_reflection`), "
                                "Missing Authorization/IDOR (`authorization_bypass`), Data Exposure (`unauthorized_data_exposure`), "
                                "CSRF (`csrf_state_mutation`), File Upload/Read/Write/Delete (`arbitrary_file_operation`), "
                                "Arbitrary Options Update (`unauthorized_state_mutation`), Auth Bypass/PrivEsc, and RCE/Deser! "
                            )
                            + "If you discover a standalone single-step high-impact bug on a different endpoint during a workflow round, "
                            "omit `workflow_id` (or set `\"standalone\": true`) so the orchestrator runs it in Docker immediately. "
                            "For experiments targeting the scheduled multi_step_workflow, include the exact "
                            "workflow_id, a non-empty verification_spec.setup_requests containing a non-admin attacker step, at least two workflow_variants with different setup order, and a concrete "
                            "verification_spec.counterfactual_control.request. A pure auth bypass may omit the control "
                            "only with a specific counterfactual_justification. "
                            "Return the exact active mission_id or workflow_id in the JSON (and `\"mission_verdict\": \"FALSIFIED\"` if proven unreachable/harmless). "
                            "Use no more than 8 tool calls, then emit one compact JSON object."
                        ),
                    },
                    indent=2,
                    ensure_ascii=False,
                )

            if blind_discovery_mode:
                BlindLeakageGuard.assert_blind_payload(user_prompt, allowed_tools=["read", "grep", "glob"])

            self._emit_live(
                journal_file,
                f"[ROUND {round_num}/{self.config.max_rounds}] Track={active_track_id} | "
                f"ReadFiles={len(read_files_seen)}/{len(php_file_set)} | Elapsed={elapsed_min:.1f}m | Tokens={tokens_spent}",
            )

            resp = self.transport.ask_agentic(
                role="analyst",
                model=self.analyst_model,
                system_prompt=DEEP_INVESTIGATOR_SYSTEM_PROMPT,
                user_prompt=user_prompt,
                cwd=staged_source_dir,
                tools=("read", "grep", "glob"),
                session_dir=store.sessions_dir,
                resume_session=session_file,
                thinking_level=self.config.thinking_level,
                timeout_sec=turn_timeout,
                blind_root=staged_source_dir if blind_discovery_mode else None,
                require_json=True,
                stream_callback=_stream_cb,
            )

            tokens_spent += resp.total_tokens
            calls_spent += 1
            rounds_in_session += 1
            session_rotated_this_round = False
            if resp.session_path:
                session_file = Path(resp.session_path)
            actual_read_files_this_turn = self._extract_read_files(resp.tool_calls)
            read_files_seen.update(actual_read_files_this_turn)

            if resp.parsed_json is not None and not _valid_deep_round_payload(resp.parsed_json):
                diagnostics["agent_schema_rejections"] += 1
                resp = replace(
                    resp,
                    parsed_json=None,
                    error="Agent output JSON valid secara sintaks tetapi tidak memenuhi schema deep-round.",
                )

            elapsed_before_conclusion = (time.monotonic() - started_mono) / 60.0
            conclusion_timeout = bounded_turn_timeout(
                elapsed_seconds=elapsed_before_conclusion * 60.0,
                max_duration_minutes=self.config.max_duration_minutes,
                configured_timeout_seconds=min(int(turn_timeout), 120),
                safety_seconds=5,
            )
            can_conclude = conclusion_timeout is not None and conclusion_timeout >= 15
            if (
                resp.parsed_json is None
                and not resp.fatal_gateway_error
                and session_file is not None
                and can_conclude
            ):
                # The turn was cut off (usually a slow model still reading) before it emitted its JSON.
                # Ask once, tool-free, for the conclusion: the code has already been read, so the work is
                # converted into a structured result instead of being thrown away.
                self._emit_live(journal_file, "  [CONCLUSION] turn produced no JSON; requesting a tool-free summary")
                diagnostics["agent_conclusion_attempts"] += 1
                conclusion_prompt = json.dumps(
                    {
                        "mission": "CONCLUDE_NOW",
                        "round": round_num,
                        "active_track": {"id": active_track_id, "focus": active_track_desc},
                        "instructions": (
                            "DO NOT call any tools. Using ONLY the code you have already read in this session, "
                            "return the required final JSON object now (track, track_status, analysis_summary, "
                            "files_examined, dismissed_safely, experiments, next_plan). If nothing is provably "
                            "vulnerable, return track_status=COMPLETE with file:line evidence for each dismissed "
                            "surface. Output one JSON object and nothing else."
                        ),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
                concl_resp = self.transport.ask_agentic(
                    role="analyst",
                    model=self.analyst_model,
                    system_prompt=DEEP_INVESTIGATOR_SYSTEM_PROMPT,
                    user_prompt=conclusion_prompt,
                    cwd=staged_source_dir,
                    tools=(),
                    session_dir=store.sessions_dir,
                    resume_session=session_file,
                    thinking_level=self.config.thinking_level,
                    timeout_sec=conclusion_timeout,
                    blind_root=staged_source_dir if blind_discovery_mode else None,
                    require_json=True,
                    stream_callback=_stream_cb,
                )
                calls_spent += 1
                tokens_spent += concl_resp.total_tokens
                if concl_resp.session_path:
                    session_file = Path(concl_resp.session_path)
                if concl_resp.parsed_json is not None and _valid_deep_round_payload(concl_resp.parsed_json):
                    # Preserve the original round's native read/grep/glob traces, thinking, and usage
                    # instead of overwriting them with the tool-free conclusion retry response.
                    merged_tools = tuple(resp.tool_calls) + tuple(concl_resp.tool_calls)
                    merged_thinking = "\n\n".join(
                        t for t in (resp.thinking_text, concl_resp.thinking_text) if t and t.strip()
                    )
                    resp = replace(
                        concl_resp,
                        tool_calls=merged_tools,
                        thinking_text=merged_thinking,
                        input_tokens=resp.input_tokens + concl_resp.input_tokens,
                        output_tokens=resp.output_tokens + concl_resp.output_tokens,
                        total_tokens=resp.total_tokens + concl_resp.total_tokens,
                    )
                    diagnostics["agent_conclusion_successes"] += 1
                    self._emit_live(journal_file, "  [CONCLUSION] recovered a structured result")
                else:
                    if concl_resp.parsed_json is not None:
                        diagnostics["agent_schema_rejections"] += 1
                        concl_resp = replace(
                            concl_resp,
                            parsed_json=None,
                            error="Conclusion JSON valid secara sintaks tetapi tidak memenuhi schema deep-round.",
                        )
                    self._emit_live(journal_file, f"  [CONCLUSION] failed: {concl_resp.error}")

            # A timed-out tool turn may still have produced useful file reads.
            # Keep the session moving with a neutral structured checkpoint
            # instead of spending every remaining round on JSON retries.  No
            # experiment is synthesized here, so this cannot create a finding
            # without an explicit model proposal and oracle proof.
            parsed_round = resp.parsed_json
            if parsed_round is None and not resp.fatal_gateway_error and resp.tool_calls:
                diagnostics["agent_timeout_checkpoints"] += 1
                recovered_files = self._extract_read_files(resp.tool_calls)
                parsed_round = {
                    "track": active_track_id,
                    "track_status": "IN_PROGRESS",
                    "analysis_summary": (
                        f"Agent turn timed out after partial exploration. Preserved {len(recovered_files)} "
                        "read-file traces for the next round."
                    ),
                    "files_examined": sorted(recovered_files),
                    "dismissed_safely": [],
                    "experiments": [],
                    "next_plan": "Continue from the preserved session and emit a compact JSON result after the next bounded tool slice.",
                }
                self._emit_live(journal_file, "  [RECOVERED] preserved partial tool trace as an IN_PROGRESS checkpoint")

            if resp.fatal_gateway_error or parsed_round is None:
                self._record_call(
                    store,
                    run_id=run_id,
                    slice_id=f"DEEP-R{round_num:03d}-{active_track_id}",
                    hypothesis_id=None,
                    resp=resp,
                    decision="DEEP_ERROR",
                )
                self._emit_live(journal_file, f"[ERROR] Round {round_num}: {resp.error}")
                if resp.fatal_gateway_error:
                    final_status = "GATEWAY_ERROR_PAUSED"
                    break
                # A timed-out or empty round is recoverable: the session is kept and the agent is told to
                # answer more concisely. Only repeated empty rounds end the audit.
                empty_rounds += 1
                if empty_rounds >= 3:
                    final_status = "NO_AGENT_OUTPUT"
                    self._emit_live(
                        journal_file,
                        f"[STOP] {empty_rounds} consecutive rounds produced no usable agent output.",
                    )
                    break
                pending_lab_feedback = [
                    {
                        "error": resp.error or "No valid JSON returned; retry cleanly.",
                        "orchestrator_directive": (
                            "Your previous turn produced no final JSON object (it may have been cut off). "
                            "Do not restart the analysis: reply now with ONE compact JSON object containing the "
                            "required keys, and keep tool use to the essentials."
                        ),
                    }
                ]
                continue
            empty_rounds = 0

            parsed = parsed_round
            assert parsed is not None
            diagnostics["agent_json_rounds"] += 1
            if resp.parsed_json is not None:
                diagnostics["agent_valid_json_rounds"] += 1
            pending_lab_feedback = []
            active_mission_id = str((active_novelty_mission or {}).get("mission_id") or "").strip()
            claimed_mission_id = str(parsed.get("mission_id") or parsed.get("workflow_id") or "").strip()
            mission_ack_valid = not active_mission_id or claimed_mission_id == active_mission_id
            if active_mission_id and not mission_ack_valid:
                diagnostics["mission_ack_rejections"] += 1
                pending_lab_feedback.append(
                    {
                        "status": "NOVELTY_MISSION_NOT_ACKNOWLEDGED",
                        "active_mission_id": active_mission_id,
                        "claimed_mission_id": claimed_mission_id,
                        "orchestrator_directive": (
                            "The active novelty mission was not acknowledged. Continue the scheduled workflow and "
                            "return its exact mission_id or workflow_id before marking this track COMPLETE."
                        ),
                    }
                )
            round_call = self._record_call(
                store,
                run_id=run_id,
                slice_id=f"DEEP-R{round_num:03d}-{active_track_id}",
                hypothesis_id=None,
                resp=resp,
                decision=str(parsed.get("track_status") or "IN_PROGRESS"),
            )

            # `files_examined` is an agent report, not proof that a file was opened.
            # Coverage is based only on native `read` tool traces. This prevents a
            # model from completing an audit by claiming it inspected the source.
            claimed_files = {
                fe.strip().replace("\\", "/").lstrip("./")
                for fe in (parsed.get("files_examined") or [])
                if isinstance(fe, str) and fe.strip()
            }
            unverified_claims = sorted(claimed_files - read_files_seen)
            if unverified_claims:
                diagnostics["unverified_file_claims"] += len(unverified_claims)
                pending_lab_feedback.append(
                    {
                        "status": "UNVERIFIED_FILE_CLAIMS",
                        "files": unverified_claims[:20],
                        "orchestrator_directive": (
                            "Do not count a file as examined until a native read tool call for that exact relative "
                            "path appears in the tool trace. Read the listed files before marking the track COMPLETE."
                        ),
                    }
                )

            latest_analysis = str(parsed.get("analysis_summary") or "").strip()
            if latest_analysis:
                self._emit_live(journal_file, f"  [ANALYSIS] {latest_analysis[:360]}")
                architecture_notes.append(f"R{round_num} ({active_track_id}): {latest_analysis[:360]}")

            for ds in parsed.get("dismissed_safely") or []:
                if isinstance(ds, dict):
                    dismissed_notes.append(ds)

            with traces_jsonl.open("a", encoding="utf-8") as tj:
                tj.write(
                    json.dumps(
                        {
                            "timestamp": _utc_now_iso(),
                            "round": round_num,
                            "track": active_track_id,
                            "call_id": round_call.call_id,
                            "thinking": resp.thinking_text,
                            "tool_calls": list(resp.tool_calls),
                            "parsed_json": parsed,
                            "tokens": resp.total_tokens,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )

            proposed_experiments = [e for e in (parsed.get("experiments") or []) if isinstance(e, dict)][:4]
            parsed_mission_id = str(parsed.get("mission_id") or "").strip()
            if not parsed_mission_id:
                parsed_mission_id = str(parsed.get("workflow_id") or "").strip()
            if not parsed_mission_id and proposed_experiments:
                parsed_mission_id = str(proposed_experiments[0].get("mission_id") or proposed_experiments[0].get("workflow_id") or "").strip()
            round_executed_experiments = 0
            round_outcome = "no_signal"
            declared_mission_verdict = str(parsed.get("mission_verdict") or "").strip().lower()

            for e_idx, exp in enumerate(proposed_experiments, start=1):
                lead_id = str(exp.get("lead_id") or f"R{round_num:02d}-E{e_idx}")
                hyp_id = f"H-D{round_num:02d}{e_idx:02d}-{uuid.uuid4().hex[:6]}"
                violated_inv = str(exp.get("violated_invariant") or "unauthorized_state_mutation").strip()
                title = str(exp.get("title") or f"{resolved_slug} - {lead_id}").strip()
                root_cause = str(exp.get("root_cause_summary") or latest_analysis or title).strip()
                sev_tier = str(exp.get("severity_tier") or "HIGH").strip().upper()
                if sev_tier not in ("CRITICAL", "HIGH", "MEDIUM"):
                    sev_tier = "HIGH"

                # Enforce the strict multi-step workflow contract when this experiment targets the active
                # workflow mission, while never blocking an independent high-impact single-step finding
                # discovered on another endpoint during the same round.
                active_wf_id = str((active_novelty_mission or {}).get("mission_id") or "").strip()
                exp_targets_workflow = bool(
                    isinstance(active_novelty_mission, dict)
                    and str(active_novelty_mission.get("axis") or "") == "multi_step_workflow"
                    and not bool(exp.get("standalone"))
                    and (
                        str(exp.get("workflow_id") or "").strip() == active_wf_id
                        or str(exp.get("mission_id") or "").strip() == active_wf_id
                        or (
                            bool(exp.get("workflow_id"))
                        )
                        or (
                            not str(exp.get("workflow_id") or "").strip()
                            and not str(exp.get("mission_id") or "").strip()
                            and isinstance((exp.get("verification_spec") or {}).get("setup_requests"), list)
                            and bool((exp.get("verification_spec") or {}).get("setup_requests"))
                        )
                    )
                )
                workflow_contract_error = (
                    _workflow_contract_error(exp, active_novelty_mission) if exp_targets_workflow else None
                )
                if workflow_contract_error:
                    diagnostics["workflow_contract_rejections"] += 1
                    self._emit_live(journal_file, f"  [WORKFLOW CONTRACT] {lead_id}: {workflow_contract_error}")
                    pending_lab_feedback.append(
                        {
                            "lead_id": lead_id,
                            "status": "WORKFLOW_CONTRACT_REJECTED",
                            "active_workflow_id": str((active_novelty_mission or {}).get("mission_id") or ""),
                            "error": workflow_contract_error,
                            "orchestrator_directive": (
                                "Honor the scheduled writer→state→reader workflow. Re-emit this lead with the "
                                "exact workflow_id, a non-empty setup_requests list, and a valid "
                                "counterfactual_control.request before asking the lab to run it."
                            ),
                        }
                    )
                    continue

                try:
                    vspec_obj = normalize_verification_spec_dict(
                        exp.get("verification_spec") or {},
                        hypothesis_id=hyp_id,
                        plugin_slug=resolved_slug,
                        violated_invariant=violated_inv,
                        strict_assertions=True,
                    )
                except (SpecValidationError, ValueError) as exc:
                    self._emit_live(journal_file, f"  [SPEC INVALID] {lead_id}: {exc}")
                    pending_lab_feedback.append(
                        {"lead_id": lead_id, "status": "SPEC_INVALID", "error": str(exc)}
                    )
                    continue

                # Avoid spending another lab replay on an identical proposal. The
                # investigator receives a deterministic pivot instruction instead.
                spec_fingerprint = hashlib.sha256(
                    json.dumps(
                        {
                            "actor": vspec_obj.actor,
                            "setup_requests": vspec_obj.setup_requests,
                            "probe_request": vspec_obj.probe_request,
                            "baseline_request": vspec_obj.baseline_request,
                            "readback_request": vspec_obj.readback_request,
                            "nonce_harvest": vspec_obj.nonce_harvest,
                            "counterfactual_control": vspec_obj.counterfactual_control,
                            "workflow_variants": vspec_obj.workflow_variants,
                            "assertions": vspec_obj.assertions,
                        },
                        sort_keys=True,
                        ensure_ascii=False,
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).hexdigest()
                if spec_fingerprint in experiment_fingerprints:
                    diagnostics["duplicate_experiments_skipped"] += 1
                    pending_lab_feedback.append(
                        {
                            "lead_id": lead_id,
                            "status": "DUPLICATE_EXPERIMENT_SKIPPED",
                            "orchestrator_directive": (
                                "This exact verification spec already ran. Do not repeat it. Change the actor, "
                                "precondition, parameter boundary, or trace a different sink."
                            ),
                        }
                    )
                    continue
                experiment_fingerprints.add(spec_fingerprint)
                if pivot_pending:
                    diagnostics["adaptive_pivots"] += 1
                    pivot_pending = False

                if exp_targets_workflow:
                    diagnostics["workflow_experiments_accepted"] += 1
                    if vspec_obj.counterfactual_control:
                        diagnostics["workflow_counterfactual_controls"] += 1

                if not verify_in_lab:
                    pending_lab_feedback.append(
                        {"lead_id": lead_id, "status": "SKIPPED_NO_LAB"}
                    )
                    continue

                self._emit_live(
                    journal_file,
                    f"  [LAB TEST] {lead_id} -> actor={vspec_obj.actor} "
                    f"{vspec_obj.probe_request.get('method', 'GET')} {vspec_obj.probe_request.get('path')}",
                )
                try:
                    obs = self.oracle.run_single_experiment(vspec_obj)
                except Exception as exc:  # noqa: BLE001 - per-experiment isolation boundary
                    # One malformed experiment must never abort a multi-hour audit (and leave a dangling
                    # RUNNING row in the ledger): record it as a lab error and refine the lead instead.
                    self._emit_live(journal_file, f"  [LAB ERROR] {lead_id}: {type(exc).__name__}: {exc}")
                    pending_lab_feedback.append(
                        {
                            "lead_id": lead_id,
                            "status": "LAB_EXEC_ERROR",
                            "error": f"{type(exc).__name__}: {exc}",
                            "instruction": (
                                "The experiment definition was rejected by the oracle. Re-emit it with a "
                                "complete verification_spec (nonce_harvest needs page_path + extract_regex + "
                                "param_name; every assertion must be explicit)."
                            ),
                        }
                    )
                    continue

                round_executed_experiments += 1
                if obs.get("violated"):
                    round_outcome = "candidate_violation"

                strategy_feedback = classify_lab_observation(obs)
                feedback_class = str(strategy_feedback.get("classification") or "no_signal")
                feedback_counts = diagnostics["lab_feedback_classifications"]
                feedback_counts[feedback_class] = int(feedback_counts.get(feedback_class, 0)) + 1
                if not obs.get("violated"):
                    pivot_pending = True
                    diagnostics["adaptive_pivot_opportunities"] += 1
                experiments_history.append(
                    {
                        "lead_id": lead_id,
                        "actor": vspec_obj.actor,
                        "path": vspec_obj.probe_request.get("path"),
                        "http_status": obs["http_probe"]["status_code"],
                        "violated": obs["violated"],
                        "signals": obs["signals"],
                        "strategy_feedback": strategy_feedback,
                    }
                )
                diagnostics["lab_probes"] += 1
                if obs["violated"]:
                    diagnostics["lab_violations"] += 1
                self._emit_live(
                    journal_file,
                    f"  [LAB OBS] {lead_id}: HTTP {obs['http_probe']['status_code']} | "
                    f"violated={obs['violated']} | signals={obs['signals']} | "
                    f"caps={len(obs['telemetry_summary'].get('capability_checks', []))} | "
                    f"nonces={len(obs['telemetry_summary'].get('nonce_checks', []))}",
                )
                blocking_excerpts = (
                    []
                    if obs["violated"]
                    else extract_telemetry_blocking_excerpts(
                        staged_source_dir,
                        resolved_slug,
                        obs["telemetry_summary"],
                    )
                )
                pending_lab_feedback.append(
                    {
                        "lead_id": lead_id,
                        "violated_in_single_probe": obs["violated"],
                        "signals": obs["signals"],
                        "http_probe": obs["http_probe"],
                        "http_readback": obs["http_readback"],
                        "telemetry_summary": obs["telemetry_summary"],
                        "blocking_code_excerpts": blocking_excerpts,
                        "state_diff": obs["state_diff"],
                        "strategy_feedback": strategy_feedback,
                    }
                )

                if not obs["violated"]:
                    continue

                tmeta = load_target_meta(store.engagement_dir)
                t_installs = tmeta.get("active_installs")
                t_closed = bool(tmeta.get("is_closed"))
                pre_cand = {
                    "violated_invariant": violated_inv,
                    "verification_spec": {
                        "actor": vspec_obj.actor,
                        "assertions": vspec_obj.assertions,
                        "probe_request": vspec_obj.probe_request,
                        "readback_request": vspec_obj.readback_request,
                    },
                    "oracle": {"passed": True, "detail": {"signals": obs.get("signals") or []}},
                }
                cvss_pre = derive_cvss31_for_finding(pre_cand)
                elig_pre = WordfenceEligibilityGate.evaluate(
                    pre_cand,
                    cvss_base_score=cvss_pre.base_score,
                    active_installs=int(t_installs) if t_installs is not None else None,
                    is_closed=t_closed,
                    holiday_slowdown=self._is_holiday_slowdown(),
                )
                if not elig_pre.eligible:
                    diagnostics["eligibility_rejections"] += 1
                    self._emit_live(
                        journal_file,
                        f"  [ELIGIBILITY REJECT] {lead_id} ({elig_pre.rejection_code}): {elig_pre.reasons}",
                    )
                    pending_lab_feedback.append(
                        {
                            "lead_id": lead_id,
                            "status": "WORDFENCE_ELIGIBILITY_REJECTED",
                            "rejection_code": elig_pre.rejection_code,
                            "reasons": elig_pre.reasons,
                            "instruction": "Pivot away from PR:H / noise / low-impact targets toward unauthenticated or subscriber vulnerabilities.",
                        }
                    )
                    continue

                # Candidate triggered a bounty-eligible security invariant -> Formal Skeptic + >=2x Proof Replay!
                store.create_hypothesis(
                    hypothesis_id=hyp_id,
                    run_id=run_id,
                    slice_id=f"DEEP-R{round_num:03d}-{lead_id}",
                    plugin_slug=resolved_slug,
                    plugin_version=resolved_ver,
                    track=violated_inv,
                    severity_tier=sev_tier,
                    priority_score=90.0 if sev_tier == "CRITICAL" else 78.0,
                    title=title,
                    violated_invariant=violated_inv,
                    root_cause_summary=root_cause,
                    entrypoint={
                        "kind": "deep_agentic_lead",
                        "hook_or_route": vspec_obj.probe_request.get("path"),
                        "callback": str(exp.get("target_symbol") or lead_id),
                    },
                    call_chain=[str(exp.get("target_symbol") or lead_id)],
                    verification_spec={
                        "hypothesis_id": vspec_obj.hypothesis_id,
                        "plugin_slug": vspec_obj.plugin_slug,
                        "invariant_class": vspec_obj.invariant_class,
                        "actor": vspec_obj.actor,
                        "setup_requests": vspec_obj.setup_requests,
                        "probe_request": vspec_obj.probe_request,
                        "baseline_request": vspec_obj.baseline_request,
                        "readback_request": vspec_obj.readback_request,
                        "nonce_harvest": vspec_obj.nonce_harvest,
                        "counterfactual_control": vspec_obj.counterfactual_control,
                        "workflow_variants": vspec_obj.workflow_variants,
                        "assertions": vspec_obj.assertions,
                        "min_replays": vspec_obj.min_replays,
                        "snapshot_name": vspec_obj.snapshot_name,
                    },
                    analyst_call_id=round_call.call_id,
                    analyst_model=self.analyst_model,
                    initial_status=STATUS_PENDING,
                )
                diagnostics["formal_hypotheses"] += 1

                active_spec = vspec_obj
                if enable_skeptic:
                    skeptic_prompt = json.dumps(
                        {
                            "blind_discovery_mode": blind_discovery_mode,
                            "plugin_slug": resolved_slug,
                            "lab_fixtures": fixtures,
                            "single_lab_observation": obs,
                            "claimed_violation": {
                                "severity_tier": sev_tier,
                                "violated_invariant": violated_inv,
                                "target_symbol": exp.get("target_symbol"),
                                "verification_spec": store.get_hypothesis(hyp_id)["verification_spec"],
                            },
                            "instructions": (
                                "Inspect the actual PHP source files in `.` with `read`/`grep` independently. "
                                "Challenge whether any capability/nonce/ownership check or benign feature explains the observed mutation. "
                                "Return APPROVE_FOR_ORACLE (with optional refined_verification_spec) or REJECT_FALSE_POSITIVE."
                            ),
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                    if blind_discovery_mode:
                        BlindLeakageGuard.assert_blind_payload(skeptic_prompt, allowed_tools=["read", "grep", "glob"])

                    skeptic_elapsed = (time.monotonic() - started_mono)
                    skeptic_timeout = bounded_turn_timeout(
                        elapsed_seconds=skeptic_elapsed,
                        max_duration_minutes=self.config.max_duration_minutes,
                        configured_timeout_seconds=min(int(turn_timeout), int(self.config.turn_timeout_sec)),
                        safety_seconds=5,
                    )
                    if skeptic_timeout is None:
                        diagnostics["agent_timeout_checkpoints"] += 1
                        pending_lab_feedback.append(
                            {
                                "lead_id": lead_id,
                                "status": "SKEPTIC_DEFERRED_DEADLINE",
                                "orchestrator_directive": (
                                    "The run deadline was reached before independent review. Keep this lead pending "
                                    "for a resumed audit and do not treat it as clean."
                                ),
                            }
                        )
                        continue

                    sk_resp = self.transport.ask_agentic(
                        role="skeptic",
                        model=self.skeptic_model,
                        system_prompt=SKEPTIC_SYSTEM_PROMPT,
                        user_prompt=skeptic_prompt,
                        cwd=staged_source_dir,
                        tools=("read", "grep", "glob"),
                        session_dir=store.sessions_dir,
                        resume_session=None,
                        thinking_level=self.config.thinking_level,
                        timeout_sec=skeptic_timeout,
                        blind_root=staged_source_dir if blind_discovery_mode else None,
                        require_json=True,
                        stream_callback=_stream_cb,
                    )
                    tokens_spent += sk_resp.total_tokens
                    calls_spent += 1

                    if sk_resp.fatal_gateway_error or sk_resp.parsed_json is None:
                        self._record_call(
                            store,
                            run_id=run_id,
                            slice_id=f"DEEP-R{round_num:03d}-{lead_id}",
                            hypothesis_id=hyp_id,
                            resp=sk_resp,
                            decision="SKEPTIC_ERROR",
                        )
                        # Keep hypothesis PENDING instead of falsely labeling an infra/gateway error as
                        # REJECT_FALSE_POSITIVE (anti-false-clean integrity invariant).
                        pending_lab_feedback.append(
                            {
                                "lead_id": lead_id,
                                "skeptic_verdict": "SKEPTIC_ERROR",
                                "hypothesis_id": hyp_id,
                                "reasons": [sk_resp.error or "Skeptic did not return valid JSON"],
                                "orchestrator_directive": "Skeptic failed due to transport/JSON error. Hypothesis remains PENDING — do not dismiss it as safe.",
                            }
                        )
                        continue

                    try:
                        sk_dec = parse_skeptic_decision(
                            sk_resp.parsed_json,
                            hypothesis_id=hyp_id,
                            plugin_slug=resolved_slug,
                            violated_invariant=violated_inv,
                        )
                    except SpecValidationError as exc:
                        self._record_call(
                            store,
                            run_id=run_id,
                            slice_id=f"DEEP-R{round_num:03d}-{lead_id}",
                            hypothesis_id=hyp_id,
                            resp=sk_resp,
                            decision="SKEPTIC_PARSE_ERROR",
                        )
                        pending_lab_feedback.append(
                            {
                                "lead_id": lead_id,
                                "skeptic_verdict": "SKEPTIC_PARSE_ERROR",
                                "hypothesis_id": hyp_id,
                                "reasons": [str(exc)],
                                "orchestrator_directive": "Skeptic output failed schema validation. Hypothesis remains PENDING.",
                            }
                        )
                        continue

                    sk_call = self._record_call(
                        store,
                        run_id=run_id,
                        slice_id=f"DEEP-R{round_num:03d}-{lead_id}",
                        hypothesis_id=hyp_id,
                        resp=sk_resp,
                        decision=sk_dec.decision,
                    )
                    store.record_skeptic_review(
                        hyp_id,
                        skeptic_call_id=sk_call.call_id,
                        skeptic_model=self.skeptic_model,
                        decision=sk_dec.decision,
                        reasons=sk_dec.reasons,
                        refined_verification_spec=sk_dec.refined_spec_raw,
                    )
                    self._emit_live(journal_file, f"  [SKEPTIC] {hyp_id}: {sk_dec.decision} ({sk_dec.reasons[:1]})")
                    if sk_dec.decision != "APPROVE_FOR_ORACLE":
                        diagnostics["skeptic_rejections"] += 1
                        pending_lab_feedback.append(
                            {
                                "lead_id": lead_id,
                                "skeptic_rejected": sk_dec.reasons,
                                "instruction": "Address the skeptic's code objection or discard this lead.",
                            }
                        )
                        continue
                    diagnostics["skeptic_approvals"] += 1
                    if sk_dec.refined_spec is not None:
                        active_spec = sk_dec.refined_spec

                # Deterministic >=2x clean-reset verification replay
                store.mark_verifying(hyp_id)
                try:
                    oracle_res = self.oracle.verify(active_spec, evidence_root=store.evidence_dir)
                except (SwampFenceError, ValueError) as exc:
                    diagnostics["oracle_errors"] += 1
                    store.record_non_confirmed_outcome(hyp_id, status=STATUS_ERROR, reason=str(exc))
                    self._emit_live(journal_file, f"  [ORACLE ERROR] {hyp_id}: {exc}")
                    continue

                if exp_targets_workflow:
                    diagnostics["replay_variants_exercised"] += len(active_spec.workflow_variants)

                if oracle_res.passed:
                    diagnostics["oracle_passes"] += 1
                    if active_spec.actor in UNPRIVILEGED_ACTORS:
                        diagnostics["attacker_origin_valid_confirmations"] += 1
                    tmeta = load_target_meta(store.engagement_dir)
                    t_installs = int(tmeta["active_installs"]) if tmeta.get("active_installs") is not None else None
                    t_closed = bool(tmeta.get("is_closed"))
                    try:
                        promoted = store.promote_confirmed(
                            hyp_id,
                            oracle_res,
                            active_installs=t_installs,
                            is_closed=t_closed,
                            holiday_slowdown=self._is_holiday_slowdown(),
                        )
                    except InvariantViolationError as exc:
                        self._emit_live(journal_file, f"  [PROMOTE REJECT] {hyp_id}: {exc}")
                        pending_lab_feedback.append(
                            {
                                "lead_id": lead_id,
                                "status": STATUS_OUT_OF_SCOPE,
                                "error": str(exc),
                            }
                        )
                        continue
                    WordfenceDossierGenerator().write_dossier(
                        promoted,
                        store.reports_dir,
                        active_installs=t_installs,
                        is_closed=t_closed,
                        holiday_slowdown=self._is_holiday_slowdown(),
                    )
                    self._emit_live(
                        journal_file,
                        f"  [CONFIRMED FINDING] {hyp_id}: {title} | Signals={oracle_res.signals} | "
                        f"ManifestSHA={oracle_res.manifest_sha256[:12]}",
                    )
                else:
                    diagnostics["oracle_rejections"] += 1
                    fail_st = STATUS_INCONSISTENT if oracle_res.verdict == "INCONSISTENT_REPLAY" else STATUS_SAFE_OR_BLOCKED
                    store.record_non_confirmed_outcome(hyp_id, status=fail_st, oracle_result=oracle_res)
                    self._emit_live(journal_file, f"  [ORACLE REJECT] {hyp_id}: {oracle_res.verdict}")
                    pending_lab_feedback.append(
                        {"lead_id": lead_id, "oracle_verdict": oracle_res.verdict, "signals": oracle_res.signals}
                    )

            analysis_lower = latest_analysis.lower()
            mission_explicitly_falsified = (
                declared_mission_verdict in {"falsified", "safe", "dismissed", "unreachable"}
                or (
                    mission_ack_valid
                    and round_executed_experiments == 0
                    and any(tok in analysis_lower for tok in ("falsified", "unreachable by unauth", "no attacker-controlled state"))
                )
            )
            entity_unreachable = any(
                tok in analysis_lower
                for tok in (
                    "has no backing",
                    "no backing table",
                    "does not exist",
                    "non-existent table",
                    "nonexistent table",
                    "not a real table",
                    "synthetic entity",
                )
            )
            effective_mission_outcome = (
                "falsified"
                if (round_outcome == "no_signal" and mission_explicitly_falsified)
                else round_outcome
            )
            prev_dismissed_entities = len(novelty_scheduler.dismissed_entities)
            novelty_scheduler.observe(
                mission_id=parsed_mission_id or None,
                track_status=str(parsed.get("track_status") or "IN_PROGRESS"),
                experiment_count=round_executed_experiments,
                outcome=effective_mission_outcome,
                acknowledged=mission_ack_valid,
                entity_unreachable=entity_unreachable,
            )
            if len(novelty_scheduler.dismissed_entities) > prev_dismissed_entities:
                diagnostics["entities_dismissed"] = len(novelty_scheduler.dismissed_entities)
                self._emit_live(
                    journal_file,
                    f"  [ENTITY DISMISSED] retired sibling missions for unreachable/exhausted entity "
                    f"(total={diagnostics['entities_dismissed']})",
                )

            # Advance tracks cleanly & enforce strict Codebase Coverage Gate (prevent 20-minute superficial exits)
            track_done = (
                str(parsed.get("track_status") or "").upper() == "COMPLETE"
                and bool(claimed_files & read_files_seen)
                and not unverified_claims
                and mission_ack_valid
            )
            if str(parsed.get("track_status") or "").upper() == "COMPLETE" and not track_done:
                pending_lab_feedback.append(
                    {
                        "status": "TRACK_COMPLETION_HELD",
                        "orchestrator_directive": (
                            "Track completion was held because the claimed file evidence was not fully backed by "
                            "native read traces. Continue reading the unresolved files and return IN_PROGRESS."
                        ),
                    }
                )
            if track_done and active_track_id not in completed_tracks:
                completed_tracks.append(active_track_id)
                next_track_id = str(parsed.get("next_track") or "").strip()
                next_track_focus = str(parsed.get("next_track_focus") or "").strip()
                if (
                    next_track_id
                    and len(track_plan) < len(RESEARCH_TRACKS) + 2
                    and next_track_id not in {track_id for track_id, _ in track_plan}
                ):
                    track_plan.insert(
                        min(track_idx + 1, len(track_plan)),
                        (
                            next_track_id[:80],
                            next_track_focus[:500]
                            or "Plugin-specific subsystem surfaced by the investigator. Trace its trust boundary and prove or falsify the lead.",
                        ),
                    )
                if track_idx < len(track_plan) - 1:
                    track_idx += 1

            # Rotate OMP JSONL session before hitting 200K context rot (e.g. zen models).
            rotate_reason = ""
            if track_done:
                rotate_reason = "track_complete"
            elif resp.input_tokens >= MAX_SESSION_INPUT_TOKENS:
                rotate_reason = f"input_tokens={resp.input_tokens}"
            elif rounds_in_session >= MAX_ROUNDS_PER_SESSION:
                rotate_reason = f"rounds_in_session={rounds_in_session}"
            if rotate_reason and session_file is not None:
                session_file = None
                rounds_in_session = 0
                session_rotated_this_round = True
                diagnostics["session_rotations"] += 1
                self._emit_live(
                    journal_file,
                    f"  [SESSION ROTATE] starting fresh 200K-clean context ({rotate_reason}, total={diagnostics['session_rotations']})",
                )

            next_plan = str(parsed.get("next_plan") or "").strip().upper()
            all_tracks_done = len(completed_tracks) >= len(track_plan)
            elapsed_now_min = (time.monotonic() - started_mono) / 60.0
            coverage_now = len(read_files_seen & php_file_set) / max(1, len(php_file_set))
            focus_coverage_now = len(read_files_seen & focus_file_set) / max(1, len(focus_file_set))
            high_risk_remaining = [
                rf["file"]
                for rf in risk_ranked_files
                if float(rf.get("risk_score") or 0.0) >= 8.0
                and str(rf.get("file") or "") in php_file_set
                and not _is_vendor_or_noise_path(str(rf.get("file") or ""))
                and str(rf.get("file") or "") not in read_files_seen
            ]
            coverage_met = (
                (len(focus_file_set) <= 1 and len(read_files_seen) >= 1)
                or (focus_coverage_now >= self.config.min_code_coverage_ratio and not high_risk_remaining)
            )

            audit_state_file.write_text(
                json.dumps(
                    {
                        "run_id": run_id,
                        "round": round_num,
                        "elapsed_minutes": round(elapsed_now_min, 2),
                        "coverage_ratio": round(coverage_now, 3),
                        "focus_coverage_ratio": round(focus_coverage_now, 3),
                        "focus_files_total": len(focus_file_set),
                        "files_read": sorted(read_files_seen),
                        "high_risk_unread": high_risk_remaining[:30],
                        "completed_tracks": completed_tracks,
                        "architecture_notes": architecture_notes,
                        "diagnostics": diagnostics,
                        "novelty_scheduler": novelty_scheduler.snapshot(),
                    },
                    indent=2,
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            # Do not allow premature exit while uninvestigated high-value multi-hop chains remain
            # OR zero live lab probes executed on a plugin that has unguarded chains/leads.
            unclosed_multi_hop = [
                m["mission_id"]
                for m in (novelty_scheduler.missions or [])
                if str(m.get("axis") or "") in ("multi_hop_chain", "cross_component_trust_relay")
                and str(m.get("mission_id") or "") not in (novelty_scheduler.completed | novelty_scheduler.dismissed)
            ]
            chains_exhausted = (not unclosed_multi_hop) or (diagnostics["lab_probes"] > 0 and len(unclosed_multi_hop) <= 2)
            full_code_exhausted = (
                coverage_now >= 0.98
                and focus_coverage_now >= 1.0
                and not high_risk_remaining
                and diagnostics["lab_probes"] >= 1
                and len(completed_tracks) >= 4
                and (chains_exhausted or round_num >= 24)
            )
            if (
                (all_tracks_done and coverage_met and chains_exhausted)
                or full_code_exhausted
            ) and (not pending_lab_feedback) and elapsed_now_min >= self.config.min_duration_minutes:
                final_status = "COMPLETED"
                reason_tag = "All tracks" if all_tracks_done else f"Full code exhaustion ({len(completed_tracks)}/{len(track_plan)} tracks)"
                self._emit_live(
                    journal_file,
                    f"[DEEP DONE] {reason_tag} + {focus_coverage_now:.0%} focus coverage ({coverage_now:.0%} raw) completed in {elapsed_now_min:.1f}m.",
                )
                break

            if (next_plan == "EXHAUSTED" or all_tracks_done) and (
                not coverage_met or not all_tracks_done or not chains_exhausted or elapsed_now_min < self.config.min_duration_minutes
            ):
                if not all_tracks_done and track_idx < len(track_plan) - 1:
                    track_idx += 1
                remaining_list = high_risk_remaining[:12] or sorted(focus_file_set - read_files_seen)[:12]
                pending_lab_feedback.append(
                    {
                        "orchestrator_directive": (
                            f"COVERAGE & DEPTH GATE HELD EXIT: focus_coverage={focus_coverage_now:.0%} (raw={coverage_now:.0%}, target {self.config.min_code_coverage_ratio:.0%}), "
                            f"high_risk_unread={len(high_risk_remaining)}, tracks={len(completed_tracks)}/{len(track_plan)}, "
                            f"unclosed_multi_hop={len(unclosed_multi_hop)}, lab_probes={diagnostics['lab_probes']}, "
                            f"elapsed={elapsed_now_min:.1f}/{self.config.min_duration_minutes}m. "
                            f"Test the top unclosed multi-hop chains / priority unread files before concluding: "
                            f"chains={unclosed_multi_hop[:6]}, files={remaining_list}."
                        )
                    }
                )

            self._write_summary_brief(
                store,
                run_id=run_id,
                plugin_slug=resolved_slug,
                plugin_version=resolved_ver,
                source_dir=staged_source_dir,
                session_path=str(session_file or ""),
                completed_tracks=completed_tracks,
                dismissed_notes=dismissed_notes,
                experiments_history=experiments_history,
                last_analysis=latest_analysis,
            )

        summary_md_path = self._write_summary_brief(
            store,
            run_id=run_id,
            plugin_slug=resolved_slug,
            plugin_version=resolved_ver,
            source_dir=staged_source_dir,
            session_path=str(session_file or ""),
            completed_tracks=completed_tracks,
            dismissed_notes=dismissed_notes,
            experiments_history=experiments_history,
            last_analysis=latest_analysis,
        )

        # Post-freeze Wordfence deduplication & triage dossier
        post_patch: PatchDiffReport | None = None
        if enable_patch_diff and prev_source is not None:
            post_patch = PatchDiffAnalyzer().analyze(prev_source, primary_source)

        confirmed = store.list_hypotheses(run_id=run_id, status=STATUS_CONFIRMED)
        novelty_assessor = PostFreezeNoveltyAssessor(wordfence_index=wf_index)
        dossier_gen = WordfenceDossierGenerator()
        dossiers: list[dict[str, Any]] = []
        novelty_records: list[dict[str, Any]] = []

        is_holiday = self._is_holiday_slowdown()
        for hyp_doc in confirmed:
            tmeta = load_target_meta(store.engagement_dir)
            t_installs = int(tmeta["active_installs"]) if tmeta.get("active_installs") is not None else None
            t_closed = bool(tmeta.get("is_closed"))
            dos = dossier_gen.write_dossier(
                hyp_doc,
                store.reports_dir,
                active_installs=t_installs,
                is_closed=t_closed,
                holiday_slowdown=is_holiday,
            )
            nov = novelty_assessor.assess(
                hyp_doc,
                severity_rating=dos.cvss.rating,
                patch_diff=post_patch,
                active_installs=t_installs,
                sibling_hypotheses=confirmed,
            )
            novelty_records.append(nov.to_dict())
            if nov.public_disclosure_status == "PUBLIC_ADVISORY_EXISTS":
                updated_dup = store.mark_post_freeze_duplicate(str(hyp_doc["hypothesis_id"]), nov.related_advisories)
                dos = dossier_gen.write_dossier(
                    updated_dup,
                    store.reports_dir,
                    active_installs=t_installs,
                    is_closed=t_closed,
                    holiday_slowdown=is_holiday,
                )
            dossiers.append(dos.to_dict())

        if diagnostics["lab_probes"] == 0:
            zero_reason = "NO_LAB_PROBES"
        elif diagnostics["lab_violations"] == 0:
            zero_reason = "NO_PROVABLE_VIOLATION"
        elif diagnostics["formal_hypotheses"] == 0 and diagnostics["eligibility_rejections"]:
            zero_reason = "ALL_VIOLATIONS_REJECTED_BY_ELIGIBILITY"
        elif diagnostics["formal_hypotheses"] and diagnostics["skeptic_approvals"] == 0:
            zero_reason = "ALL_HYPOTHESES_REJECTED_OR_FAILED_SKEPTIC"
        elif diagnostics["oracle_rejections"] or diagnostics["oracle_errors"]:
            zero_reason = "ORACLE_DID_NOT_CONFIRM"
        else:
            zero_reason = "NO_CONFIRMED_FINDING"
        diagnostics["zero_finding_reason"] = zero_reason
        diagnostics["supervisor_notes"] = supervisor_notes[-20:]
        if verify_in_lab and diagnostics["lab_probes"] == 0 and final_status != "STOPPED_BY_RESEARCHER":
            final_status = "INCOMPLETE_NO_LAB_PROBES"
        supervisor.write_status(
            state="STOPPED" if final_status == "STOPPED_BY_RESEARCHER" else "FINISHED",
            run_id=run_id,
            detail=final_status,
        )
        diagnostics_path = store.traces_dir / "run_diagnostics.json"
        diagnostics_path.write_text(json.dumps(diagnostics, indent=2, ensure_ascii=False), encoding="utf-8")
        store.finish_run(run_id, status=final_status)
        run_summary = store.summary(run_id)
        run_summary["diagnostics"] = diagnostics
        runtime_file = self.repo_root / "lab" / "runtime" / f"plugin_integrity_{resolved_slug}.json"
        if runtime_file.is_file():
            run_summary["lab_runtime_integrity"] = json.loads(runtime_file.read_text(encoding="utf-8"))

        return {
            "run_id": run_id,
            "project_slug": store.engagement_dir.name,
            "plugin_slug": resolved_slug,
            "plugin_version": resolved_ver,
            "run_status": final_status,
            "confirmed_findings": store.list_hypotheses(run_id=run_id, status=STATUS_CONFIRMED),
            "dossiers": dossiers,
            "post_freeze_novelty": novelty_records,
            "summary": run_summary,
            "session_path": str(session_file or ""),
            "journal_path": str(journal_file),
            "summary_path": str(summary_md_path),
            "source_dir": str(staged_source_dir),
        }
