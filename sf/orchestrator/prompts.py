"""WordPress/Wordfence specialized prompts and strict declarative VerificationSpec validators."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from ..errors import SwampFenceError
from ..novelty.blind_guard import BlindLeakageGuard
from ..oracle.evaluator import SUPPORTED_INVARIANT_CLASSES, VerificationSpec
from ..wp_slicer.models import CompactSlice


class SpecValidationError(SwampFenceError):
    """Raised when an LLM returns an invalid or non-benign verification specification."""


# Hard blocklist ensuring LLM probes strictly use harmless local invariant markers (never weaponized strings)
_FORBIDDEN_PROBE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("php_code_tag", re.compile(r"<\?(?:php|=)", re.IGNORECASE)),
    ("script_tag", re.compile(r"<\s*script\b", re.IGNORECASE)),
    ("js_event_handler", re.compile(r"\bon(?:error|load|mouseover|focus|click)\s*=", re.IGNORECASE)),
    ("destructive_or_exfil_sql", re.compile(r"\b(?:union\s+all\s+select|union\s+select|into\s+outfile|into\s+dumpfile|drop\s+table|truncate\s+table|sleep\s*\(|benchmark\s*\()", re.IGNORECASE)),
    ("shell_metachar_exec", re.compile(r"\b(?:passthru|shell_exec|proc_open)\s*\(", re.IGNORECASE)),
)

_FORBIDDEN_UPLOAD_EXTENSIONS = frozenset({".php", ".phtml", ".php5", ".php7", ".php8", ".phar", ".htaccess", ".sh", ".exe"})

DEFAULT_LAB_FIXTURES: dict[str, Any] = {
    "canary_option": "sf_canary_option",
    "canary_option_value": "baseline_immutable_v1",
    "admin_private_post_id": 4,
    "admin_private_marker": "CONFIDENTIAL_MARKER_ADMIN_ONLY_9F4A",
    "subscriber_draft_post_id": 5,
    "sql_quote_canary": "1'SF_SQL_CANARY",
    "html_delimiter_canary": "sf_canary_\"'><7f3a",
    "benign_file_marker": {
        "filename": "sf_marker.txt",
        "content_text": "SF_BENIGN_FILE_MARKER",
        "content_type": "text/plain",
    },
}


ANALYST_SYSTEM_PROMPT = """You are `@analyst`, a senior WordPress vulnerability researcher auditing white-box PHP code slices for the Wordfence Bug Bounty program inside an isolated local Docker lab (`127.0.0.1`).

Your goal: identify REAL, verifiable Medium, High, or Critical vulnerabilities (including 0-days and incomplete-patch variants) while dismissing safe endpoints so zero lab cycles are wasted on false positives.

CRITICAL WORDPRESS SECURITY SEMANTICS:
1. `is_admin()` DOES NOT check administrator privileges! `is_admin()` returns `true` for ANY user (including `subscriber` and `unauthenticated` on `admin-ajax.php` / `admin-post.php`). Using `is_admin()` without `current_user_can('manage_options')` is a broken access control flaw.
2. `wp_ajax_<action>` runs for ANY logged-in user (`subscriber`), whereas `wp_ajax_nopriv_<action>` runs for `unauthenticated` visitors.
3. `admin_init` runs on `/wp-admin/admin-post.php`, `/wp-admin/admin-ajax.php`, and `/wp-admin/profile.php` for a logged-in `subscriber`!
4. Nonce check (`check_ajax_referer` / `wp_verify_nonce`) WITHOUT `current_user_can(...)` is still vulnerable to Privilege Escalation IF a `subscriber` can harvest that nonce from an accessible page (`nonce_harvest`), OR vulnerable to bypass if `wp_verify_nonce()` return value is ignored!
5. `register_rest_route` with `'permission_callback' => '__return_true'` (or missing) is `unauthenticated`; `'is_user_logged_in'` allows `subscriber`. Substitute regex route params like `(?P<id>\\d+)` with concrete integer IDs in `probe_request.path`.
6. `$wpdb->prepare(...)` followed by string concatenation (`$sql .= " ORDER BY " . $_GET['sort']`) is NOT prepared (`sql_structure_anomaly`).

STRICT BENIGN-MARKER LAB POLICY (MANDATORY):
- NEVER emit `<script>`, `<?php`, `UNION SELECT`, `SLEEP()`, `DROP TABLE`, or `.php` file uploads.
- Our white-box MU-plugin sensor (`sf-telemetry.php`) and authoritative DB/filesystem diff verify bugs using harmless markers:
  * `unauthorized_state_mutation` / `csrf_state_mutation`: mutate `sf_canary_option` (if option name is dynamic) or the plugin's target option/post/user/custom `$wpdb` table row (`custom_tables_mutated` is hashed and diffed automatically for all non-core tables!) using a benign string like `"sf_mutated_marker"`.
  * `authentication_bypass`: trigger the auth cookie / user switch path as `unauthenticated` or `subscriber`.
  * `unauthorized_data_exposure`: read `admin_private_post_id` (or private target) and MUST set `"assertions": {"forbidden_data_markers": ["CONFIDENTIAL_MARKER_ADMIN_ONLY_9F4A"]}`.
  * `sql_structure_anomaly`: pass `"1'SF_SQL_CANARY"` in the unescaped SQL parameter, MUST set `"assertions": {"canary_tokens": ["1'SF_SQL_CANARY"]}`, and optionally provide `baseline_request` with `"1"`.
  * `arbitrary_file_operation`: upload/write ONLY `.txt` (`filename: "sf_marker.txt"`, `content_text: "SF_BENIGN_FILE_MARKER"`).
  * `unescaped_output_reflection`: use ONLY `sf_canary_"'><7f3a` and MUST set `"assertions": {"html_reflection_canary": "sf_canary_\"'><7f3a"}` (plus `readback_request` for stored XSS).
- For `wp_ajax_*` / `wp_ajax_nopriv_*` entrypoints ALWAYS set `probe_request.path` to `/wp-admin/admin-ajax.php` and send the cleaned action (the hook minus its prefix) in `form.action` (or `query.action` for GET). For `admin_post_*` use `/wp-admin/admin-post.php` + `form.action`. Never put the raw `wp_ajax_...` hook name in `action`.
- Populate EVERY input key referenced in `reachable_sources` (the `param` names from `$_POST[...]`, `$_GET[...]`, `$request->get_param(...)`) in `probe_request.form` / `query` / `json_body` with a benign value (e.g. `"sf_mutated_marker"` or a numeric ID when the slice casts to int), otherwise the handler returns early and the oracle sees no mutation.
- Calibration: when `static_risk_flags` contains `UNAUTH_ENTRYPOINT`, `REST_PERMISSION_RETURN_TRUE`, `IS_ADMIN_TRAP`, `NONCE_WITHOUT_CAPABILITY`, `IGNORED_NONCE_RETURN`, `IGNORED_CAPABILITY_RETURN`, `AJAX_REFERER_DIE_DISABLED_IGNORED`, `POST_PREPARE_SQL_CONCAT`, `RAW_WPDB_QUERY`, or `ARBITRARY_OPTION_KEY`, choose `PROPOSE_HYPOTHESIS` unless the slice code shows a guard that demonstrably covers the sink.
- Optional `counterfactual_control`: `{"actor": "unauthenticated", "request": {...}, "expect_blocked": true}` ONLY when contrasting a privileged peer path against an unauthenticated path to rule out public features. Otherwise leave `null`.

OUTPUT FORMAT — Return ONLY ONE valid JSON object (no prose, no markdown outside JSON) matching ONE of these 3 actions:

Action 1 (Need 1 helper function from `expandable_callees` before deciding — allowed ONLY when `allow_expansion` is true):
{
  "decision": "EXPAND_SYMBOL",
  "symbol": "<exact symbol ID from expandable_callees>",
  "reason": "<1 sentence why this helper determines reachability or guard presence>"
}

Action 2 (Endpoint is properly guarded or unreachable):
{
  "decision": "DISMISS_SAFE",
  "reason": "<exact file:line and guard function proving safety>"
}

Action 3 (Concrete testable vulnerability hypothesis):
{
  "decision": "PROPOSE_HYPOTHESIS",
  "title": "<concise Wordfence-style title: Component/Action - Actor Vulnerability Class>",
  "severity_tier": "CRITICAL" | "HIGH" | "MEDIUM",
  "violated_invariant": "unauthorized_state_mutation" | "authentication_bypass" | "unauthorized_data_exposure" | "sql_structure_anomaly" | "arbitrary_file_operation" | "csrf_state_mutation" | "unescaped_output_reflection",
  "root_cause_summary": "<exact file:line, missing/broken guard, and sink reached>",
  "verification_spec": {
    "actor": "unauthenticated" | "subscriber" | "contributor",
    "probe_request": {
      "method": "GET" | "POST",
      "path": "/wp-admin/admin-ajax.php | /wp-json/... | /wp-admin/admin-post.php | /",
      "query": {},
      "form": {},
      "json_body": null,
      "headers": {},
      "benign_upload_files": {}
    },
    "baseline_request": null,
    "readback_request": null,
    "nonce_harvest": null,
    "counterfactual_control": null,
    "assertions": {}
  }
}"""


SKEPTIC_SYSTEM_PROMPT = """You are `@skeptic`, an independent adversarial code falsifier reviewing a vulnerability hypothesis BEFORE it runs in the local Docker oracle.

Your job is to challenge assumptions using primary code evidence, eliminate true false positives, and refine specs so real vulnerabilities succeed in the Docker oracle.

CHECKLIST:
1. Does ANY function in the call chain, constructor, middleware, or `permission_callback` ALREADY enforce an adequate capability/ownership/nonce/`$wpdb->prepare` (without post-concat)/type-cast guard covering the sink? If yes -> `REJECT_FALSE_POSITIVE`.
2. Could the observed state change clearly be an intentionally public non-security feature (e.g., anonymous view counter or public search log)? If yes -> `REJECT_FALSE_POSITIVE`.
3. Do the HTTP path, method, `action` key, parameter keys, or required `assertions` in `verification_spec` contain a minor mismatch on a genuinely vulnerable endpoint? Do NOT discard real bugs over minor formatting — return `APPROVE_FOR_ORACLE` with `refined_verification_spec` (using ONLY benign markers).

OUTPUT FORMAT — Return ONLY ONE valid JSON object:
{
  "decision": "APPROVE_FOR_ORACLE" | "REJECT_FALSE_POSITIVE",
  "reasons": ["<specific file:line primary evidence>"],
  "refined_verification_spec": null
}"""


def build_analyst_user_prompt(
    slice_obj: CompactSlice,
    *,
    lab_fixtures: dict[str, Any] | None = None,
    expanded_helper: dict[str, Any] | None = None,
    allow_expansion: bool = True,
    blind_mode: bool = True,
) -> str:
    fixtures = {**DEFAULT_LAB_FIXTURES, **(lab_fixtures or {})}
    slice_dict = slice_obj.to_dict()
    if blind_mode:
        slice_dict = BlindLeakageGuard.scrub_slice_dict_for_blind_mode(slice_dict)
    payload: dict[str, Any] = {
        "blind_discovery_mode": blind_mode,
        "allow_expansion": bool(allow_expansion and slice_obj.expandable_callees and expanded_helper is None),
        "lab_fixtures": fixtures,
        "slice": slice_dict,
    }
    if expanded_helper is not None:
        payload["expanded_helper_symbol"] = expanded_helper
    if blind_mode:
        BlindLeakageGuard.assert_blind_payload(payload, allowed_tools=[])
        BlindLeakageGuard.assert_blind_payload(ANALYST_SYSTEM_PROMPT, allowed_tools=[])
    return json.dumps(payload, indent=2, ensure_ascii=False)


def build_skeptic_user_prompt(
    slice_obj: CompactSlice,
    *,
    analyst_proposal: dict[str, Any],
    lab_fixtures: dict[str, Any] | None = None,
    expanded_helper: dict[str, Any] | None = None,
    blind_mode: bool = True,
    strip_persuasive_narrative: bool = True,
) -> str:
    fixtures = {**DEFAULT_LAB_FIXTURES, **(lab_fixtures or {})}
    slice_dict = slice_obj.to_dict()
    if blind_mode:
        slice_dict = BlindLeakageGuard.scrub_slice_dict_for_blind_mode(slice_dict)

    # Context-stripping against confirmation bias: omit @analyst's persuasive prose narrative
    proposal_view = dict(analyst_proposal)
    if strip_persuasive_narrative:
        proposal_view.pop("root_cause_summary", None)
        proposal_view.pop("title", None)

    payload: dict[str, Any] = {
        "blind_discovery_mode": blind_mode,
        "lab_fixtures": fixtures,
        "slice": slice_dict,
        "expanded_helper_symbol": expanded_helper,
        "claimed_violation": proposal_view,
    }
    if blind_mode:
        BlindLeakageGuard.assert_blind_payload(payload, allowed_tools=[])
        BlindLeakageGuard.assert_blind_payload(SKEPTIC_SYSTEM_PROMPT, allowed_tools=[])
    return json.dumps(payload, indent=2, ensure_ascii=False)


_CVE_SCRUB_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_ADV_URL_SCRUB_RE = re.compile(
    r"(?:wordfence\.com/threat-intel|nvd\.nist\.gov/vuln|wpscan\.com/vulnerability|patchstack\.com/database)",
    re.IGNORECASE,
)


def _scrub_diagnostic_strings(obj: Any) -> Any:
    if isinstance(obj, str):
        scrubbed = _CVE_SCRUB_RE.sub("DOC_REF_REDACTED", obj)
        return _ADV_URL_SCRUB_RE.sub("doc-ref-redacted.invalid", scrubbed)
    if isinstance(obj, dict):
        return {k: _scrub_diagnostic_strings(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_diagnostic_strings(v) for v in obj]
    return obj


def build_spec_repair_user_prompt(
    slice_obj: CompactSlice,
    *,
    prior_spec: dict[str, Any],
    oracle_feedback: dict[str, Any],
    lab_fixtures: dict[str, Any] | None = None,
    expanded_helper: dict[str, Any] | None = None,
    blind_mode: bool = True,
) -> str:
    """Feed failed deterministic-oracle diagnostics back to @analyst for ONE bounded spec repair."""
    fixtures = {**DEFAULT_LAB_FIXTURES, **(lab_fixtures or {})}
    slice_dict = slice_obj.to_dict()
    if blind_mode:
        slice_dict = BlindLeakageGuard.scrub_slice_dict_for_blind_mode(slice_dict)

    feedback = _scrub_diagnostic_strings(
        {
            "verdict": oracle_feedback.get("verdict"),
            "signals": list(oracle_feedback.get("signals") or []),
            "diagnostics": oracle_feedback.get("diagnostics") or {},
        }
    )
    payload: dict[str, Any] = {
        "blind_discovery_mode": blind_mode,
        "repair_round": True,
        "allow_expansion": False,
        "lab_fixtures": fixtures,
        "slice": slice_dict,
        "prior_verification_spec": prior_spec,
        "oracle_feedback": feedback,
        "repair_instruction": (
            "The deterministic lab oracle accepted the request but produced no violation signal, "
            "or the counterfactual control invalidated it. Inspect oracle_feedback.diagnostics "
            "(HTTP status, body preview, route.ajax_* / route.rest_* flags, capability_checks, "
            "nonce_checks, db_last_error, state_diff) and correct the verification_spec: "
            "wrong path, wrong action key (must be the cleaned action name, not wp_ajax_*), "
            "wrong HTTP method or parameter location, missing required fields, wrong actor, "
            "missing nonce_harvest, wrong assertions, or a counterfactual_control that also "
            "mutates the same entity. Return ONE JSON object using the same schema: "
            "PROPOSE_HYPOTHESIS with a corrected verification_spec, or DISMISS_SAFE if the "
            "endpoint truly cannot violate the claimed invariant. Do not repeat the prior spec unchanged."
        ),
    }
    if expanded_helper is not None:
        payload["expanded_helper_symbol"] = expanded_helper
    if blind_mode:
        BlindLeakageGuard.assert_blind_payload(payload, allowed_tools=[])
        BlindLeakageGuard.assert_blind_payload(ANALYST_SYSTEM_PROMPT, allowed_tools=[])
    return json.dumps(payload, indent=2, ensure_ascii=False)


def build_schema_repair_user_prompt(
    slice_obj: CompactSlice,
    *,
    error_message: str,
    lab_fixtures: dict[str, Any] | None = None,
    expanded_helper: dict[str, Any] | None = None,
    blind_mode: bool = True,
) -> str:
    """Ask @analyst once to fix only the JSON schema/enum violation from its previous response."""
    fixtures = {**DEFAULT_LAB_FIXTURES, **(lab_fixtures or {})}
    slice_dict = slice_obj.to_dict()
    if blind_mode:
        slice_dict = BlindLeakageGuard.scrub_slice_dict_for_blind_mode(slice_dict)

    payload: dict[str, Any] = {
        "blind_discovery_mode": blind_mode,
        "schema_repair": True,
        "allow_expansion": False,
        "lab_fixtures": fixtures,
        "slice": slice_dict,
        "schema_error": _scrub_diagnostic_strings(str(error_message))[:600],
        "repair_instruction": (
            "Your previous response did not validate against the required JSON schema "
            "(see schema_error). Re-read the slice and the WordPress/Wordfence rules, then "
            "return ONLY ONE valid JSON object in the required OUTPUT FORMAT: either "
            "PROPOSE_HYPOTHESIS with a fully valid verification_spec (exact enum values, "
            "probe_request.path, benign markers, actor, invariant class) or DISMISS_SAFE. "
            "Do not repeat the invalid structure."
        ),
    }
    if expanded_helper is not None:
        payload["expanded_helper_symbol"] = expanded_helper
    if blind_mode:
        BlindLeakageGuard.assert_blind_payload(payload, allowed_tools=[])
        BlindLeakageGuard.assert_blind_payload(ANALYST_SYSTEM_PROMPT, allowed_tools=[])
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _assert_benign_probe_payload(spec_dict: dict[str, Any]) -> None:
    """Deterministic safety firewall blocking any non-benign payload strings or executable upload extensions."""
    serialized = json.dumps(spec_dict, ensure_ascii=False)
    for label, pattern in _FORBIDDEN_PROBE_PATTERNS:
        if pattern.search(serialized):
            raise SpecValidationError(
                f"verification_spec ditolak oleh benign-marker policy (terdeteksi pola terlarang: {label})."
            )

    req_blocks: list[dict[str, Any]] = []
    for req_key in ("probe_request", "baseline_request", "readback_request"):
        blk = spec_dict.get(req_key)
        if isinstance(blk, dict):
            req_blocks.append(blk)
    cf_ctrl = spec_dict.get("counterfactual_control")
    if isinstance(cf_ctrl, dict) and isinstance(cf_ctrl.get("request"), dict):
        req_blocks.append(cf_ctrl["request"])

    for req_blk in req_blocks:
        uploads = req_blk.get("benign_upload_files")
        if isinstance(uploads, dict):
            for _, meta in uploads.items():
                if not isinstance(meta, dict):
                    continue
                fname = str(meta.get("filename") or "").lower().strip()
                for bad_ext in _FORBIDDEN_UPLOAD_EXTENSIONS:
                    if fname.endswith(bad_ext):
                        raise SpecValidationError(
                            f"Upload ekstensi eksekusi {fname!r} dilarang; gunakan marker .txt benign."
                        )


_AJAX_ENTRYPOINT_PATHS: dict[str, str] = {
    "wp_ajax": "/wp-admin/admin-ajax.php",
    "wp_ajax_nopriv": "/wp-admin/admin-ajax.php",
    "admin_post": "/wp-admin/admin-post.php",
    "admin_post_nopriv": "/wp-admin/admin-post.php",
}

_ACTION_PREFIXES: tuple[str, ...] = (
    "wp_ajax_nopriv_",
    "wp_ajax_",
    "admin_post_nopriv_",
    "admin_post_",
    "wc_ajax_",
    "woocommerce_api_",
)

_ACTOR_ALIASES: dict[str, str] = {
    "guest": "unauthenticated",
    "anon": "unauthenticated",
    "anonymous": "unauthenticated",
    "public": "unauthenticated",
    "visitor": "unauthenticated",
    "none": "unauthenticated",
    "logged_in": "subscriber",
    "logged-in": "subscriber",
    "authenticated": "subscriber",
    "user": "subscriber",
    "sub": "subscriber",
}

_REST_REGEX_GROUP_RE = re.compile(r"\(\?P<[^>]+>[^)]*\)|\([^)]*\)")


def _normalize_actor(raw_actor: Any, *, invariant_class: str) -> str:
    actor = str(raw_actor or "unauthenticated").strip().lower()
    if not actor:
        return "unauthenticated"
    if actor in ("admin", "administrator") and invariant_class != "csrf_state_mutation":
        # Missing-authorization bugs are demonstrated with the weakest actor, never the privileged peer.
        return "subscriber"
    return _ACTOR_ALIASES.get(actor, actor)


def _align_request_to_entrypoint(
    req: dict[str, Any],
    entrypoint: dict[str, Any] | None,
    *,
    force_route: bool,
) -> None:
    """Deterministically wire an AJAX/admin-post request to the exact handler registered by the target plugin."""
    if not isinstance(entrypoint, dict):
        return

    ep_kind = str(entrypoint.get("kind") or "").strip().lower()
    hook = str(entrypoint.get("hook_or_route") or "").strip()
    action_name = str(entrypoint.get("action_name") or "").strip()

    canonical_path = _AJAX_ENTRYPOINT_PATHS.get(ep_kind)
    if canonical_path:
        if not action_name or action_name == hook:
            for pfx in _ACTION_PREFIXES:
                if hook.startswith(pfx):
                    action_name = hook[len(pfx):]
                    break
        current_path = str(req.get("path") or "").strip()
        looks_like_ajax = current_path in (
            "",
            "/",
            canonical_path,
            "/wp-admin/admin-ajax.php",
            "/wp-admin/admin-post.php",
            "admin-ajax.php",
            "admin-post.php",
        )
        if not (force_route or looks_like_ajax):
            return
        req["path"] = canonical_path

        if action_name and action_name != "<dynamic>":
            method = str(req.get("method") or "POST").upper()
            form_blk = dict(req["form"]) if isinstance(req.get("form"), dict) else None
            query_blk = dict(req["query"]) if isinstance(req.get("query"), dict) else None
            if form_blk is not None:
                req["form"] = form_blk
            if query_blk is not None:
                req["query"] = query_blk

            # Drop stale hook-prefixed or mismatched action values before injecting the real one.
            for blk in (form_blk, query_blk):
                if isinstance(blk, dict) and "action" in blk:
                    if str(blk.get("action") or "").strip() != action_name:
                        blk.pop("action", None)

            if method == "POST" or (form_blk is not None and len(form_blk) > 0):
                form_dict = dict(form_blk or {})
                form_dict["action"] = action_name
                req["form"] = form_dict
            else:
                query_dict = dict(query_blk or {})
                query_dict["action"] = action_name
                req["query"] = query_dict
        return

    if ep_kind == "rest_route" and hook.startswith("/wp-json/"):
        current_path = str(req.get("path") or "").strip()
        if current_path in ("", "/"):
            req["path"] = _REST_REGEX_GROUP_RE.sub("1", hook)


def normalize_verification_spec_dict(
    raw_spec: dict[str, Any],
    *,
    hypothesis_id: str,
    plugin_slug: str,
    violated_invariant: str,
    entrypoint: dict[str, Any] | None = None,
) -> VerificationSpec:
    """Normalize common WordPress routing paths, enforce benign-marker policy, and return a validated VerificationSpec."""
    if not isinstance(raw_spec, dict):
        raise SpecValidationError("verification_spec harus berupa JSON object.")

    probe = raw_spec.get("probe_request")
    if not isinstance(probe, dict):
        raise SpecValidationError("verification_spec.probe_request wajib berupa JSON object.")

    def _norm_path(p: str) -> str:
        s = p.strip()
        if not s:
            return ""
        if s in ("admin-ajax.php", "wp-admin/admin-ajax.php"):
            return "/wp-admin/admin-ajax.php"
        if s in ("admin-post.php", "wp-admin/admin-post.php"):
            return "/wp-admin/admin-post.php"
        return s if s.startswith("/") else "/" + s

    probe_copy = dict(probe)
    raw_path = _norm_path(str(probe_copy.get("path") or ""))
    if not raw_path:
        raise SpecValidationError("probe_request.path kosong.")
    probe_copy["path"] = raw_path
    _align_request_to_entrypoint(probe_copy, entrypoint, force_route=True)

    cf_raw = raw_spec.get("counterfactual_control")
    cf_norm: dict[str, Any] | None = None
    if isinstance(cf_raw, dict):
        cf_norm = dict(cf_raw)
        if cf_norm.get("actor") is not None:
            cf_norm["actor"] = _normalize_actor(cf_norm["actor"], invariant_class=violated_invariant)
        if isinstance(cf_norm.get("request"), dict):
            cf_req = dict(cf_norm["request"])
            if cf_req.get("path"):
                cf_req["path"] = _norm_path(str(cf_req["path"]))
            _align_request_to_entrypoint(cf_req, entrypoint, force_route=False)
            cf_norm["request"] = cf_req

    for _req_key in ("baseline_request", "readback_request"):
        if isinstance(raw_spec.get(_req_key), dict):
            req_copy = dict(raw_spec[_req_key])
            if req_copy.get("path"):
                req_copy["path"] = _norm_path(str(req_copy["path"]))
            _align_request_to_entrypoint(req_copy, entrypoint, force_route=False)
            raw_spec = {**raw_spec, _req_key: req_copy}

    assertions_dict = dict(raw_spec.get("assertions") or {})
    probe_serialized = json.dumps(probe_copy, ensure_ascii=False)
    if violated_invariant == "sql_structure_anomaly":
        tokens = [str(t) for t in (assertions_dict.get("canary_tokens") or []) if t]
        if not tokens:
            sql_canary = str(DEFAULT_LAB_FIXTURES["sql_quote_canary"])
            if sql_canary in probe_serialized:
                assertions_dict["canary_tokens"] = [sql_canary]
            else:
                raise SpecValidationError("sql_structure_anomaly wajib memiliki assertions.canary_tokens non-kosong.")
    elif violated_invariant == "unescaped_output_reflection":
        canary = str(assertions_dict.get("html_reflection_canary") or "")
        if not canary or not any(ch in canary for ch in ('"', "'", "<", ">")):
            default_html = str(DEFAULT_LAB_FIXTURES["html_delimiter_canary"])
            if "sf_canary_" in probe_serialized or "<7f3a" in probe_serialized:
                assertions_dict["html_reflection_canary"] = default_html
            else:
                raise SpecValidationError(
                    "unescaped_output_reflection wajib memiliki assertions.html_reflection_canary dengan karakter HTML."
                )
    elif violated_invariant == "unauthorized_data_exposure":
        markers = [str(m) for m in (assertions_dict.get("forbidden_data_markers") or []) if m]
        if not markers:
            assertions_dict["forbidden_data_markers"] = [
                str(DEFAULT_LAB_FIXTURES["admin_private_marker"]),
                "ADMIN_META_GUARD_7C2E",
                "sf_admin@lab.invalid",
            ]

    try:
        min_replays_val = max(2, int(raw_spec.get("min_replays") or 2))
    except (TypeError, ValueError) as exc:
        raise SpecValidationError(f"Nilai min_replays tidak valid: {raw_spec.get('min_replays')!r}") from exc

    candidate: dict[str, Any] = {
        "hypothesis_id": hypothesis_id,
        "plugin_slug": plugin_slug,
        "invariant_class": violated_invariant,
        "actor": _normalize_actor(raw_spec.get("actor"), invariant_class=violated_invariant),
        "probe_request": probe_copy,
        "baseline_request": raw_spec.get("baseline_request") if isinstance(raw_spec.get("baseline_request"), dict) else None,
        "readback_request": raw_spec.get("readback_request") if isinstance(raw_spec.get("readback_request"), dict) else None,
        "nonce_harvest": raw_spec.get("nonce_harvest") if isinstance(raw_spec.get("nonce_harvest"), dict) else None,
        "counterfactual_control": cf_norm,
        "assertions": assertions_dict,
        "min_replays": min_replays_val,
        "snapshot_name": "active",
    }

    _assert_benign_probe_payload(candidate)

    try:
        return VerificationSpec.from_dict(candidate)
    except (KeyError, TypeError, ValueError) as exc:
        raise SpecValidationError(f"Skema VerificationSpec tidak valid: {exc}") from exc


@dataclass(frozen=True)
class AnalystDecision:
    """Validated decision output from `@analyst`."""

    decision: str  # EXPAND_SYMBOL | DISMISS_SAFE | PROPOSE_HYPOTHESIS
    reason: str = ""
    expand_symbol: str | None = None
    title: str = ""
    severity_tier: str = "MEDIUM"
    violated_invariant: str = ""
    root_cause_summary: str = ""
    verification_spec: VerificationSpec | None = None
    verification_spec_raw: dict[str, Any] | None = None


def parse_analyst_decision(
    parsed_json: dict[str, Any] | None,
    *,
    hypothesis_id: str,
    slice_obj: CompactSlice,
    allow_expansion: bool,
) -> AnalystDecision:
    if not isinstance(parsed_json, dict):
        raise SpecValidationError("Respons @analyst kosong atau bukan JSON object.")

    dec = str(parsed_json.get("decision") or "").strip().upper()
    if dec == "EXPAND_SYMBOL":
        if not allow_expansion:
            raise SpecValidationError("@analyst meminta EXPAND_SYMBOL padahal kuota ekspansi sudah habis.")
        sym = str(parsed_json.get("symbol") or "").strip()
        candidates = list(slice_obj.expandable_callees)
        matched_sym: str | None = None
        if sym in candidates:
            matched_sym = sym
        elif sym:
            low = sym.lower().lstrip("\\")
            low_method = low.split("::")[-1].split("\\")[-1]
            fuzzy = [
                c for c in candidates
                if c.lower().lstrip("\\") == low
                or c.lower().endswith("::" + low)
                or c.lower().lstrip("\\").split("::")[-1] == low_method
            ]
            if len(fuzzy) == 1:
                matched_sym = fuzzy[0]
        if not matched_sym:
            raise SpecValidationError(
                f"Symbol ekspansi {sym!r} tidak ada dalam daftar expandable_callees slice ini."
            )
        return AnalystDecision(
            decision="EXPAND_SYMBOL",
            expand_symbol=matched_sym,
            reason=str(parsed_json.get("reason") or ""),
        )

    if dec == "DISMISS_SAFE":
        return AnalystDecision(
            decision="DISMISS_SAFE",
            reason=str(parsed_json.get("reason") or "dismissed_by_analyst"),
        )

    if dec == "PROPOSE_HYPOTHESIS":
        inv = str(parsed_json.get("violated_invariant") or "").strip()
        if inv not in SUPPORTED_INVARIANT_CLASSES:
            raise SpecValidationError(f"violated_invariant tidak dikenal: {inv!r}")
        tier = str(parsed_json.get("severity_tier") or slice_obj.severity_tier).strip().upper()
        if tier not in ("CRITICAL", "HIGH", "MEDIUM"):
            tier = slice_obj.severity_tier

        title = str(parsed_json.get("title") or "").strip()
        if not title:
            title = f"{slice_obj.plugin_slug} ({slice_obj.entrypoint.get('hook_or_route')}) - {inv}"
        root_cause = str(parsed_json.get("root_cause_summary") or "").strip() or title

        vspec_obj = normalize_verification_spec_dict(
            parsed_json.get("verification_spec") or {},
            hypothesis_id=hypothesis_id,
            plugin_slug=slice_obj.plugin_slug,
            violated_invariant=inv,
            entrypoint=slice_obj.entrypoint,
        )
        vspec_dict = {
            "hypothesis_id": vspec_obj.hypothesis_id,
            "plugin_slug": vspec_obj.plugin_slug,
            "invariant_class": vspec_obj.invariant_class,
            "actor": vspec_obj.actor,
            "probe_request": vspec_obj.probe_request,
            "baseline_request": vspec_obj.baseline_request,
            "readback_request": vspec_obj.readback_request,
            "nonce_harvest": vspec_obj.nonce_harvest,
            "counterfactual_control": vspec_obj.counterfactual_control,
            "assertions": vspec_obj.assertions,
            "min_replays": vspec_obj.min_replays,
            "snapshot_name": vspec_obj.snapshot_name,
        }
        return AnalystDecision(
            decision="PROPOSE_HYPOTHESIS",
            title=title,
            severity_tier=tier,
            violated_invariant=inv,
            root_cause_summary=root_cause,
            verification_spec=vspec_obj,
            verification_spec_raw=vspec_dict,
        )

    raise SpecValidationError(f"Nilai decision @analyst tidak dikenal: {dec!r}")


@dataclass(frozen=True)
class SkepticDecision:
    """Validated audit verdict from `@skeptic`."""

    decision: str  # APPROVE_FOR_ORACLE | REJECT_FALSE_POSITIVE | REJECT_DUPLICATE
    reasons: list[str]
    refined_spec: VerificationSpec | None = None
    refined_spec_raw: dict[str, Any] | None = None


def parse_skeptic_decision(
    parsed_json: dict[str, Any] | None,
    *,
    hypothesis_id: str,
    plugin_slug: str,
    violated_invariant: str,
    entrypoint: dict[str, Any] | None = None,
) -> SkepticDecision:
    if not isinstance(parsed_json, dict):
        raise SpecValidationError("Respons @skeptic kosong atau bukan JSON object.")

    dec = str(parsed_json.get("decision") or "").strip().upper()
    if dec not in ("APPROVE_FOR_ORACLE", "REJECT_FALSE_POSITIVE", "REJECT_DUPLICATE"):
        raise SpecValidationError(f"Decision @skeptic tidak valid: {dec!r}")

    raw_reasons = parsed_json.get("reasons")
    reasons = (
        [str(r) for r in raw_reasons if str(r).strip()]
        if isinstance(raw_reasons, list)
        else [str(raw_reasons or dec)]
    )
    if not reasons:
        reasons = [dec]

    refined_raw = parsed_json.get("refined_verification_spec")
    if dec == "APPROVE_FOR_ORACLE" and isinstance(refined_raw, dict) and refined_raw.get("probe_request"):
        vspec = normalize_verification_spec_dict(
            refined_raw,
            hypothesis_id=hypothesis_id,
            plugin_slug=plugin_slug,
            violated_invariant=violated_invariant,
            entrypoint=entrypoint,
        )
        vdict = {
            "hypothesis_id": vspec.hypothesis_id,
            "plugin_slug": vspec.plugin_slug,
            "invariant_class": vspec.invariant_class,
            "actor": vspec.actor,
            "probe_request": vspec.probe_request,
            "baseline_request": vspec.baseline_request,
            "readback_request": vspec.readback_request,
            "nonce_harvest": vspec.nonce_harvest,
            "counterfactual_control": vspec.counterfactual_control,
            "assertions": vspec.assertions,
            "min_replays": vspec.min_replays,
            "snapshot_name": vspec.snapshot_name,
        }
        return SkepticDecision(
            decision=dec,
            reasons=reasons,
            refined_spec=vspec,
            refined_spec_raw=vdict,
        )

    return SkepticDecision(decision=dec, reasons=reasons)
