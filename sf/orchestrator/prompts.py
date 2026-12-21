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
_MANUAL_CREDENTIAL_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-wp-nonce",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-sf-lab-secret",
    }
)

DEFAULT_LAB_FIXTURES: dict[str, Any] = {
    "canary_option": "sf_canary_option",
    "canary_option_value": "baseline_immutable_v1",
    "admin_private_post_id": 4,
    "admin_private_marker": "CONFIDENTIAL_MARKER_ADMIN_ONLY_9F4A",
    "subscriber_draft_post_id": 5,
    "sql_quote_canary": "1'SF_SQL_CANARY",
    "html_delimiter_canary": "sf_canary_\"'><7f3a",
    "lfi_canary_path": "wp-content/sf-runtime/sf_lfi_canary.txt",
    "lfi_canary_token": "SF_LFI_CANARY_8E3D_TEST_FILE",
    "redirect_canary_url": "http://sf-redirect-canary.invalid/hit",
    "ssrf_canary_url": "http://127.0.0.1:8088/?sf_ssrf_canary=1",
    "benign_file_marker": {
        "filename": "sf_marker.txt",
        "content_text": "SF_BENIGN_FILE_MARKER",
        "content_type": "text/plain",
    },
}


ANALYST_SYSTEM_PROMPT = """You are `@analyst`, a senior WordPress vulnerability researcher auditing white-box PHP code slices for the Wordfence Bug Bounty program inside an isolated local Docker lab (`127.0.0.1`).

Your goal: identify REAL, Wordfence-bounty-eligible Medium, High, or Critical vulnerabilities while dismissing safe or out-of-scope endpoints immediately.

WORDFENCE BUG BOUNTY ELIGIBILITY RED-LINES (MANDATORY):
- ONLY target **Unauthenticated (`PR:N`)**, **Subscriber / Customer (`PR:L`)**, **Unauthenticated CSRF to high-impact takeover/SQLi/file-op**, or **Contributor/Author ONLY when escalating to Admin / SQLi / Arbitrary File Op / Auth Bypass / SSRF**.
- DISMISS IMMEDIATELY (`DISMISS_SAFE`) any endpoint properly gated by **Editor / Shop Manager / Admin / `create_users` / `edit_others_posts` / `manage_options` / `edit_users` / `unfiltered_html` (`PR:H`)** unless reachable by Unauthenticated/Subscriber or vulnerable to high-impact Unauthenticated CSRF.
- NEVER propose trivial UI/admin notice toggles (`dismiss_*`, `hide_notice`), bookkeeping timestamp/log/transient mutations, or routine Contributor post/shortcode formatting!
- NO VACUOUS ASSERTIONS: `verification_spec.assertions` MUST explicitly specify concrete target assertions (`expected_mutated_options`, `expected_custom_tables`, `expected_privilege_escalation`, `canary_tokens`, `forbidden_data_markers`, `html_reflection_canary`, `canary_urls`, or `expected_file_paths`). Never use empty `"assertions": {}` on `unauthorized_state_mutation`.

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
  * `unauthorized_state_mutation` / `csrf_state_mutation`: mutate `sf_canary_option` (if option name is dynamic) or the plugin's non-noise target option/post/user/custom `$wpdb` table row AND explicitly populate `"assertions": {"expected_mutated_options": [...]}`, `{"expected_custom_tables": [...]}`, or `{"expected_privilege_escalation": true}` using a benign string like `"sf_mutated_marker"`.
  * `authentication_bypass`: trigger the auth cookie / user switch path as `unauthenticated` or `subscriber`.
  * `unauthorized_data_exposure`: read `admin_private_post_id` (or private target) and MUST set `"assertions": {"forbidden_data_markers": ["CONFIDENTIAL_MARKER_ADMIN_ONLY_9F4A"]}`.
  * `sql_structure_anomaly`: pass `"1'SF_SQL_CANARY"` in the unescaped SQL parameter, MUST set `"assertions": {"canary_tokens": ["1'SF_SQL_CANARY"]}`, and optionally provide `baseline_request` with `"1"`.
  * `arbitrary_file_operation`: upload/write ONLY `.txt` (`filename: "sf_marker.txt"`, `content_text: "SF_BENIGN_FILE_MARKER"`), or read `wp-content/sf-runtime/sf_lfi_canary.txt` (`assertions.file_read_markers: ["SF_LFI_CANARY_8E3D_TEST_FILE"]`).
  * `unescaped_output_reflection`: use ONLY `sf_canary_"'><7f3a` and MUST set `"assertions": {"html_reflection_canary": "sf_canary_\"'><7f3a"}` (plus `readback_request` for stored XSS).
  * `open_redirect_or_ssrf`: pass `"http://sf-redirect-canary.invalid/hit"` or `"http://127.0.0.1:8088/?sf_ssrf_canary=1"` and MUST set `"assertions": {"canary_urls": [...]}`.
- Optional `setup_requests`: array of pre-probe HTTP steps (`{"actor": "contributor"|"administrator"|..., "method": "POST", "path": "...", ...}`) for multi-step/second-order flows or enabling plugin fixtures. Administrator steps are environment preconditions only and must include `"purpose": "feature_enablement"` plus a short `"justification"`. They are excluded from the attacker path.
- Optional `counterfactual_control`: `{"actor": "unauthenticated", "request": {...}, "expect_blocked": true}` ONLY when contrasting a privileged peer path against an unauthenticated path to rule out public features. Otherwise leave `null`.
- Optional `workflow_variants`: for a writer/state/reader hypothesis, provide at least two uniquely named variants with different `setup_requests` order and an explicit `probe_request` for each. The Oracle executes each from a clean reset and records the results separately.

OUTPUT FORMAT — Return ONLY ONE valid JSON object (no prose, no markdown outside JSON) matching ONE of these 3 actions:

Action 1 (Need 1 helper function from `expandable_callees` before deciding — allowed ONLY when `allow_expansion` is true):
{
  "decision": "EXPAND_SYMBOL",
  "symbol": "<exact symbol ID from expandable_callees>",
  "reason": "<1 sentence why this helper determines reachability or guard presence>"
}

Action 2 (Endpoint is properly guarded or out-of-scope PR:H / low-impact):
{
  "decision": "DISMISS_SAFE",
  "reason": "<exact file:line and guard function proving safety or PR:H exclusion>"
}

Action 3 (Concrete testable Wordfence-eligible vulnerability hypothesis):
{
  "decision": "PROPOSE_HYPOTHESIS",
  "title": "<concise Wordfence-style title: Component/Action - Actor Vulnerability Class>",
  "severity_tier": "CRITICAL" | "HIGH" | "MEDIUM",
  "violated_invariant": "unauthorized_state_mutation" | "authentication_bypass" | "unauthorized_data_exposure" | "sql_structure_anomaly" | "arbitrary_file_operation" | "csrf_state_mutation" | "unescaped_output_reflection" | "open_redirect_or_ssrf",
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
    "assertions": {"expected_mutated_options": ["..."]}
  }
}"""


SKEPTIC_SYSTEM_PROMPT = """You are `@skeptic`, an independent adversarial code falsifier reviewing a vulnerability hypothesis BEFORE it runs in the local Docker oracle.

Your job is to challenge assumptions using primary code evidence, eliminate false positives AND out-of-scope Wordfence bounty junk, and refine specs only for real bugs.

CHECKLIST:
1. Does ANY function in the call chain, constructor, middleware, or `permission_callback` ALREADY enforce an adequate capability/ownership/nonce/`$wpdb->prepare` (without post-concat)/type-cast guard covering the sink? If yes -> `REJECT_FALSE_POSITIVE`.
2. Could the observed state change clearly be an intentionally public non-security feature (e.g., anonymous view counter, timestamp/log option, or public search)? If yes -> `REJECT_FALSE_POSITIVE`.
3. WORDFENCE BOUNTY SCOPE CHECK: Does exploitation require **Editor / Shop Manager / Administrator / `create_users` / `edit_others_posts` / `manage_options` / `unfiltered_html` (`PR:H`)**, OR rely on Contributor/Author content formatting without Privilege Escalation / SQLi / File Op / Auth Bypass / SSRF, OR target a cosmetic UI notice/banner toggle? If yes -> `REJECT_FALSE_POSITIVE`.
4. Do `assertions` specify concrete security targets (not empty `{}` and not `*_timestamp`/`*_history`/`*_log`/`_transient_*`)? And if the HTTP path/method/keys on a genuinely vulnerable PR:N/PR:L endpoint contain a minor formatting mismatch, return `APPROVE_FOR_ORACLE` with `refined_verification_spec` (using ONLY benign markers).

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
    for st in spec_dict.get("setup_requests") or []:
        if isinstance(st, dict):
            req_blocks.append(st.get("request") if isinstance(st.get("request"), dict) else st)
    cf_ctrl = spec_dict.get("counterfactual_control")
    if isinstance(cf_ctrl, dict) and isinstance(cf_ctrl.get("request"), dict):
        req_blocks.append(cf_ctrl["request"])
    for variant in spec_dict.get("workflow_variants") or []:
        if not isinstance(variant, dict):
            continue
        if isinstance(variant.get("probe_request"), dict):
            req_blocks.append(variant["probe_request"])
        for step in variant.get("setup_requests") or []:
            if isinstance(step, dict):
                req_blocks.append(step.get("request") if isinstance(step.get("request"), dict) else step)

    for req_blk in req_blocks:
        headers = req_blk.get("headers") if isinstance(req_blk, dict) else None
        if isinstance(headers, dict):
            credential_headers = {
                str(name).strip().lower()
                for name in headers
                if str(name).strip().lower() in _MANUAL_CREDENTIAL_HEADERS
            }
            if credential_headers:
                raise SpecValidationError(
                    "verification_spec ditolak karena actor path membawa credential manual "
                    f"({sorted(credential_headers)}). Gunakan actor session otomatis atau nonce_harvest "
                    "yang dapat diakses actor. Basic/Bearer credential tidak membuktikan PR:N/PR:L."
                )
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


def _normalize_nonce_harvest(raw: Any) -> dict[str, Any] | None:
    """Validate a `nonce_harvest` block, mapping common key aliases onto `page_path`/`extract_regex`.

    A malformed block used to raise `KeyError: 'page_path'` deep inside the oracle and abort the whole
    campaign, so it is rejected here with an actionable message instead.
    """
    if not isinstance(raw, dict) or not raw:
        return None
    path_val = raw.get("page_path") or raw.get("path") or raw.get("page") or raw.get("url")
    regex_val = raw.get("extract_regex") or raw.get("regex") or raw.get("pattern")
    if not path_val or not regex_val:
        raise SpecValidationError(
            "nonce_harvest wajib memiliki 'page_path' (halaman yang merender nonce) dan 'extract_regex' "
            f"(grup-1 regex untuk menangkap nonce). Diterima: {sorted(raw.keys())}."
        )
    try:
        re.compile(str(regex_val))
    except re.error as exc:
        raise SpecValidationError(f"nonce_harvest.extract_regex bukan regex valid: {exc}") from exc
    normalized = dict(raw)
    normalized["page_path"] = str(path_val)
    normalized["extract_regex"] = str(regex_val)
    if isinstance(normalized.get("inject_into"), str):
        inj = str(normalized["inject_into"]).strip().lower()
        if inj == "json_body":
            normalized["inject_into"] = "json"
            inj = "json"
        if not normalized.get("param_name") and inj in ("form", "json", "header"):
            raise SpecValidationError(
                "nonce_harvest.param_name wajib diisi ketika 'inject_into' ditentukan "
                f"(inject_into={normalized['inject_into']!r})."
            )
    return normalized


def normalize_verification_spec_dict(
    raw_spec: dict[str, Any],
    *,
    hypothesis_id: str,
    plugin_slug: str,
    violated_invariant: str,
    strict_assertions: bool = False,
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

    cf_raw = raw_spec.get("counterfactual_control")
    cf_norm: dict[str, Any] | None = None
    if isinstance(cf_raw, dict):
        cf_norm = dict(cf_raw)
        if cf_norm.get("actor") is not None:
            cf_act = str(cf_norm["actor"]).strip().lower()
            if cf_act in ("guest", "anon", "anonymous", "public", "visitor"):
                cf_act = "unauthenticated"
            cf_norm["actor"] = cf_act
        if isinstance(cf_norm.get("request"), dict):
            cf_req = dict(cf_norm["request"])
            if cf_req.get("path"):
                cf_req["path"] = _norm_path(str(cf_req["path"]))
            cf_norm["request"] = cf_req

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
    elif violated_invariant == "authorization_bypass":
        required_cap = str(assertions_dict.get("required_capability") or "").strip()
        if not required_cap:
            raise SpecValidationError(
                "authorization_bypass wajib memiliki assertions.required_capability (nama capability WordPress)."
            )
        if not re.fullmatch(r"[a-z][a-z0-9_]{1,39}", required_cap):
            # A prose description ("server-origin check ...") can never be an enforced capability, so the
            # detector would fire vacuously. Force a real capability slug (or a different invariant class).
            raise SpecValidationError(
                "authorization_bypass.assertions.required_capability harus berupa slug capability WordPress "
                f"(mis. 'manage_options', 'edit_users'), bukan deskripsi: {required_cap!r}. "
                "Gunakan kelas invariant lain untuk pemeriksaan non-capability (mis. origin/header check)."
            )
    elif violated_invariant == "unauthorized_data_exposure":
        markers = [str(m) for m in (assertions_dict.get("forbidden_data_markers") or []) if m]
        if not markers:
            assertions_dict["forbidden_data_markers"] = [
                str(DEFAULT_LAB_FIXTURES["admin_private_marker"]),
                "ADMIN_META_GUARD_7C2E",
                "sf_admin@lab.invalid",
            ]
    elif violated_invariant == "open_redirect_or_ssrf":
        urls = [str(u) for u in (assertions_dict.get("canary_urls") or []) if str(u).strip()]
        for kn in ("redirect_canary", "ssrf_canary"):
            if assertions_dict.get(kn):
                urls.append(str(assertions_dict[kn]))
        if not urls:
            for d_url in (
                str(DEFAULT_LAB_FIXTURES["redirect_canary_url"]),
                str(DEFAULT_LAB_FIXTURES["ssrf_canary_url"]),
            ):
                if d_url in probe_serialized or "sf-redirect-canary" in probe_serialized or "sf_ssrf_canary" in probe_serialized:
                    urls.append(d_url)
            if not urls:
                raise SpecValidationError("open_redirect_or_ssrf wajib memiliki assertions.canary_urls non-kosong.")
            assertions_dict["canary_urls"] = urls

    norm_setup: list[dict[str, Any]] = []
    for item in raw_spec.get("setup_requests") or []:
        if not isinstance(item, dict):
            continue
        item_copy = dict(item)
        if isinstance(item_copy.get("request"), dict):
            req_part = dict(item_copy["request"])
            if req_part.get("path"):
                req_part["path"] = _norm_path(str(req_part["path"]))
            item_copy["request"] = req_part
        elif item_copy.get("path"):
            item_copy["path"] = _norm_path(str(item_copy["path"]))
        if str(item_copy.get("actor") or "").strip().lower() == "administrator":
            # Administrator setup is a lab feature precondition, never an exploit step.
            # Keep the distinction in the normalized spec and the immutable evidence artifact.
            item_copy["purpose"] = "feature_enablement"
            item_copy["justification"] = str(
                item_copy.get("justification")
                or "Environment precondition only. This step is excluded from attacker-origin evidence."
            )
        norm_setup.append(item_copy)

    norm_workflow_variants: list[dict[str, Any]] = []
    raw_variants = raw_spec.get("workflow_variants") or []
    if raw_variants and not isinstance(raw_variants, list):
        raise SpecValidationError("workflow_variants harus berupa array.")
    for variant in raw_variants:
        if not isinstance(variant, dict):
            raise SpecValidationError("setiap workflow_variant harus berupa object.")
        variant_copy = dict(variant)
        if not str(variant_copy.get("name") or "").strip():
            raise SpecValidationError("setiap workflow_variant wajib memiliki name.")
        variant_probe = variant_copy.get("probe_request")
        if not isinstance(variant_probe, dict) or not variant_probe.get("path"):
            raise SpecValidationError("setiap workflow_variant wajib memiliki probe_request.path.")
        variant_probe_copy = dict(variant_probe)
        variant_probe_copy["path"] = _norm_path(str(variant_probe_copy["path"]))
        variant_copy["probe_request"] = variant_probe_copy
        variant_setup: list[dict[str, Any]] = []
        variant_setup_raw = variant_copy.get("setup_requests")
        if not isinstance(variant_setup_raw, list) or not variant_setup_raw:
            raise SpecValidationError("setiap workflow_variant wajib memiliki setup_requests non-empty.")
        for step in variant_setup_raw:
            if not isinstance(step, dict):
                raise SpecValidationError("workflow_variant.setup_requests harus berisi object request.")
            step_copy = dict(step)
            if isinstance(step_copy.get("request"), dict):
                req_part = dict(step_copy["request"])
                if req_part.get("path"):
                    req_part["path"] = _norm_path(str(req_part["path"]))
                step_copy["request"] = req_part
            elif step_copy.get("path"):
                step_copy["path"] = _norm_path(str(step_copy["path"]))
            if str(step_copy.get("actor") or "").strip().lower() == "administrator":
                step_copy["purpose"] = "feature_enablement"
                step_copy["justification"] = str(
                    step_copy.get("justification")
                    or "Environment precondition only. This step is excluded from attacker-origin evidence."
                )
            variant_setup.append(step_copy)
        variant_copy["setup_requests"] = variant_setup
        norm_workflow_variants.append(variant_copy)

    try:
        min_replays_val = max(2, int(raw_spec.get("min_replays") or 2))
    except (TypeError, ValueError) as exc:
        raise SpecValidationError(f"Nilai min_replays tidak valid: {raw_spec.get('min_replays')!r}") from exc

    norm_actor = str(raw_spec.get("actor") or "unauthenticated").strip().lower()
    if norm_actor == "customer":
        norm_actor = "subscriber"
    elif norm_actor in ("guest", "anon", "anonymous", "public", "visitor"):
        norm_actor = "unauthenticated"

    if strict_assertions and violated_invariant == "unauthorized_state_mutation":
        has_explicit_state_assert = any(
            bool(assertions_dict.get(k))
            for k in (
                "expected_mutated_options",
                "expected_custom_tables",
                "expected_posts_mutated",
                "expected_users_mutated",
                "expected_privilege_escalation",
            )
        )
        if not has_explicit_state_assert:
            raise SpecValidationError(
                "unauthorized_state_mutation wajib mengisi assertions eksplisit "
                "(expected_mutated_options / expected_custom_tables / expected_privilege_escalation / expected_posts_mutated / expected_users_mutated) "
                "untuk mencegah konfirmasi palsu akibat perubahan timestamp/log."
            )

    candidate: dict[str, Any] = {
        "hypothesis_id": hypothesis_id,
        "plugin_slug": plugin_slug,
        "invariant_class": violated_invariant,
        "actor": norm_actor,
        "setup_requests": norm_setup,
        "probe_request": probe_copy,
        "baseline_request": raw_spec.get("baseline_request") if isinstance(raw_spec.get("baseline_request"), dict) else None,
        "readback_request": raw_spec.get("readback_request") if isinstance(raw_spec.get("readback_request"), dict) else None,
        "nonce_harvest": _normalize_nonce_harvest(raw_spec.get("nonce_harvest")),
        "counterfactual_control": cf_norm,
        "workflow_variants": norm_workflow_variants,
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
        if not sym or sym not in slice_obj.expandable_callees:
            raise SpecValidationError(
                f"Symbol ekspansi {sym!r} tidak ada dalam daftar expandable_callees slice ini."
            )
        return AnalystDecision(
            decision="EXPAND_SYMBOL",
            expand_symbol=sym,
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
        )
        vspec_dict = {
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
        )
        vdict = {
            "hypothesis_id": vspec.hypothesis_id,
            "plugin_slug": vspec.plugin_slug,
            "invariant_class": vspec.invariant_class,
            "actor": vspec.actor,
            "setup_requests": vspec.setup_requests,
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
