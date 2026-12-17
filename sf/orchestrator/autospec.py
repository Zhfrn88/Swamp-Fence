"""Deterministic bounded fallback VerificationSpec generator so high-signal slices still reach the lab."""

from __future__ import annotations

import re
from typing import Any

from ..wp_slicer.models import CompactSlice
from .prompts import (
    DEFAULT_LAB_FIXTURES,
    AnalystDecision,
    SpecValidationError,
    normalize_verification_spec_dict,
)

_HIGH_SIGNAL_FLAGS = frozenset(
    {
        "UNAUTH_ENTRYPOINT",
        "REST_PERMISSION_RETURN_TRUE",
        "IS_ADMIN_TRAP",
        "NONCE_WITHOUT_CAPABILITY",
        "IGNORED_NONCE_RETURN",
        "IGNORED_CAPABILITY_RETURN",
        "AJAX_REFERER_DIE_DISABLED_IGNORED",
        "POST_PREPARE_SQL_CONCAT",
        "RAW_WPDB_QUERY",
        "ARBITRARY_OPTION_KEY",
        "DYNAMIC_CAPABILITY_CHECK",
    }
)

_VERIFIABLE_TRACKS = frozenset(
    {
        "sqli",
        "xss_echo",
        "xss_csrf",
        "auth_priv_esc",
        "idor_post_mutation",
        "data_exposure",
        "file_ops",
    }
)

_ID_PARAM_NAMES = frozenset(
    {
        "id",
        "post",
        "post_id",
        "postid",
        "user",
        "user_id",
        "userid",
        "order_id",
        "item_id",
        "record_id",
        "entry_id",
        "attachment_id",
        "term_id",
        "role_id",
        "acl_id",
        "group_id",
        "object_id",
        "page_id",
        "product_id",
        "customer_id",
        "profile_id",
    }
)

_ACTION_PREFIXES: tuple[str, ...] = (
    "wp_ajax_nopriv_",
    "wp_ajax_",
    "admin_post_nopriv_",
    "admin_post_",
    "wc_ajax_",
    "woocommerce_api_",
)

_PATH_REGEX_RE = re.compile(r"\(\?P<[^>]+>[^)]*\)|\([^)]*\)")
_PARAM_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _scan_code_params(slice_obj: CompactSlice) -> list[tuple[str, str, str]]:
    """Collect concrete input parameter names from reachable_sources AND the slice's own PHP code."""
    params: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(kind: str, source: str, param: str) -> None:
        clean = (param or "").strip()
        if not clean or clean == "*" or not _PARAM_NAME_RE.match(clean):
            return
        key = (source, clean)
        if key not in seen:
            seen.add(key)
            params.append((kind, source, clean))

    for src in slice_obj.reachable_sources:
        kind = str(src.get("kind") or "")
        source = str(src.get("source") or "")
        if kind == "superglobal":
            _add("superglobal", source, str(src.get("param") or ""))
        elif kind == "rest_request":
            _add("rest_request", "rest_request", str(src.get("param") or ""))

    for blk in slice_obj.code_blocks:
        code = str(blk.get("code") or "")
        if not code:
            continue
        for m in re.finditer(r"get_param\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]", code):
            _add("rest_request", "rest_request", m.group(1))
        for m in re.finditer(r"get_json_params\s*\(\s*\)\s*\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]", code):
            _add("rest_request", "rest_request", m.group(1))
        for m in re.finditer(r"\$_(POST|GET|REQUEST)\s*\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]", code):
            _add("superglobal", f"$_{m.group(1)}", m.group(2))
        for m in re.finditer(r"\$_(FILES)\s*\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]", code):
            _add("files", "$_FILES", m.group(2))
    return params


def _is_id_param(name: str) -> bool:
    low = name.strip().lower()
    return low in _ID_PARAM_NAMES or low.endswith("_id")


def _infer_invariant(slice_obj: CompactSlice) -> str | None:
    flags = set(slice_obj.static_risk_flags)
    sink_tracks = {str(s.get("track") or "") for s in slice_obj.reachable_sinks}

    if "sqli" in sink_tracks or "POST_PREPARE_SQL_CONCAT" in flags or "RAW_WPDB_QUERY" in flags:
        return "sql_structure_anomaly"
    if "xss_echo" in sink_tracks:
        return "unescaped_output_reflection"
    if "xss_csrf" in sink_tracks or slice_obj.track == "xss_csrf":
        return "csrf_state_mutation"
    if "data_exposure" in sink_tracks or any(
        "data_confidentiality" in f.lower() or "DATA_CONFIDENTIALITY" in f for f in flags
    ):
        return "unauthorized_data_exposure"
    if "file_ops" in sink_tracks and any(
        "upload" in str(s.get("sink") or "").lower() for s in slice_obj.reachable_sinks
    ):
        return "arbitrary_file_operation"
    if (sink_tracks & {"auth_priv_esc", "idor_post_mutation"}) or slice_obj.track in {
        "auth_priv_esc",
        "idor_post_mutation",
    }:
        return "unauthorized_state_mutation"
    if any("PKG_INVARIANT_DEVIATION" in f for f in flags):
        return "unauthorized_state_mutation"
    return None


def _benign_value(name: str, invariant: str, fixtures: dict[str, Any]) -> str:
    if invariant == "sql_structure_anomaly":
        return str(fixtures.get("sql_quote_canary") or "1'SF_SQL_CANARY")
    if invariant == "unescaped_output_reflection":
        return str(fixtures.get("html_delimiter_canary") or "sf_canary_\"'><7f3a")
    if _is_id_param(name):
        return str(fixtures.get("admin_private_post_id") or 4)
    return "sf_probe_marker"


def _populate_probe(
    probe: dict[str, Any],
    params: list[tuple[str, str, str]],
    invariant: str,
    fixtures: dict[str, Any],
) -> None:
    upload_handled = False
    for kind, source, param in params:
        if source == "$_FILES" or kind == "files":
            uploads = probe.setdefault("benign_upload_files", {})
            uploads[param] = {
                "filename": "sf_marker.txt",
                "content_text": "SF_BENIGN_FILE_MARKER",
                "content_type": "text/plain",
            }
            upload_handled = True
            continue
        value = _benign_value(param, invariant, fixtures)
        if kind == "rest_request":
            probe.setdefault("json_body", {})[param] = value
        elif source == "$_GET":
            probe.setdefault("query", {})[param] = value
        else:
            probe.setdefault("form", {})[param] = value

    if invariant == "arbitrary_file_operation" and not upload_handled:
        uploads = probe.setdefault("benign_upload_files", {})
        uploads.setdefault(
            "file",
            {
                "filename": "sf_marker.txt",
                "content_text": "SF_BENIGN_FILE_MARKER",
                "content_type": "text/plain",
            },
        )

    if invariant == "unauthorized_data_exposure":
        blocks = [b for b in (probe.get("form"), probe.get("query"), probe.get("json_body")) if isinstance(b, dict)]
        if not any(_is_id_param(k) for b in blocks for k in b.keys()):
            admin_id = str(fixtures.get("admin_private_post_id") or 4)
            probe.setdefault("query", {})["post_id"] = admin_id
            probe.setdefault("form", {})["post_id"] = admin_id


def is_high_signal_slice(slice_obj: CompactSlice) -> bool:
    flags = set(slice_obj.static_risk_flags)
    if not (flags & _HIGH_SIGNAL_FLAGS) and not any(
        "PKG_INVARIANT_DEVIATION" in f for f in flags
    ):
        return False
    guards = slice_obj.effective_guards or {}
    if guards.get("has_strong_capability"):
        return False
    track = str(slice_obj.track or "")
    sink_tracks = {str(s.get("track") or "") for s in slice_obj.reachable_sinks}
    if track in _VERIFIABLE_TRACKS or (sink_tracks & _VERIFIABLE_TRACKS):
        return True
    return any("PKG_INVARIANT_DEVIATION" in f for f in flags)


def build_deterministic_fallback_spec(
    slice_obj: CompactSlice,
    *,
    hypothesis_id: str,
    lab_fixtures: dict[str, Any] | None = None,
) -> AnalystDecision | None:
    """Deterministically turn a high-signal DISMISS_SAFE slice into a bounded lab attempt (zero LLM tokens)."""
    if not is_high_signal_slice(slice_obj):
        return None

    guards = slice_obj.effective_guards or {}
    if (
        guards.get("has_any_enforced_capability")
        and guards.get("has_enforced_nonce")
        and slice_obj.track != "xss_csrf"
    ):
        # Both capability and CSRF guards already cover this slice; trust the analyzer pruning.
        return None

    fixtures = {**DEFAULT_LAB_FIXTURES, **(lab_fixtures or {})}
    invariant = _infer_invariant(slice_obj)
    if invariant is None:
        return None

    ep = slice_obj.entrypoint or {}
    kind = str(ep.get("kind") or "")
    action = str(ep.get("action_name") or "").strip()
    hook = str(ep.get("hook_or_route") or "").strip()
    actor = (
        "unauthenticated"
        if str(ep.get("default_auth") or "") == "unauthenticated"
        else "subscriber"
    )

    probe: dict[str, Any] = {
        "method": "POST",
        "path": "/",
        "query": {},
        "form": {},
        "json_body": None,
        "headers": {},
    }

    if kind in ("wp_ajax", "wp_ajax_nopriv", "admin_post", "admin_post_nopriv"):
        probe["path"] = (
            "/wp-admin/admin-ajax.php"
            if kind.startswith("wp_ajax")
            else "/wp-admin/admin-post.php"
        )
        probe["method"] = "POST"
        if action and action != "<dynamic>" and not action.startswith("wp_ajax"):
            probe["form"]["action"] = action
        else:
            for pfx in _ACTION_PREFIXES:
                if hook.startswith(pfx):
                    probe["form"]["action"] = hook[len(pfx):]
                    break
        if not probe["form"].get("action"):
            return None
    elif kind == "rest_route":
        probe["path"] = _PATH_REGEX_RE.sub("1", hook) if hook else "/wp-json/"
        probe["method"] = "POST"
    elif kind == "shortcode":
        probe["method"] = "GET"
        probe["path"] = "/"
    else:
        return None

    _populate_probe(probe, _scan_code_params(slice_obj), invariant, fixtures)
    if not probe.get("json_body"):
        probe["json_body"] = None
    if not probe.get("benign_upload_files"):
        probe.pop("benign_upload_files", None)

    try:
        spec = normalize_verification_spec_dict(
            {
                "actor": actor,
                "probe_request": probe,
                "assertions": {},
            },
            hypothesis_id=hypothesis_id,
            plugin_slug=slice_obj.plugin_slug,
            violated_invariant=invariant,
            entrypoint=ep,
        )
    except (SpecValidationError, ValueError, TypeError):
        return None

    spec_dict = {
        "hypothesis_id": spec.hypothesis_id,
        "plugin_slug": spec.plugin_slug,
        "invariant_class": spec.invariant_class,
        "actor": spec.actor,
        "probe_request": spec.probe_request,
        "baseline_request": spec.baseline_request,
        "readback_request": spec.readback_request,
        "nonce_harvest": spec.nonce_harvest,
        "counterfactual_control": spec.counterfactual_control,
        "assertions": spec.assertions,
        "min_replays": spec.min_replays,
        "snapshot_name": spec.snapshot_name,
    }
    return AnalystDecision(
        decision="PROPOSE_HYPOTHESIS",
        title=f"{slice_obj.plugin_slug} - Deterministic {invariant} fallback ({kind or slice_obj.track})",
        severity_tier=slice_obj.severity_tier,
        violated_invariant=invariant,
        root_cause_summary=(
            f"Deterministic fallback spec from slice {slice_obj.slice_id}: {kind or slice_obj.track} "
            f"entrypoint reaches {invariant} without a strong capability guard."
        ),
        verification_spec=spec,
        verification_spec_raw=spec_dict,
    )
