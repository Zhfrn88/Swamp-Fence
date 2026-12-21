"""Deterministic multi-signal verification oracle with mandatory >=2x replay consistency."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from ..lab.manager import DockerLabManager
from ..scope.wordfence_eligibility import is_noise_option
from .client import GuardedLocalClient, HttpProbeResponse
from .telemetry import RequestTrace, StateDiff, TelemetryReader, compute_state_diff

SUPPORTED_INVARIANT_CLASSES = frozenset(
    {
        "unauthorized_state_mutation",
        "authentication_bypass",
        "authorization_bypass",
        "unauthorized_data_exposure",
        "sql_structure_anomaly",
        "arbitrary_file_operation",
        "csrf_state_mutation",
        "unescaped_output_reflection",
        "open_redirect_or_ssrf",
    }
)

STRICT_BOUNTY_ACTORS = frozenset({"unauthenticated", "subscriber"})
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

# Canonical invariant-class -> CWE family mapping (shared by the orchestrator's duplicate matcher and the
# post-freeze novelty assessor; kept next to SUPPORTED_INVARIANT_CLASSES so the vocabulary lives in one place).
INVARIANT_TO_CWES: dict[str, set[int]] = {
    "unauthorized_state_mutation": {284, 285, 862, 863, 269},
    "authentication_bypass": {287, 288, 306},
    "authorization_bypass": {862, 863, 284, 639},
    "unauthorized_data_exposure": {200, 639, 862, 863},
    "sql_structure_anomaly": {89},
    "arbitrary_file_operation": {22, 73, 434, 98},
    "csrf_state_mutation": {352},
    "unescaped_output_reflection": {79},
    "open_redirect_or_ssrf": {601, 918},
}
UNPRIVILEGED_ACTORS = frozenset({"unauthenticated", "subscriber", "contributor", "author"})
# High-privilege roles (editor, shop_manager, administrator, custom create_users) are OUT OF SCOPE
# for Wordfence Bug Bounty exploitation and excluded from PROBE_ACTORS (except CSRF/victim steps).
PROBE_ACTORS = UNPRIVILEGED_ACTORS


_AJAX_DIE_BODIES = frozenset({"", "0", "-1", "null", "false"})


_AUTH_DENIAL_PHRASES = (
    "you do not have sufficient permissions",
    "sorry, you are not allowed",
    "rest_forbidden",
    "not authorized",
    "unauthorized",
    "access denied",
    "permission denied",
    "forbidden",
    "invalid nonce",
    "nonce verification failed",
    "security check failed",
    "please log in",
    "must be logged in",
)


def _wp_response_is_success(resp: Any) -> bool:
    """Return True only when a WordPress response is a genuine success.

    WordPress AJAX handlers report failure with HTTP **200** plus `{"success": false}` (or a bare `0`/`-1`
    from `wp_die`), so `status_code < 400` alone cannot prove that a handler proceeded. Without this guard the
    `authorization_bypass` detector fires on handlers that bailed out immediately.
    """
    if int(getattr(resp, "status_code", 500)) >= 400:
        return False
    body = str(getattr(resp, "body_text", "") or "").strip()
    if body.lower() in _AJAX_DIE_BODIES:
        return False
    compact = re.sub(r"\s+", "", body[:4000]).lower()
    if '"success":false' in compact or "'success':false" in compact:
        return False
    low = body[:2000].lower()
    if any(phrase in low for phrase in _AUTH_DENIAL_PHRASES):
        return False
    return True


def _has_substantive_state_mutation(diff: StateDiff, assertions: dict[str, Any] | None = None) -> bool:
    """Return True only when non-noise DB or filesystem state changed (ignoring timestamps/transients/logs)."""
    expected_opts = {str(x) for x in ((assertions or {}).get("expected_mutated_options") or [])}
    non_noise_opts = any(
        (not is_noise_option(opt)) or (opt in expected_opts)
        for opt in (
            list(diff.watched_options_changed.keys())
            + list(diff.options_modified.keys())
            + list(diff.options_added.keys())
            + list(diff.options_deleted)
        )
    )
    return bool(
        non_noise_opts
        or diff.users_added
        or diff.users_deleted
        or diff.user_privilege_changes
        or diff.posts_added
        or diff.posts_modified
        or diff.posts_deleted
        or diff.custom_tables_mutated
        or diff.has_filesystem_mutation
    )


def _atomic_write_json(path: Path, data: Any) -> str:
    """Write JSON atomically via temp file + os.replace and return its SHA-256 hex digest."""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(raw)
    os.replace(tmp, path)
    return digest


def _attack_origin_document(spec: "VerificationSpec") -> dict[str, Any]:
    """Make the attacker path explicit and exclude administrator conditioning from exploit evidence."""
    admin_steps = [
        dict(step)
        for step in spec.setup_requests
        if str(step.get("actor") or "").strip().lower() == "administrator"
    ]
    attacker_steps = [
        dict(step)
        for step in spec.setup_requests
        if str(step.get("actor") or "").strip().lower() != "administrator"
    ]
    workflow_variants = []
    for variant in spec.workflow_variants:
        steps = [dict(step) for step in (variant.get("setup_requests") or []) if isinstance(step, dict)]
        workflow_variants.append(
            {
                "name": str(variant.get("name") or ""),
                "attacker_setup_steps": [
                    step for step in steps if str(step.get("actor") or "").strip().lower() != "administrator"
                ],
                "administrator_precondition_steps": [
                    step for step in steps if str(step.get("actor") or "").strip().lower() == "administrator"
                ],
                "probe_request": dict(variant.get("probe_request") or {}),
            }
        )
    return {
        "primary_actor": spec.actor,
        "primary_actor_is_unprivileged": spec.actor in UNPRIVILEGED_ACTORS,
        "attacker_setup_steps": attacker_steps,
        "attacker_probe": dict(spec.probe_request),
        "administrator_precondition_steps": admin_steps,
        "administrator_steps_excluded_from_attack_path": True,
        "workflow_variants": workflow_variants,
        "attack_path_rule": "Only the primary actor and non-administrator setup steps can establish exploitability.",
    }


@dataclass(frozen=True)
class VerificationSpec:
    """Declarative verification contract consumed by DeterministicOracle (no arbitrary code)."""

    hypothesis_id: str
    plugin_slug: str
    invariant_class: str
    actor: str
    probe_request: dict[str, Any]
    assertions: dict[str, Any] = field(default_factory=dict)
    baseline_request: dict[str, Any] | None = None
    setup_requests: list[dict[str, Any]] = field(default_factory=list)
    readback_request: dict[str, Any] | None = None
    nonce_harvest: dict[str, Any] | None = None
    counterfactual_control: dict[str, Any] | None = None
    workflow_variants: list[dict[str, Any]] = field(default_factory=list)
    min_replays: int = 2
    snapshot_name: str = "active"

    def __post_init__(self) -> None:
        if not self.hypothesis_id or not self.plugin_slug:
            raise ValueError("hypothesis_id dan plugin_slug wajib diisi.")
        if self.invariant_class not in SUPPORTED_INVARIANT_CLASSES:
            raise ValueError(
                f"invariant_class tidak didukung: {self.invariant_class!r}. "
                f"Pilihan: {sorted(SUPPORTED_INVARIANT_CLASSES)}"
            )
        if self.actor not in PROBE_ACTORS and self.invariant_class != "csrf_state_mutation":
            raise ValueError(
                f"Aktor uji {self.actor!r} harus salah satu dari {sorted(PROBE_ACTORS)} "
                "(kecuali skenario csrf_state_mutation)."
            )
        if int(self.min_replays) < 2:
            raise ValueError("Anti-flake invariant: min_replays wajib >= 2.")
        if not isinstance(self.probe_request, dict) or not self.probe_request.get("path"):
            raise ValueError("probe_request wajib memiliki key 'path'.")
        credential_headers = {
            str(name).strip().lower()
            for name in (self.probe_request.get("headers") or {})
            if str(name).strip().lower() in _MANUAL_CREDENTIAL_HEADERS
        }
        if credential_headers:
            raise ValueError(
                "probe_request membawa credential manual "
                f"({sorted(credential_headers)}). Gunakan actor session atau nonce_harvest."
            )
        for step in self.setup_requests:
            request = step.get("request") if isinstance(step.get("request"), dict) else step
            step_headers = {
                str(name).strip().lower()
                for name in (request.get("headers") or {})
                if str(name).strip().lower() in _MANUAL_CREDENTIAL_HEADERS
            }
            if step_headers:
                raise ValueError(
                    "setup_request membawa credential manual "
                    f"({sorted(step_headers)}). Gunakan actor session atau nonce_harvest."
                )
        if not isinstance(self.workflow_variants, list):
            raise ValueError("workflow_variants harus berupa list.")
        for variant in self.workflow_variants:
            if not isinstance(variant, dict) or not str(variant.get("name") or "").strip():
                raise ValueError("setiap workflow_variant wajib memiliki name.")
            if not isinstance(variant.get("setup_requests"), list) or not variant["setup_requests"]:
                raise ValueError("setiap workflow_variant wajib memiliki setup_requests non-empty.")
            if not isinstance(variant.get("probe_request"), dict) or not variant["probe_request"].get("path"):
                raise ValueError("setiap workflow_variant wajib memiliki probe_request.path.")
            variant_headers = {
                str(name).strip().lower()
                for name in (variant["probe_request"].get("headers") or {})
                if str(name).strip().lower() in _MANUAL_CREDENTIAL_HEADERS
            }
            if variant_headers:
                raise ValueError(
                    "workflow_variant membawa credential manual "
                    f"({sorted(variant_headers)}). Gunakan actor session atau nonce_harvest."
                )
            for step in variant.get("setup_requests") or []:
                request = step.get("request") if isinstance(step.get("request"), dict) else step
                step_headers = {
                    str(name).strip().lower()
                    for name in (request.get("headers") or {})
                    if str(name).strip().lower() in _MANUAL_CREDENTIAL_HEADERS
                }
                if step_headers:
                    raise ValueError(
                        "workflow_variant.setup_request membawa credential manual "
                        f"({sorted(step_headers)}). Gunakan actor session atau nonce_harvest."
                    )
        if self.workflow_variants:
            names = {str(v.get("name") or "").strip().lower() for v in self.workflow_variants}
            setup_shapes = {
                json.dumps(v.get("setup_requests"), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                for v in self.workflow_variants
            }
            if len(names) != len(self.workflow_variants):
                raise ValueError("workflow_variants harus memiliki nama yang unik.")
            if len(setup_shapes) < 2:
                raise ValueError("workflow_variants harus memiliki urutan setup yang berbeda.")

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> VerificationSpec:
        return cls(
            hypothesis_id=str(raw["hypothesis_id"]),
            plugin_slug=str(raw["plugin_slug"]),
            invariant_class=str(raw["invariant_class"]),
            actor=str(raw.get("actor") or "unauthenticated"),
            probe_request=dict(raw["probe_request"]),
            assertions=dict(raw.get("assertions") or {}),
            baseline_request=dict(raw["baseline_request"]) if isinstance(raw.get("baseline_request"), dict) else None,
            setup_requests=[dict(s) for s in (raw.get("setup_requests") or []) if isinstance(s, dict)],
            readback_request=dict(raw["readback_request"]) if isinstance(raw.get("readback_request"), dict) else None,
            nonce_harvest=dict(raw["nonce_harvest"]) if isinstance(raw.get("nonce_harvest"), dict) else None,
            counterfactual_control=dict(raw["counterfactual_control"]) if isinstance(raw.get("counterfactual_control"), dict) else None,
            workflow_variants=[dict(v) for v in (raw.get("workflow_variants") or []) if isinstance(v, dict)],
            min_replays=int(raw.get("min_replays", 2)),
            snapshot_name=str(raw.get("snapshot_name") or "active"),
        )


@dataclass(frozen=True)
class OracleResult:
    """Immutable deterministic verification outcome enforced by Phase 3 Hard State Gate."""

    hypothesis_id: str
    plugin_slug: str
    invariant_class: str
    actor: str
    passed: bool
    verdict: str
    replay_count: int
    replay_consistent: bool
    violation_signatures: list[str]
    signals: list[str]
    evidence_dir: str
    manifest_sha256: str
    evidence_refs: list[dict[str, str]]
    plugin_integrity: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "plugin_slug": self.plugin_slug,
            "invariant_class": self.invariant_class,
            "actor": self.actor,
            "passed": self.passed,
            "verdict": self.verdict,
            "replay_count": self.replay_count,
            "replay_consistent": self.replay_consistent,
            "violation_signatures": list(self.violation_signatures),
            "signals": list(self.signals),
            "evidence_dir": self.evidence_dir,
            "manifest_sha256": self.manifest_sha256,
            "evidence_refs": [dict(r) for r in self.evidence_refs],
            "plugin_integrity": dict(self.plugin_integrity),
        }


class DeterministicOracle:
    """Executes isolated reset -> baseline -> probe -> white-box trace -> state-diff cycles."""

    def __init__(
        self,
        lab: DockerLabManager,
        client: GuardedLocalClient | None = None,
        telemetry: TelemetryReader | None = None,
    ) -> None:
        self.lab = lab
        self.client = client or GuardedLocalClient(config=lab.config)
        self.telemetry = telemetry or TelemetryReader(lab.config.traces_dir)

    def _dispatch_request_dict(
        self,
        actor: str,
        req_spec: dict[str, Any],
        *,
        harvested_nonce: str | None = None,
        nonce_cfg: dict[str, Any] | None = None,
        traced: bool = True,
    ) -> HttpProbeResponse:
        method = str(req_spec.get("method") or "GET")
        path = str(req_spec["path"])
        query = dict(req_spec.get("query") or {}) if req_spec.get("query") else None
        form = dict(req_spec.get("form") or {}) if req_spec.get("form") else None
        json_body = req_spec.get("json_body")
        if isinstance(json_body, dict):
            json_body = dict(json_body)
        headers = dict(req_spec.get("headers") or {})

        # Inject legitimately harvested actor nonce if configured
        if harvested_nonce is not None and isinstance(nonce_cfg, dict):
            target = str(nonce_cfg.get("inject_into") or "form").lower()
            param = str(nonce_cfg.get("param_name") or "_wpnonce")
            if target == "query":
                query = query or {}
                query[param] = harvested_nonce
            elif target == "header":
                headers[param] = harvested_nonce
            elif target in ("json", "json_body") and isinstance(json_body, dict):
                json_body[param] = harvested_nonce
            else:
                form = form or {}
                form[param] = harvested_nonce

        # Materialize benign marker file uploads if declared
        multipart_files: dict[str, tuple[str, bytes, str]] | None = None
        raw_files = req_spec.get("benign_upload_files")
        if isinstance(raw_files, dict) and raw_files:
            multipart_files = {}
            for field_name, meta in raw_files.items():
                fname = str(meta.get("filename") or "sf_marker.txt")
                mime = str(meta.get("content_type") or "text/plain")
                if "content_b64" in meta:
                    content = base64.b64decode(str(meta["content_b64"]))
                else:
                    content = str(meta.get("content_text") or "SF_BENIGN_FILE_MARKER").encode("utf-8")
                multipart_files[str(field_name)] = (fname, content, mime)

        return self.client.send_probe(
            actor=actor,
            method=method,
            path=path,
            query=query,
            form=form,
            json_body=json_body,
            multipart_files=multipart_files,
            headers=headers,
            traced=traced,
        )

    @staticmethod
    def evaluate_single_cycle(
        spec: VerificationSpec,
        probe_resp: HttpProbeResponse,
        trace: RequestTrace,
        diff: StateDiff,
        *,
        baseline_trace: RequestTrace | None = None,
        readback_resp: HttpProbeResponse | None = None,
    ) -> tuple[bool, str, list[str]]:
        """Pure deterministic rule evaluation over HTTP response + white-box trace + DB/FS state diff."""
        inv = spec.invariant_class
        assertions = spec.assertions
        signals: list[str] = []

        if inv == "authentication_bypass":
            elevated, reason = trace.had_auth_elevation()
            if elevated:
                signals.append(reason)
            if diff.user_privilege_changes:
                for chg in diff.user_privilege_changes:
                    signals.append(f"db_privilege_changed:{chg['login']}")
            if diff.users_added:
                for u in diff.users_added:
                    if "administrator" in (u.get("roles") or []):
                        signals.append("rogue_administrator_created")

        elif inv == "authorization_bypass":
            # Proves the *missing/ineffective authorization check* an analyst explicitly registered,
            # which the state-diff-only detector cannot see (no DB write is required to expose or
            # perform a privileged action).
            required_cap = str(assertions.get("required_capability") or "").strip()
            if not required_cap:
                raise ValueError(
                    "authorization_bypass mewajibkan assertions.required_capability (non-kosong)."
                )
            if not re.fullmatch(r"[a-z][a-z0-9_]{1,39}", required_cap):
                raise ValueError(
                    "authorization_bypass.assertions.required_capability harus berupa slug capability "
                    f"WordPress ('manage_options', 'edit_users', ...), bukan deskripsi: {required_cap!r}."
                )
            elevated, reason = trace.had_auth_elevation()
            if elevated:
                signals.append(reason)

            plugin_checks = trace.plugin_capability_checks(spec.plugin_slug)
            # Only meaningful when EVERY check for that capability was denied while the request still
            # succeeded; a single granted check already explains why the endpoint let the request through.
            denied_required = [
                c for c in plugin_checks
                if str(c.get("requested_cap") or "") in (required_cap, "<dynamic>") and not c.get("granted")
            ] if not any(
                c.get("granted") for c in plugin_checks
                if str(c.get("requested_cap") or "") in (required_cap, "<dynamic>")
            ) else []
            checked_required = [
                c for c in plugin_checks if str(c.get("requested_cap") or "") in (required_cap, "<dynamic>")
            ]
            # A capability that the user's own stored/role caps do NOT grant, but which the check reported as
            # granted, proves it was handed over at runtime by another `user_has_cap` filter (capability
            # lending): the requester does not hold the privilege it just exercised.
            runtime_granted = [
                c for c in checked_required
                if c.get("granted") and c.get("stored_granted") is False
            ]
            responded_ok = _wp_response_is_success(probe_resp)
            if runtime_granted and responded_ok:
                signals.append(f"runtime_cap_grant:{required_cap}")
            if denied_required and responded_ok:
                signals.append(f"capability_denied_but_request_proceeded:{required_cap}")
            if not checked_required and responded_ok:
                signals.append(f"capability_never_enforced:{required_cap}")

        elif inv == "unauthorized_state_mutation":
            expected_opts = [str(x) for x in (assertions.get("expected_mutated_options") or []) if str(x).strip()]
            expected_tables = [str(x) for x in (assertions.get("expected_custom_tables") or []) if str(x).strip()]
            require_priv = bool(assertions.get("expected_privilege_escalation"))
            require_posts = bool(assertions.get("expected_posts_mutated"))
            require_users = bool(assertions.get("expected_users_mutated"))

            expected_opts_lower = {o.lower() for o in expected_opts}
            if expected_opts:
                for opt in expected_opts:
                    if opt in diff.options_modified or opt in diff.options_added or opt in diff.options_deleted:
                        signals.append(f"option_mutated:{opt}")
            # Always scan every other mutated option as well: an arbitrary option write usually lands on an
            # attacker-chosen key the analyst did not name, and a narrow scan would miss it entirely.
            for opt in sorted(diff.watched_options_changed.keys()):
                if not is_noise_option(opt) and opt.lower() not in expected_opts_lower:
                    signals.append(f"watched_option_mutated:{opt}")
            for opt in sorted(diff.options_modified.keys()):
                if not is_noise_option(opt) and opt.lower() not in expected_opts_lower:
                    signals.append(f"option_modified:{opt}")
            for opt in sorted(diff.options_added.keys()):
                if not is_noise_option(opt) and opt.lower() not in expected_opts_lower:
                    signals.append(f"option_added:{opt}")
            for opt in diff.options_deleted:
                if not is_noise_option(opt) and opt.lower() not in expected_opts_lower:
                    signals.append(f"option_deleted:{opt}")

            if diff.user_privilege_changes:
                for chg in diff.user_privilege_changes:
                    signals.append(f"user_privilege_mutated:{chg['login']}")
            # User/post writes by an unprivileged actor are reported regardless of which assertion the
            # analyst emphasised: a claim of "privilege escalation" must not hide the observed user write.
            if diff.users_added:
                signals.append(f"users_added:{len(diff.users_added)}")
            if diff.users_deleted:
                signals.append(f"users_deleted:{len(diff.users_deleted)}")
            if diff.posts_modified or diff.posts_deleted or diff.posts_added:
                signals.append(
                    f"posts_mutated:add={len(diff.posts_added)},mod={len(diff.posts_modified)},del={len(diff.posts_deleted)}"
                )
            if expected_tables:
                for ctbl in diff.custom_tables_mutated:
                    if ctbl in expected_tables:
                        signals.append(f"custom_table_mutated:{ctbl}")
            for ctbl in diff.custom_tables_mutated:
                if ctbl not in expected_tables:
                    signals.append(f"custom_table_mutated:{ctbl}")

            if signals:
                cap_checks = trace.plugin_capability_checks(spec.plugin_slug)
                if not cap_checks:
                    signals.append("telemetry:zero_plugin_capability_checks")
                elif all(not c.get("granted") for c in cap_checks):
                    signals.append("telemetry:mutation_despite_denied_capability")

        elif inv == "unauthorized_data_exposure":
            markers = [str(m) for m in (assertions.get("forbidden_data_markers") or []) if m]
            if not markers:
                raise ValueError(
                    "unauthorized_data_exposure mewajibkan assertions.forbidden_data_markers (non-kosong)."
                )
            if probe_resp.status_code < 400:
                for marker in markers:
                    if marker in probe_resp.body_text:
                        signals.append(f"exposed_confidential_marker:{hashlib.sha256(marker.encode()).hexdigest()[:10]}")

        elif inv == "sql_structure_anomaly":
            canaries = [str(c) for c in (assertions.get("canary_tokens") or []) if c]
            if not canaries:
                raise ValueError("sql_structure_anomaly mewajibkan assertions.canary_tokens (non-kosong).")
            base_err = bool(baseline_trace and baseline_trace.db_last_error)
            anomalous, sql_signals = trace.detect_sql_structure_anomaly(
                canaries,
                plugin_slug=spec.plugin_slug,
                baseline_had_db_error=base_err,
            )
            if anomalous:
                signals.extend(sql_signals)

        elif inv == "arbitrary_file_operation":
            for ex in diff.exec_files_added:
                signals.append(f"exec_file_added:{ex}")
            for ex in diff.exec_files_modified:
                signals.append(f"exec_file_modified:{ex}")
            for ex in diff.exec_files_deleted:
                signals.append(f"exec_file_deleted:{ex}")
            for up_del in diff.uploads_deleted:
                signals.append(f"upload_deleted:{up_del}")

            expected_files = [str(p) for p in (assertions.get("expected_file_paths") or [])]
            for ef in expected_files:
                if ef in diff.uploads_added or ef in diff.uploads_modified:
                    signals.append(f"target_file_written:{ef}")

            read_markers = [str(m) for m in (assertions.get("file_read_markers") or []) if m]
            probe_req_serialized = json.dumps(spec.probe_request, ensure_ascii=False)
            if probe_resp.status_code < 400:
                for rm in read_markers:
                    # Reject self-echoed request strings so reflected query/form text cannot masquerade as LFI.
                    if rm in probe_resp.body_text and rm not in probe_req_serialized:
                        signals.append(f"arbitrary_file_content_read:{hashlib.sha256(rm.encode()).hexdigest()[:10]}")

        elif inv == "csrf_state_mutation":
            if _has_substantive_state_mutation(diff, assertions):
                if not trace.any_valid_nonce(spec.plugin_slug):
                    signals.append(f"state_mutated_without_valid_nonce:{diff.structural_signature()}")
                    if trace.had_failed_nonce_checks():
                        signals.append("telemetry:failed_nonce_return_value_ignored")

        elif inv == "unescaped_output_reflection":
            canary = str(assertions.get("html_reflection_canary") or "")
            if not canary or not any(ch in canary for ch in ('"', "'", "<", ">")):
                raise ValueError(
                    "unescaped_output_reflection mewajibkan assertions.html_reflection_canary yang memuat karakter konteks HTML (<, >, ', \")."
                )
            target_resp = readback_resp or probe_resp
            ctype = ""
            for hk, hv in target_resp.response_headers_redacted.items():
                if hk.lower() == "content-type":
                    ctype = hv.lower()
                    break
            is_html = ("text/html" in ctype) or (ctype == "" and "<html" in target_resp.body_text.lower())
            if target_resp.status_code == 200 and is_html:
                if canary in target_resp.body_text:
                    signals.append("unescaped_html_canary_reflected")
                else:
                    # Event handler attributes (onClick="...", onLoad='...') HTML-decode entities before JS parsing
                    for _m in re.finditer(r"""\bon[a-z]+\s*=\s*(?:"([^"]*)"|'([^']*)')""", target_resp.body_text, re.IGNORECASE):
                        _attr_val = _m.group(1) if _m.group(1) is not None else (_m.group(2) or "")
                        if canary in html.unescape(_attr_val):
                            signals.append("unescaped_html_canary_reflected")
                            signals.append("event_handler_entity_breakout")
                            break

        elif inv == "open_redirect_or_ssrf":
            canary_urls = [str(u) for u in (assertions.get("canary_urls") or []) if str(u).strip()]
            for key_name in ("redirect_canary", "ssrf_canary"):
                if assertions.get(key_name):
                    canary_urls.append(str(assertions[key_name]))
            if not canary_urls:
                raise ValueError(
                    "open_redirect_or_ssrf mewajibkan assertions.canary_urls / redirect_canary / ssrf_canary non-kosong."
                )
            loc_hdr = ""
            for hk, hv in probe_resp.response_headers_redacted.items():
                if hk.lower() == "location":
                    loc_hdr = hv
                    break
            hit, redir_signals = trace.detect_redirect_or_ssrf(canary_urls, location_header=loc_hdr)
            if hit:
                signals.extend(redir_signals)

        violated = len(signals) > 0
        sig_payload = json.dumps(
            {
                "inv": inv,
                "signals": sorted(signals),
                "diff_sig": diff.structural_signature() if diff.has_any_mutation else "no_mutation",
            },
            sort_keys=True,
        ).encode("utf-8")
        signature = hashlib.sha256(sig_payload).hexdigest()[:16] if violated else "SAFE"
        return violated, signature, signals

    def _ensure_lab_canaries(self) -> None:
        """Ensure deterministic benign read canary exists inside runtime directory when running against Docker."""
        if isinstance(self.lab, DockerLabManager):
            self.lab.config.ensure_directories()
            canary_file = self.lab.config.runtime_dir / "sf_lfi_canary.txt"
            if not canary_file.is_file():
                canary_file.write_text("SF_LFI_CANARY_8E3D_TEST_FILE\n", encoding="utf-8")

    def _run_setup_step(self, step: dict[str, Any], default_actor: str) -> None:
        step_actor = str(step.get("actor") or default_actor).strip().lower()
        if hasattr(self.client, "ensure_authenticated"):
            self.client.ensure_authenticated(step_actor)
        step_nonce: str | None = None
        nh = step.get("nonce_harvest")
        if isinstance(nh, dict) and nh.get("page_path") and nh.get("extract_regex"):
            step_nonce = self.client.harvest_actor_nonce(
                actor=step_actor,
                page_path=str(nh["page_path"]),
                extract_regex=str(nh["extract_regex"]),
            )
        req_dict = step.get("request") if isinstance(step.get("request"), dict) else step
        self._dispatch_request_dict(
            step_actor,
            req_dict,
            harvested_nonce=step_nonce,
            nonce_cfg=nh if isinstance(nh, dict) else None,
            traced=False,
        )

    def _execute_single_cycle(
        self,
        spec: VerificationSpec,
        workflow_variant: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute one clean snapshot reset -> setup -> probe -> trace -> diff cycle."""
        if isinstance(workflow_variant, dict):
            spec = replace(
                spec,
                setup_requests=[
                    dict(step) for step in (workflow_variant.get("setup_requests") or []) if isinstance(step, dict)
                ],
                probe_request=dict(workflow_variant.get("probe_request") or spec.probe_request),
            )
        baseline_trace: RequestTrace | None = None
        if spec.baseline_request:
            self.lab.reset(spec.snapshot_name)
            self.client.invalidate_sessions()
            base_resp = self._dispatch_request_dict(spec.actor, spec.baseline_request, traced=True)
            if base_resp.trace_id:
                baseline_trace = self.telemetry.read_trace(base_resp.trace_id)

        self.lab.reset(spec.snapshot_name)
        self.client.invalidate_sessions()

        # Run administrator fixture pre-conditioning BEFORE capturing clean attacker baseline state
        admin_steps = [s for s in spec.setup_requests if str(s.get("actor") or "").lower() == "administrator"]
        attacker_steps = [s for s in spec.setup_requests if str(s.get("actor") or "").lower() != "administrator"]
        for adm_step in admin_steps:
            self._run_setup_step(adm_step, "administrator")

        if hasattr(self.client, "ensure_authenticated"):
            self.client.ensure_authenticated(spec.actor)
        before_state = self.lab.capture_state()

        for atk_step in attacker_steps:
            self._run_setup_step(atk_step, spec.actor)

        harvested_nonce: str | None = None
        if spec.nonce_harvest:
            nh_cfg = spec.nonce_harvest if isinstance(spec.nonce_harvest, dict) else {}
            page_path = str(nh_cfg.get("page_path") or "").strip()
            extract_regex = str(nh_cfg.get("extract_regex") or "").strip()
            if not page_path or not extract_regex:
                # Never let a malformed harvest block crash the whole run: report it as a spec error so the
                # caller records LAB_EXEC_ERROR and the research loop can refine the experiment.
                raise ValueError(
                    "nonce_harvest wajib memiliki 'page_path' dan 'extract_regex' "
                    f"(diterima: {sorted(nh_cfg.keys())})."
                )
            try:
                re.compile(extract_regex)
            except re.error as exc:
                raise ValueError(f"nonce_harvest.extract_regex bukan regex valid: {exc}") from exc
            harvested_nonce = self.client.harvest_actor_nonce(
                actor=spec.actor,
                page_path=page_path,
                extract_regex=extract_regex,
            )

        probe_resp = self._dispatch_request_dict(
            spec.actor,
            spec.probe_request,
            harvested_nonce=harvested_nonce,
            nonce_cfg=spec.nonce_harvest,
            traced=True,
        )
        assert probe_resp.trace_id is not None
        probe_trace = self.telemetry.read_trace(probe_resp.trace_id)

        after_state = self.lab.capture_state()
        diff = compute_state_diff(before_state, after_state)

        readback_resp: HttpProbeResponse | None = None
        if spec.readback_request:
            rb_actor = str(spec.readback_request.get("actor") or "administrator")
            readback_resp = self._dispatch_request_dict(rb_actor, spec.readback_request, traced=False)

        violated, sig, signals = self.evaluate_single_cycle(
            spec,
            probe_resp,
            probe_trace,
            diff,
            baseline_trace=baseline_trace,
            readback_resp=readback_resp,
        )
        return {
            "violated": violated,
            "signature": sig,
            "signals": signals,
            "harvested_nonce_present": harvested_nonce is not None,
            "probe_resp": probe_resp,
            "readback_resp": readback_resp,
            "probe_trace": probe_trace,
            "diff": diff,
        }

    def run_single_experiment(self, spec: VerificationSpec) -> dict[str, Any]:
        """Run one exploratory lab cycle returning full HTTP + white-box telemetry feedback for iterative refinement."""
        self._ensure_lab_canaries()
        if isinstance(self.lab, DockerLabManager):
            plugin_integrity = self.lab.assert_plugin_unmodified(spec.plugin_slug)
        elif hasattr(self.lab, "assert_plugin_unmodified"):
            integrity_file = self.lab.config.runtime_dir / f"plugin_integrity_{spec.plugin_slug}.json"
            plugin_integrity = self.lab.assert_plugin_unmodified(spec.plugin_slug) if integrity_file.is_file() else {}
        else:
            plugin_integrity = {}

        try:
            cyc = self._execute_single_cycle(spec)
            workflow_variant_observations: list[dict[str, Any]] = []
            for variant in spec.workflow_variants:
                variant_cycle = self._execute_single_cycle(spec, workflow_variant=variant)
                workflow_variant_observations.append(
                    {
                        "name": str(variant.get("name") or ""),
                        "violated": bool(variant_cycle["violated"]),
                        "signature": variant_cycle["signature"],
                        "signals": variant_cycle["signals"],
                        "http_probe": {
                            "status_code": variant_cycle["probe_resp"].status_code,
                            "body_preview": variant_cycle["probe_resp"].body_text[:2000],
                        },
                        "state_diff": variant_cycle["diff"].to_dict(),
                    }
                )
        finally:
            self.lab.reset(spec.snapshot_name)
            self.client.invalidate_sessions()

        probe_resp: HttpProbeResponse = cyc["probe_resp"]
        probe_trace: RequestTrace = cyc["probe_trace"]
        diff: StateDiff = cyc["diff"]
        readback_resp: HttpProbeResponse | None = cyc["readback_resp"]
        return {
            "hypothesis_id": spec.hypothesis_id,
            "violated": cyc["violated"],
            "signature": cyc["signature"],
            "signals": cyc["signals"],
            "harvested_nonce_present": cyc["harvested_nonce_present"],
            "http_probe": {
                "status_code": probe_resp.status_code,
                "headers": probe_resp.response_headers_redacted,
                "body_preview": probe_resp.body_text[:2000],
            },
            "http_readback": (
                {
                    "status_code": readback_resp.status_code,
                    "body_preview": readback_resp.body_text[:1500],
                }
                if readback_resp
                else None
            ),
            "telemetry_summary": probe_trace.compact_feedback_summary(plugin_slug=spec.plugin_slug),
            "state_diff": diff.to_dict(),
            "plugin_integrity": plugin_integrity,
            "workflow_variants": workflow_variant_observations,
        }

    def verify(self, spec: VerificationSpec, *, evidence_root: Path) -> OracleResult:
        """Run >=2 clean reset-and-probe cycles and persist SHA-256 verified evidence artifacts."""
        self._ensure_lab_canaries()
        hyp_dir = Path(evidence_root).resolve() / spec.hypothesis_id
        hyp_dir.mkdir(parents=True, exist_ok=True)

        evidence_refs: list[dict[str, str]] = []
        cycle_violated: list[bool] = []
        cycle_signatures: list[str] = []
        aggregated_signals: list[str] = []
        counterfactual_blocked_ok = True
        plugin_integrity_proof: dict[str, Any] = {}
        workflow_variant_results: list[dict[str, Any]] = []

        origin_doc = _attack_origin_document(spec)
        origin_sha = _atomic_write_json(hyp_dir / "attack_origin.json", origin_doc)
        evidence_refs.append({"role": "attack_origin", "file": "attack_origin.json", "sha256": origin_sha})

        # Pre-flight Zero-Modification Proof: verify target plugin code is 100% untouched before running probes
        if isinstance(self.lab, DockerLabManager):
            plugin_integrity_proof = self.lab.assert_plugin_unmodified(spec.plugin_slug)
        elif hasattr(self.lab, "assert_plugin_unmodified"):
            integrity_file = self.lab.config.runtime_dir / f"plugin_integrity_{spec.plugin_slug}.json"
            if integrity_file.is_file():
                plugin_integrity_proof = self.lab.assert_plugin_unmodified(spec.plugin_slug)

        spec_sha = _atomic_write_json(hyp_dir / "verification_spec.json", {
            "hypothesis_id": spec.hypothesis_id,
            "plugin_slug": spec.plugin_slug,
            "invariant_class": spec.invariant_class,
            "actor": spec.actor,
            "attack_origin": origin_doc,
            "min_replays": spec.min_replays,
            "snapshot_name": spec.snapshot_name,
            "setup_requests": spec.setup_requests,
            "probe_request": spec.probe_request,
            "counterfactual_control": spec.counterfactual_control,
            "workflow_variants": spec.workflow_variants,
            "assertions": spec.assertions,
        })
        evidence_refs.append({"role": "verification_spec", "file": "verification_spec.json", "sha256": spec_sha})

        try:
            # Optional Counterfactual Peer-Guard Control: eliminates benign public-feature false positives!
            if isinstance(spec.counterfactual_control, dict) and isinstance(
                spec.counterfactual_control.get("request"), dict
            ):
                self.lab.reset(spec.snapshot_name)
                self.client.invalidate_sessions()
                ctrl_actor = str(spec.counterfactual_control.get("actor") or spec.actor)
                if hasattr(self.client, "ensure_authenticated"):
                    # Authenticate before taking ctrl_before snapshot so wp_login side effects do not pollute StateDiff
                    self.client.ensure_authenticated(ctrl_actor)
                ctrl_before = self.lab.capture_state()
                ctrl_resp = self._dispatch_request_dict(
                    ctrl_actor,
                    dict(spec.counterfactual_control["request"]),
                    traced=True,
                )
                ctrl_after = self.lab.capture_state()
                ctrl_diff = compute_state_diff(ctrl_before, ctrl_after)
                expect_blocked = bool(spec.counterfactual_control.get("expect_blocked", True))
                ctrl_violated = False
                ctrl_signals: list[str] = []
                if ctrl_resp.trace_id:
                    ctrl_trace = self.telemetry.read_trace(ctrl_resp.trace_id)
                    ctrl_spec = replace(
                        spec,
                        actor=ctrl_actor if ctrl_actor in PROBE_ACTORS else spec.actor,
                        probe_request=dict(spec.counterfactual_control["request"]),
                    )
                    ctrl_violated, _, ctrl_signals = self.evaluate_single_cycle(
                        ctrl_spec,
                        ctrl_resp,
                        ctrl_trace,
                        ctrl_diff,
                    )
                if expect_blocked and (_has_substantive_state_mutation(ctrl_diff, spec.assertions) or ctrl_violated):
                    counterfactual_blocked_ok = False
                ctrl_sha = _atomic_write_json(
                    hyp_dir / "counterfactual_control.json",
                    {
                        "actor": ctrl_actor,
                        "expect_blocked": expect_blocked,
                        "counterfactual_blocked_ok": counterfactual_blocked_ok,
                        "control_violated": ctrl_violated,
                        "control_signals": ctrl_signals,
                        "http_status": ctrl_resp.status_code,
                        "state_diff": ctrl_diff.to_dict(),
                    },
                )
                evidence_refs.append(
                    {"role": "counterfactual_control", "file": "counterfactual_control.json", "sha256": ctrl_sha}
                )

            for replay_idx in range(1, spec.min_replays + 1):
                cyc = self._execute_single_cycle(spec)
                violated = cyc["violated"]
                sig = cyc["signature"]
                signals = cyc["signals"]
                harvested_nonce_present = cyc["harvested_nonce_present"]
                probe_resp = cyc["probe_resp"]
                readback_resp = cyc["readback_resp"]
                probe_trace = cyc["probe_trace"]
                diff = cyc["diff"]

                cycle_violated.append(violated)
                cycle_signatures.append(sig)
                for s in signals:
                    if s not in aggregated_signals:
                        aggregated_signals.append(s)

                cycle_doc = {
                    "replay_index": replay_idx,
                    "violated": violated,
                    "signature": sig,
                    "signals": signals,
                    "harvested_nonce_present": harvested_nonce_present,
                    "http_probe": probe_resp.to_dict(),
                    "http_readback": readback_resp.to_dict() if readback_resp else None,
                    "telemetry_trace": probe_trace.raw,
                    "state_diff": diff.to_dict(),
                }
                fname = f"replay_{replay_idx:02d}.json"
                fsha = _atomic_write_json(hyp_dir / fname, cycle_doc)
                evidence_refs.append({"role": f"replay_{replay_idx:02d}", "file": fname, "sha256": fsha})

            # Workflow variants are supplemental lifecycle checks. They run from clean reset and
            # are recorded for coverage, while the primary finding verdict remains based on the
            # canonical probe's repeated consistency. This prevents an out-of-order safe control
            # from incorrectly invalidating a vulnerability that requires the expected sequence.
            for variant_idx, variant in enumerate(spec.workflow_variants, start=1):
                variant_cycle = self._execute_single_cycle(spec, workflow_variant=variant)
                variant_doc = {
                    "variant_index": variant_idx,
                    "name": str(variant.get("name") or f"variant_{variant_idx}"),
                    "violated": bool(variant_cycle["violated"]),
                    "signature": variant_cycle["signature"],
                    "signals": variant_cycle["signals"],
                    "http_probe": variant_cycle["probe_resp"].to_dict(),
                    "state_diff": variant_cycle["diff"].to_dict(),
                }
                workflow_variant_results.append(variant_doc)
                fname = f"workflow_variant_{variant_idx:02d}.json"
                fsha = _atomic_write_json(hyp_dir / fname, variant_doc)
                evidence_refs.append({"role": f"workflow_variant_{variant_idx:02d}", "file": fname, "sha256": fsha})
        finally:
            # Always restore lab back to clean snapshot & re-verify 0 bytes of plugin source changed!
            self.lab.reset(spec.snapshot_name)
            self.client.invalidate_sessions()
            if isinstance(self.lab, DockerLabManager):
                plugin_integrity_proof = self.lab.assert_plugin_unmodified(spec.plugin_slug)
            elif hasattr(self.lab, "assert_plugin_unmodified"):
                integrity_file = self.lab.config.runtime_dir / f"plugin_integrity_{spec.plugin_slug}.json"
                if integrity_file.is_file():
                    plugin_integrity_proof = self.lab.assert_plugin_unmodified(spec.plugin_slug)

        all_violated = len(cycle_violated) == spec.min_replays and all(cycle_violated)
        consistent = len(set(cycle_signatures)) == 1
        passed = bool(all_violated and consistent and counterfactual_blocked_ok)

        if not counterfactual_blocked_ok and all_violated:
            # The probe reproducibly violated the property, but the "public/benign" control mutated too.
            # That is an unresolved control, not proof of intended behaviour - keep it explicit.
            verdict = "BENIGN_INTENDED_BEHAVIOR"
        elif not counterfactual_blocked_ok:
            # Nothing was violated in the first place, so the control mutation is not the reason for the
            # outcome; reporting "benign intended behaviour" here would be misleading.
            verdict = "SAFE_OR_BLOCKED"
        elif passed:
            verdict = "CONFIRMED_VIOLATION"
        elif any(cycle_violated) and not consistent:
            verdict = "INCONSISTENT_REPLAY"
        else:
            verdict = "SAFE_OR_BLOCKED"

        manifest_doc = {
            "hypothesis_id": spec.hypothesis_id,
            "plugin_slug": spec.plugin_slug,
            "invariant_class": spec.invariant_class,
            "actor": spec.actor,
            "passed": passed,
            "verdict": verdict,
            "replay_count": len(cycle_violated),
            "replay_consistent": consistent,
            "counterfactual_blocked_ok": counterfactual_blocked_ok,
            "counterfactual_control_mutated": not counterfactual_blocked_ok,
            "workflow_variant_count": len(workflow_variant_results),
            "workflow_variant_results": workflow_variant_results,
            "probe_violations_observed": sum(1 for v in cycle_violated if v),
            "plugin_integrity": plugin_integrity_proof,
            "violation_signatures": cycle_signatures,
            "signals": aggregated_signals,
            "artifacts": evidence_refs,
        }
        manifest_sha = _atomic_write_json(hyp_dir / "manifest.json", manifest_doc)

        return OracleResult(
            hypothesis_id=spec.hypothesis_id,
            plugin_slug=spec.plugin_slug,
            invariant_class=spec.invariant_class,
            actor=spec.actor,
            passed=passed,
            verdict=verdict,
            replay_count=len(cycle_violated),
            replay_consistent=consistent,
            violation_signatures=cycle_signatures,
            signals=aggregated_signals,
            evidence_dir=str(hyp_dir),
            manifest_sha256=manifest_sha,
            evidence_refs=evidence_refs,
            plugin_integrity=plugin_integrity_proof,
        )
