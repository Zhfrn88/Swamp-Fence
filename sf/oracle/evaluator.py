"""Deterministic multi-signal verification oracle with mandatory >=2x replay consistency."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..lab.manager import DockerLabManager
from .client import GuardedLocalClient, HttpProbeResponse
from .telemetry import RequestTrace, StateDiff, TelemetryReader, compute_state_diff

SUPPORTED_INVARIANT_CLASSES = frozenset(
    {
        "unauthorized_state_mutation",
        "authentication_bypass",
        "unauthorized_data_exposure",
        "sql_structure_anomaly",
        "arbitrary_file_operation",
        "csrf_state_mutation",
        "unescaped_output_reflection",
    }
)

UNPRIVILEGED_ACTORS = frozenset({"unauthenticated", "subscriber", "contributor", "author", "editor"})


def _atomic_write_json(path: Path, data: Any) -> str:
    """Write JSON atomically via temp file + os.replace and return its SHA-256 hex digest."""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(raw)
    os.replace(tmp, path)
    return digest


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
    readback_request: dict[str, Any] | None = None
    nonce_harvest: dict[str, Any] | None = None
    counterfactual_control: dict[str, Any] | None = None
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
        if self.actor not in UNPRIVILEGED_ACTORS and self.invariant_class != "csrf_state_mutation":
            raise ValueError(
                f"Aktor uji {self.actor!r} harus salah satu dari {sorted(UNPRIVILEGED_ACTORS)} "
                "(kecuali skenario csrf_state_mutation)."
            )
        if int(self.min_replays) < 2:
            raise ValueError("Anti-flake invariant: min_replays wajib >= 2.")
        if not isinstance(self.probe_request, dict) or not self.probe_request.get("path"):
            raise ValueError("probe_request wajib memiliki key 'path'.")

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
            readback_request=dict(raw["readback_request"]) if isinstance(raw.get("readback_request"), dict) else None,
            nonce_harvest=dict(raw["nonce_harvest"]) if isinstance(raw.get("nonce_harvest"), dict) else None,
            counterfactual_control=dict(raw["counterfactual_control"]) if isinstance(raw.get("counterfactual_control"), dict) else None,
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
    diagnostics: dict[str, Any] = field(default_factory=dict)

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
            "diagnostics": dict(self.diagnostics),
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
            elif target == "json" and isinstance(json_body, dict):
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

        elif inv == "unauthorized_state_mutation":
            expected_opts = [str(x) for x in (assertions.get("expected_mutated_options") or [])]
            if expected_opts:
                for opt in expected_opts:
                    if opt in diff.options_modified or opt in diff.options_added or opt in diff.options_deleted:
                        signals.append(f"option_mutated:{opt}")
            else:
                for opt in sorted(diff.watched_options_changed.keys()):
                    signals.append(f"watched_option_mutated:{opt}")
                for opt in sorted(diff.options_modified.keys()):
                    signals.append(f"option_modified:{opt}")
                for opt in sorted(diff.options_added.keys()):
                    signals.append(f"option_added:{opt}")
                for opt in diff.options_deleted:
                    signals.append(f"option_deleted:{opt}")

            if diff.user_privilege_changes:
                for chg in diff.user_privilege_changes:
                    signals.append(f"user_privilege_mutated:{chg['login']}")
            if diff.users_added:
                signals.append(f"users_added:{len(diff.users_added)}")
            if diff.users_deleted:
                signals.append(f"users_deleted:{len(diff.users_deleted)}")
            if diff.posts_modified or diff.posts_deleted or diff.posts_added:
                signals.append(
                    f"posts_mutated:add={len(diff.posts_added)},mod={len(diff.posts_modified)},del={len(diff.posts_deleted)}"
                )
            for ctbl in diff.custom_tables_mutated:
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
            if 200 <= probe_resp.status_code < 300:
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
            for rm in read_markers:
                if rm in probe_resp.body_text:
                    signals.append(f"arbitrary_file_content_read:{hashlib.sha256(rm.encode()).hexdigest()[:10]}")

        elif inv == "csrf_state_mutation":
            if diff.has_db_mutation or diff.has_filesystem_mutation:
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
            if target_resp.status_code == 200 and is_html and canary in target_resp.body_text:
                signals.append("unescaped_html_canary_reflected")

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

    def verify(self, spec: VerificationSpec, *, evidence_root: Path) -> OracleResult:
        """Run >=2 clean reset-and-probe cycles and persist SHA-256 verified evidence artifacts."""
        hyp_dir = Path(evidence_root).resolve() / spec.hypothesis_id
        hyp_dir.mkdir(parents=True, exist_ok=True)

        evidence_refs: list[dict[str, str]] = []
        cycle_violated: list[bool] = []
        cycle_signatures: list[str] = []
        aggregated_signals: list[str] = []
        counterfactual_blocked_ok = True
        plugin_integrity_proof: dict[str, Any] = {}
        last_cycle_diagnostics: dict[str, Any] = {}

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
            "min_replays": spec.min_replays,
            "snapshot_name": spec.snapshot_name,
            "probe_request": spec.probe_request,
            "counterfactual_control": spec.counterfactual_control,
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
                if expect_blocked and ctrl_diff.has_any_mutation:
                    counterfactual_blocked_ok = False
                ctrl_sha = _atomic_write_json(
                    hyp_dir / "counterfactual_control.json",
                    {
                        "actor": ctrl_actor,
                        "expect_blocked": expect_blocked,
                        "counterfactual_blocked_ok": counterfactual_blocked_ok,
                        "http_status": ctrl_resp.status_code,
                        "state_diff": ctrl_diff.to_dict(),
                    },
                )
                evidence_refs.append(
                    {"role": "counterfactual_control", "file": "counterfactual_control.json", "sha256": ctrl_sha}
                )

            for replay_idx in range(1, spec.min_replays + 1):
                baseline_trace: RequestTrace | None = None
                if spec.baseline_request:
                    self.lab.reset(spec.snapshot_name)
                    self.client.invalidate_sessions()
                    base_resp = self._dispatch_request_dict(spec.actor, spec.baseline_request, traced=True)
                    if base_resp.trace_id:
                        baseline_trace = self.telemetry.read_trace(base_resp.trace_id)

                # Clean reset immediately before the primary probe cycle
                self.lab.reset(spec.snapshot_name)
                self.client.invalidate_sessions()
                if hasattr(self.client, "ensure_authenticated"):
                    # Log in test actor BEFORE before_state so wp_login hooks never register as probe mutations
                    self.client.ensure_authenticated(spec.actor)
                before_state = self.lab.capture_state()

                harvested_nonce: str | None = None
                if spec.nonce_harvest:
                    harvested_nonce = self.client.harvest_actor_nonce(
                        actor=spec.actor,
                        page_path=str(spec.nonce_harvest["page_path"]),
                        extract_regex=str(spec.nonce_harvest["extract_regex"]),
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

                # Capture after_state BEFORE any readback_request so admin/observer page loads cannot taint StateDiff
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

                cycle_violated.append(violated)
                cycle_signatures.append(sig)
                for s in signals:
                    if s not in aggregated_signals:
                        aggregated_signals.append(s)

                last_cycle_diagnostics = {
                    "replay_index": replay_idx,
                    "http_status": probe_resp.status_code,
                    "http_method": probe_resp.method,
                    "http_url": probe_resp.url,
                    "http_body_preview": probe_resp.body_text[:800],
                    "route": dict(probe_trace.route),
                    "capability_checks": list(probe_trace.capability_checks[-12:]),
                    "nonce_checks": list(probe_trace.nonce_checks[-8:]),
                    "db_last_error": probe_trace.db_last_error[:300],
                    "state_diff_has_mutation": diff.has_any_mutation,
                    "state_diff_signature": diff.structural_signature(),
                    "cycle_signals": list(signals),
                }

                cycle_doc = {
                    "replay_index": replay_idx,
                    "violated": violated,
                    "signature": sig,
                    "signals": signals,
                    "harvested_nonce_present": harvested_nonce is not None,
                    "http_probe": probe_resp.to_dict(),
                    "http_readback": readback_resp.to_dict() if readback_resp else None,
                    "telemetry_trace": probe_trace.raw,
                    "state_diff": diff.to_dict(),
                }
                fname = f"replay_{replay_idx:02d}.json"
                fsha = _atomic_write_json(hyp_dir / fname, cycle_doc)
                evidence_refs.append({"role": f"replay_{replay_idx:02d}", "file": fname, "sha256": fsha})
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

        if not counterfactual_blocked_ok:
            verdict = "BENIGN_INTENDED_BEHAVIOR"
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
            diagnostics={
                **last_cycle_diagnostics,
                "counterfactual_blocked_ok": counterfactual_blocked_ok,
                "cycles_recorded": len(cycle_violated),
            },
        )
