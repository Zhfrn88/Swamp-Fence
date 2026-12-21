"""Zero-bypass SQLite + atomic JSON ledger enforcing cryptographic & relational proof gates.

Directly eliminates every audit defect observed in `Audit-TA-Swamp-Titi.md`:
  1. SQLite engine CHECK constraint physically rejects `CONFIRMED_FINDING` unless
     `oracle_passed = 1`, `replay_count >= 2`, `replay_consistent = 1`,
     `length(manifest_sha256) = 64`, `is_known_duplicate = 0`, and `analyst_call_id` is recorded.
  2. `promote_confirmed()` re-hashes `manifest.json` and every artifact in `evidence_refs`
     on disk before permitting status promotion.
  3. Every LLM turn is attributed in `llm_calls` with `run_id`, `call_id`, `agent_role`,
     `model_selector`, `gateway`, `prompt_sha256`, `input_tokens`, `output_tokens`, and `latency_ms`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from ..errors import InvariantViolationError
from ..oracle.evaluator import OracleResult
from ..scope.wordfence_eligibility import WordfenceEligibilityGate

STATUS_PENDING = "PENDING"
STATUS_SKEPTIC_REJECTED = "SKEPTIC_REJECTED"
STATUS_DUPLICATE_SKIPPED = "DUPLICATE_SKIPPED"
STATUS_OUT_OF_SCOPE = "OUT_OF_SCOPE"
STATUS_SPEC_INVALID = "SPEC_INVALID"
STATUS_VERIFYING = "VERIFYING"
STATUS_CONFIRMED = "CONFIRMED_FINDING"
STATUS_SAFE_OR_BLOCKED = "SAFE_OR_BLOCKED"
STATUS_INCONSISTENT = "INCONSISTENT_REPLAY"
STATUS_ERROR = "ERROR"

ALL_HYPOTHESIS_STATUSES = (
    STATUS_PENDING,
    STATUS_SKEPTIC_REJECTED,
    STATUS_DUPLICATE_SKIPPED,
    STATUS_OUT_OF_SCOPE,
    STATUS_SPEC_INVALID,
    STATUS_VERIFYING,
    STATUS_CONFIRMED,
    STATUS_SAFE_OR_BLOCKED,
    STATUS_INCONSISTENT,
    STATUS_ERROR,
)

_SLUG_SAFE_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _atomic_write_json(path: Path, payload: Any) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(raw)
    os.replace(tmp, path)
    return digest


@dataclass(frozen=True)
class LLMCallRecord:
    """Immutable telemetry record for a single agent invocation."""

    call_id: str
    run_id: str
    slice_id: str | None
    hypothesis_id: str | None
    agent_role: str
    model_selector: str
    gateway: str
    prompt_sha256: str
    response_sha256: str
    input_tokens: int
    output_tokens: int
    total_tokens: int
    latency_ms: int
    cached: bool
    decision: str
    error: str = ""
    reasoning_text: str = ""
    tool_trace_json: str = "[]"
    session_path: str = ""


class EngagementStore:
    """Crash-safe SQLite ledger + atomic JSON mirror for a Swamp Fence plugin engagement."""

    def __init__(self, engagement_dir: Path) -> None:
        self.engagement_dir = Path(engagement_dir).resolve()
        self.hypotheses_dir = self.engagement_dir / "hypotheses"
        self.evidence_dir = self.engagement_dir / "evidence"
        self.slices_dir = self.engagement_dir / "slices"
        self.reports_dir = self.engagement_dir / "reports"
        self.sessions_dir = self.engagement_dir / "sessions"
        self.traces_dir = self.engagement_dir / "traces"
        self.db_path = self.engagement_dir / "ledger.sqlite3"
        self.state_file = self.engagement_dir / "state.json"

        for d in (
            self.engagement_dir,
            self.hypotheses_dir,
            self.evidence_dir,
            self.slices_dir,
            self.reports_dir,
            self.sessions_dir,
            self.traces_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

        self._init_schema()

    @classmethod
    def for_project(cls, repo_root: Path, project_slug: str) -> EngagementStore:
        clean = (project_slug or "").strip()
        if not _SLUG_SAFE_RE.match(clean):
            raise ValueError(f"Nama project/engagement tidak valid: {project_slug!r}")
        return cls(Path(repo_root).resolve() / "engagements" / clean)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    plugin_slug TEXT NOT NULL,
                    plugin_version TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    require_independent_skeptic INTEGER NOT NULL DEFAULT 1,
                    distinct_models_configured INTEGER NOT NULL DEFAULT 1,
                    config_json TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    status TEXT NOT NULL,
                    entrypoints_total INTEGER NOT NULL DEFAULT 0,
                    slices_candidate INTEGER NOT NULL DEFAULT 0,
                    static_reduction_pct REAL NOT NULL DEFAULT 0.0,
                    slices_processed INTEGER NOT NULL DEFAULT 0,
                    llm_calls_made INTEGER NOT NULL DEFAULT 0,
                    tokens_used INTEGER NOT NULL DEFAULT 0,
                    confirmed_count INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS processed_slices (
                    run_id TEXT NOT NULL,
                    slice_id TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (run_id, slice_id),
                    FOREIGN KEY (run_id) REFERENCES runs(run_id)
                );

                CREATE TABLE IF NOT EXISTS llm_calls (
                    call_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    slice_id TEXT,
                    hypothesis_id TEXT,
                    agent_role TEXT NOT NULL,
                    model_selector TEXT NOT NULL,
                    gateway TEXT NOT NULL,
                    prompt_sha256 TEXT NOT NULL,
                    response_sha256 TEXT NOT NULL,
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    total_tokens INTEGER NOT NULL DEFAULT 0,
                    latency_ms INTEGER NOT NULL DEFAULT 0,
                    cached INTEGER NOT NULL DEFAULT 0,
                    decision TEXT NOT NULL,
                    error TEXT NOT NULL DEFAULT '',
                    reasoning_text TEXT NOT NULL DEFAULT '',
                    tool_trace_json TEXT NOT NULL DEFAULT '[]',
                    session_path TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES runs(run_id)
                );

                CREATE TABLE IF NOT EXISTS hypotheses (
                    hypothesis_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    slice_id TEXT NOT NULL,
                    plugin_slug TEXT NOT NULL,
                    plugin_version TEXT NOT NULL,
                    track TEXT NOT NULL,
                    severity_tier TEXT NOT NULL,
                    priority_score REAL NOT NULL,
                    title TEXT NOT NULL,
                    violated_invariant TEXT NOT NULL,
                    root_cause_summary TEXT NOT NULL,
                    entrypoint_json TEXT NOT NULL,
                    call_chain_json TEXT NOT NULL,
                    verification_spec_json TEXT,
                    analyst_call_id TEXT NOT NULL,
                    analyst_model TEXT NOT NULL,
                    skeptic_call_id TEXT,
                    skeptic_model TEXT,
                    independent_skeptic INTEGER NOT NULL DEFAULT 0,
                    skeptic_decision TEXT,
                    skeptic_reasons_json TEXT NOT NULL DEFAULT '[]',
                    is_known_duplicate INTEGER NOT NULL DEFAULT 0,
                    duplicate_advisories_json TEXT NOT NULL DEFAULT '[]',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    oracle_passed INTEGER NOT NULL DEFAULT 0,
                    oracle_verdict TEXT,
                    replay_count INTEGER NOT NULL DEFAULT 0,
                    replay_consistent INTEGER NOT NULL DEFAULT 0,
                    manifest_sha256 TEXT NOT NULL DEFAULT '',
                    evidence_dir TEXT NOT NULL DEFAULT '',
                    oracle_result_json TEXT,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES runs(run_id),
                    FOREIGN KEY (analyst_call_id) REFERENCES llm_calls(call_id),
                    CHECK (
                        status IN (
                            'PENDING',
                            'SKEPTIC_REJECTED',
                            'DUPLICATE_SKIPPED',
                            'OUT_OF_SCOPE',
                            'SPEC_INVALID',
                            'VERIFYING',
                            'CONFIRMED_FINDING',
                            'SAFE_OR_BLOCKED',
                            'INCONSISTENT_REPLAY',
                            'ERROR'
                        )
                    ),
                    CHECK (
                        status != 'CONFIRMED_FINDING'
                        OR (
                            oracle_passed = 1
                            AND replay_count >= 2
                            AND replay_consistent = 1
                            AND length(manifest_sha256) = 64
                            AND is_known_duplicate = 0
                            AND length(analyst_call_id) > 0
                            AND length(analyst_model) > 0
                        )
                    )
                );

                CREATE INDEX IF NOT EXISTS idx_hyp_run ON hypotheses(run_id);
                CREATE INDEX IF NOT EXISTS idx_hyp_status ON hypotheses(status);
                CREATE INDEX IF NOT EXISTS idx_llm_run ON llm_calls(run_id);
                """
            )
            existing_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(llm_calls)").fetchall()
            }
            for col_name, col_ddl in (
                ("reasoning_text", "TEXT NOT NULL DEFAULT ''"),
                ("tool_trace_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("session_path", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE llm_calls ADD COLUMN {col_name} {col_ddl};")

            # Migrate legacy databases whose CHECK constraint lacks 'OUT_OF_SCOPE'
            hyp_ddl_row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'hypotheses'"
            ).fetchone()
            if hyp_ddl_row and "OUT_OF_SCOPE" not in str(hyp_ddl_row["sql"]):
                conn.executescript(
                    """
                    CREATE TABLE hypotheses_v3 (
                        hypothesis_id TEXT PRIMARY KEY,
                        run_id TEXT NOT NULL,
                        slice_id TEXT NOT NULL,
                        plugin_slug TEXT NOT NULL,
                        plugin_version TEXT NOT NULL,
                        track TEXT NOT NULL,
                        severity_tier TEXT NOT NULL,
                        priority_score REAL NOT NULL,
                        title TEXT NOT NULL,
                        violated_invariant TEXT NOT NULL,
                        root_cause_summary TEXT NOT NULL,
                        entrypoint_json TEXT NOT NULL,
                        call_chain_json TEXT NOT NULL,
                        verification_spec_json TEXT,
                        analyst_call_id TEXT NOT NULL,
                        analyst_model TEXT NOT NULL,
                        skeptic_call_id TEXT,
                        skeptic_model TEXT,
                        independent_skeptic INTEGER NOT NULL DEFAULT 0,
                        skeptic_decision TEXT,
                        skeptic_reasons_json TEXT NOT NULL DEFAULT '[]',
                        is_known_duplicate INTEGER NOT NULL DEFAULT 0,
                        duplicate_advisories_json TEXT NOT NULL DEFAULT '[]',
                        attempts INTEGER NOT NULL DEFAULT 0,
                        oracle_passed INTEGER NOT NULL DEFAULT 0,
                        oracle_verdict TEXT,
                        replay_count INTEGER NOT NULL DEFAULT 0,
                        replay_consistent INTEGER NOT NULL DEFAULT 0,
                        manifest_sha256 TEXT NOT NULL DEFAULT '',
                        evidence_dir TEXT NOT NULL DEFAULT '',
                        oracle_result_json TEXT,
                        status TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        FOREIGN KEY (run_id) REFERENCES runs(run_id),
                        FOREIGN KEY (analyst_call_id) REFERENCES llm_calls(call_id),
                        CHECK (
                            status IN (
                                'PENDING',
                                'SKEPTIC_REJECTED',
                                'DUPLICATE_SKIPPED',
                                'OUT_OF_SCOPE',
                                'SPEC_INVALID',
                                'VERIFYING',
                                'CONFIRMED_FINDING',
                                'SAFE_OR_BLOCKED',
                                'INCONSISTENT_REPLAY',
                                'ERROR'
                            )
                        ),
                        CHECK (
                            status != 'CONFIRMED_FINDING'
                            OR (
                                oracle_passed = 1
                                AND replay_count >= 2
                                AND replay_consistent = 1
                                AND length(manifest_sha256) = 64
                                AND is_known_duplicate = 0
                                AND length(analyst_call_id) > 0
                                AND length(analyst_model) > 0
                            )
                        )
                    );
                    INSERT INTO hypotheses_v3 SELECT * FROM hypotheses;
                    DROP TABLE hypotheses;
                    ALTER TABLE hypotheses_v3 RENAME TO hypotheses;
                    CREATE INDEX IF NOT EXISTS idx_hyp_run ON hypotheses(run_id);
                    CREATE INDEX IF NOT EXISTS idx_hyp_status ON hypotheses(status);
                    """
                )

    def start_run(
        self,
        *,
        plugin_slug: str,
        plugin_version: str,
        mode: str = "bounty_hunt",
        require_independent_skeptic: bool = True,
        distinct_models_configured: int = 1,
        config_snapshot: dict[str, Any] | None = None,
        run_id: str | None = None,
    ) -> str:
        rid = run_id or f"run_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:8]}"
        with self._connect() as conn:
            # A crashed/hard-killed run can never finalize itself. Close any superseded RUNNING row for
            # this project so the ledger never claims a dead audit is still in progress.
            conn.execute(
                """
                UPDATE runs
                   SET status = 'ERROR', finished_at = ?
                 WHERE status = 'RUNNING'
                   AND plugin_slug = ?
                   AND run_id != ?
                """,
                (datetime.now(timezone.utc).isoformat(), plugin_slug, rid),
            )
            conn.execute(
                """
                INSERT INTO runs (
                    run_id, plugin_slug, plugin_version, mode,
                    require_independent_skeptic, distinct_models_configured,
                    config_json, started_at, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'RUNNING')
                """,
                (
                    rid,
                    plugin_slug,
                    plugin_version,
                    mode,
                    1 if require_independent_skeptic else 0,
                    max(1, int(distinct_models_configured)),
                    json.dumps(config_snapshot or {}, ensure_ascii=False),
                    _utc_now_iso(),
                ),
            )
        self.checkpoint_state(rid)
        return rid

    def update_run_slice_metrics(
        self,
        run_id: str,
        *,
        entrypoints_total: int,
        slices_candidate: int,
        static_reduction_pct: float,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE runs
                SET entrypoints_total = ?, slices_candidate = ?, static_reduction_pct = ?
                WHERE run_id = ?
                """,
                (int(entrypoints_total), int(slices_candidate), float(static_reduction_pct), run_id),
            )
        self.checkpoint_state(run_id)

    def mark_slice_processed(self, run_id: str, slice_id: str, outcome: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO processed_slices (run_id, slice_id, outcome, updated_at)
                VALUES (?, ?, ?, ?)
                """,
                (run_id, slice_id, outcome, _utc_now_iso()),
            )
            done_cnt = int(
                conn.execute(
                    "SELECT COUNT(*) FROM processed_slices WHERE run_id = ?",
                    (run_id,),
                ).fetchone()[0]
            )
            conn.execute("UPDATE runs SET slices_processed = ? WHERE run_id = ?", (done_cnt, run_id))
        self.checkpoint_state(run_id)

    def get_processed_slices(self, run_id: str) -> set[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT slice_id FROM processed_slices WHERE run_id = ?",
                (run_id,),
            ).fetchall()
        return {str(r["slice_id"]) for r in rows}

    def finish_run(self, run_id: str, status: str = "COMPLETED") -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE runs SET status = ?, finished_at = ? WHERE run_id = ?",
                (status, _utc_now_iso(), run_id),
            )
        self.checkpoint_state(run_id)

    def record_llm_call(self, rec: LLMCallRecord) -> LLMCallRecord:
        if not rec.call_id or not rec.run_id or not rec.model_selector:
            raise InvariantViolationError("LLMCallRecord wajib mencantumkan call_id, run_id, dan model_selector.")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO llm_calls (
                    call_id, run_id, slice_id, hypothesis_id, agent_role,
                    model_selector, gateway, prompt_sha256, response_sha256,
                    input_tokens, output_tokens, total_tokens, latency_ms,
                    cached, decision, error, reasoning_text, tool_trace_json, session_path, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.call_id,
                    rec.run_id,
                    rec.slice_id,
                    rec.hypothesis_id,
                    rec.agent_role,
                    rec.model_selector,
                    rec.gateway,
                    rec.prompt_sha256,
                    rec.response_sha256,
                    max(0, int(rec.input_tokens)),
                    max(0, int(rec.output_tokens)),
                    max(0, int(rec.total_tokens)),
                    max(0, int(rec.latency_ms)),
                    1 if rec.cached else 0,
                    rec.decision,
                    rec.error,
                    rec.reasoning_text,
                    rec.tool_trace_json,
                    rec.session_path,
                    _utc_now_iso(),
                ),
            )
            if not rec.cached:
                conn.execute(
                    """
                    UPDATE runs
                    SET llm_calls_made = llm_calls_made + 1,
                        tokens_used = tokens_used + ?
                    WHERE run_id = ?
                    """,
                    (max(0, int(rec.total_tokens)), rec.run_id),
                )
        return rec

    def create_hypothesis(
        self,
        *,
        hypothesis_id: str,
        run_id: str,
        slice_id: str,
        plugin_slug: str,
        plugin_version: str,
        track: str,
        severity_tier: str,
        priority_score: float,
        title: str,
        violated_invariant: str,
        root_cause_summary: str,
        entrypoint: dict[str, Any],
        call_chain: list[str],
        verification_spec: dict[str, Any] | None,
        analyst_call_id: str,
        analyst_model: str,
        initial_status: str = STATUS_PENDING,
        is_known_duplicate: bool = False,
        duplicate_advisories: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Insert a newly proposed hypothesis (never directly allowed as CONFIRMED_FINDING)."""
        if initial_status == STATUS_CONFIRMED:
            raise InvariantViolationError(
                "Dilarang membuat hipotesis langsung dengan status CONFIRMED_FINDING tanpa melalui promote_confirmed()."
            )
        if initial_status not in ALL_HYPOTHESIS_STATUSES:
            raise ValueError(f"Status hipotesis tidak dikenal: {initial_status!r}")

        now = _utc_now_iso()
        with self._connect() as conn:
            call_row = conn.execute(
                "SELECT call_id, model_selector FROM llm_calls WHERE call_id = ? AND run_id = ?",
                (analyst_call_id, run_id),
            ).fetchone()
            if call_row is None:
                raise InvariantViolationError(
                    f"analyst_call_id {analyst_call_id!r} tidak terdaftar di tabel llm_calls untuk run {run_id!r}."
                )

            conn.execute(
                """
                INSERT INTO hypotheses (
                    hypothesis_id, run_id, slice_id, plugin_slug, plugin_version,
                    track, severity_tier, priority_score, title, violated_invariant,
                    root_cause_summary, entrypoint_json, call_chain_json, verification_spec_json,
                    analyst_call_id, analyst_model, is_known_duplicate, duplicate_advisories_json,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    hypothesis_id,
                    run_id,
                    slice_id,
                    plugin_slug,
                    plugin_version,
                    track,
                    severity_tier,
                    float(priority_score),
                    title,
                    violated_invariant,
                    root_cause_summary,
                    json.dumps(entrypoint, ensure_ascii=False),
                    json.dumps(call_chain, ensure_ascii=False),
                    json.dumps(verification_spec, ensure_ascii=False) if verification_spec is not None else None,
                    analyst_call_id,
                    analyst_model,
                    1 if is_known_duplicate else 0,
                    json.dumps(duplicate_advisories or [], ensure_ascii=False),
                    STATUS_DUPLICATE_SKIPPED if is_known_duplicate else initial_status,
                    now,
                    now,
                ),
            )
            conn.execute(
                "UPDATE llm_calls SET hypothesis_id = ? WHERE run_id = ? AND slice_id = ? AND hypothesis_id IS NULL",
                (hypothesis_id, run_id, slice_id),
            )

        return self._sync_hypothesis_mirror(hypothesis_id)

    def record_skeptic_review(
        self,
        hypothesis_id: str,
        *,
        skeptic_call_id: str,
        skeptic_model: str,
        decision: str,
        reasons: list[str],
        refined_verification_spec: dict[str, Any] | None = None,
        flagged_duplicate: bool = False,
    ) -> dict[str, Any]:
        """Attach `@skeptic` audit telemetry and transition status if rejected."""
        norm_dec = decision.strip().upper()
        if norm_dec not in ("APPROVE_FOR_ORACLE", "REJECT_FALSE_POSITIVE", "REJECT_DUPLICATE"):
            raise ValueError(f"Keputusan @skeptic tidak valid: {decision!r}")

        with self._connect() as conn:
            hyp = conn.execute(
                "SELECT run_id, analyst_model, status, verification_spec_json, is_known_duplicate FROM hypotheses WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
            if hyp is None:
                raise InvariantViolationError(f"Hipotesis tidak ditemukan: {hypothesis_id!r}")

            call_row = conn.execute(
                "SELECT call_id FROM llm_calls WHERE call_id = ? AND run_id = ?",
                (skeptic_call_id, hyp["run_id"]),
            ).fetchone()
            if call_row is None:
                raise InvariantViolationError(
                    f"skeptic_call_id {skeptic_call_id!r} tidak terdaftar di tabel llm_calls."
                )

            independent = bool(skeptic_model and skeptic_model != hyp["analyst_model"])
            is_dup = bool(hyp["is_known_duplicate"]) or flagged_duplicate or (norm_dec == "REJECT_DUPLICATE")

            if is_dup:
                new_status = STATUS_DUPLICATE_SKIPPED
            elif norm_dec == "REJECT_FALSE_POSITIVE":
                new_status = STATUS_SKEPTIC_REJECTED
            else:
                new_status = STATUS_PENDING

            spec_json = (
                json.dumps(refined_verification_spec, ensure_ascii=False)
                if refined_verification_spec is not None
                else hyp["verification_spec_json"]
            )

            conn.execute(
                """
                UPDATE hypotheses
                SET skeptic_call_id = ?,
                    skeptic_model = ?,
                    independent_skeptic = ?,
                    skeptic_decision = ?,
                    skeptic_reasons_json = ?,
                    verification_spec_json = ?,
                    is_known_duplicate = ?,
                    status = ?,
                    updated_at = ?
                WHERE hypothesis_id = ?
                """,
                (
                    skeptic_call_id,
                    skeptic_model,
                    1 if independent else 0,
                    norm_dec,
                    json.dumps(reasons, ensure_ascii=False),
                    spec_json,
                    1 if is_dup else 0,
                    new_status,
                    _utc_now_iso(),
                    hypothesis_id,
                ),
            )
            conn.execute(
                "UPDATE llm_calls SET hypothesis_id = ? WHERE call_id = ?",
                (hypothesis_id, skeptic_call_id),
            )

        return self._sync_hypothesis_mirror(hypothesis_id)

    def mark_verifying(self, hypothesis_id: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE hypotheses SET status = ?, attempts = attempts + 1, updated_at = ? WHERE hypothesis_id = ?",
                (STATUS_VERIFYING, _utc_now_iso(), hypothesis_id),
            )
        self._sync_hypothesis_mirror(hypothesis_id)

    def record_non_confirmed_outcome(
        self,
        hypothesis_id: str,
        *,
        status: str,
        oracle_result: OracleResult | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        if status == STATUS_CONFIRMED:
            raise InvariantViolationError("Gunakan promote_confirmed() untuk status CONFIRMED_FINDING.")
        if status not in ALL_HYPOTHESIS_STATUSES:
            raise ValueError(f"Status tidak valid: {status!r}")

        ores_json = json.dumps(oracle_result.to_dict(), ensure_ascii=False) if oracle_result else (
            json.dumps({"error": reason}, ensure_ascii=False) if reason else None
        )
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE hypotheses
                SET oracle_passed = 0,
                    oracle_verdict = ?,
                    replay_count = ?,
                    replay_consistent = ?,
                    manifest_sha256 = ?,
                    evidence_dir = ?,
                    oracle_result_json = COALESCE(?, oracle_result_json),
                    status = ?,
                    updated_at = ?
                WHERE hypothesis_id = ?
                """,
                (
                    oracle_result.verdict if oracle_result else status,
                    oracle_result.replay_count if oracle_result else 0,
                    1 if (oracle_result and oracle_result.replay_consistent) else 0,
                    oracle_result.manifest_sha256 if oracle_result else "",
                    oracle_result.evidence_dir if oracle_result else "",
                    ores_json,
                    status,
                    _utc_now_iso(),
                    hypothesis_id,
                ),
            )
        return self._sync_hypothesis_mirror(hypothesis_id)

    def promote_confirmed(
        self,
        hypothesis_id: str,
        oracle_result: OracleResult,
        *,
        active_installs: int | None = None,
        is_closed: bool = False,
        holiday_slowdown: bool = False,
    ) -> dict[str, Any]:
        """The ONLY code path capable of promoting a hypothesis to CONFIRMED_FINDING.

        Enforces 7 hard cryptographic, Wordfence eligibility, & relational invariants before committing:
          1. `oracle_result.hypothesis_id == hypothesis_id` and `oracle_result.passed is True`.
          2. `oracle_result.replay_count >= 2` and `oracle_result.replay_consistent is True`.
          3. `manifest.json` physically exists on disk and matches `oracle_result.manifest_sha256` (64 hex chars).
          4. Every artifact in `oracle_result.evidence_refs` (including >=2 replay traces) exists on disk
             and matches its recorded SHA-256 digest byte-for-byte.
          5. Hypothesis is NOT flagged as a known Wordfence duplicate (`is_known_duplicate == 0`).
          6. Full LLM attribution exists (`analyst_call_id` valid; and when `require_independent_skeptic` is enabled,
             `skeptic_decision == 'APPROVE_FOR_ORACLE'`, plus `skeptic_model != analyst_model` when >=2 models exist).
          7. Candidate passes `WordfenceEligibilityGate` (rejects PR:H / Editor / Admin / custom `create_users`,
             noise/bookkeeping mutations, vacuous empty assertions, cosmetic CSRF, & below-tier plugins).
        """
        if oracle_result.hypothesis_id != hypothesis_id:
            raise InvariantViolationError(
                f"Mismatch ID hipotesis oracle ({oracle_result.hypothesis_id!r} != {hypothesis_id!r})."
            )
        if not oracle_result.passed or oracle_result.verdict != "CONFIRMED_VIOLATION":
            raise InvariantViolationError(
                f"Oracle belum lulus (passed={oracle_result.passed}, verdict={oracle_result.verdict!r})."
            )
        if oracle_result.replay_count < 2 or not oracle_result.replay_consistent:
            raise InvariantViolationError(
                f"Syarat replay anti-flake gagal (count={oracle_result.replay_count}, consistent={oracle_result.replay_consistent})."
            )
        if len(oracle_result.manifest_sha256) != 64:
            raise InvariantViolationError("manifest_sha256 tidak valid (harus 64 karakter hex SHA-256).")

        ev_dir = Path(oracle_result.evidence_dir).resolve()
        manifest_file = ev_dir / "manifest.json"
        if not manifest_file.is_file():
            raise InvariantViolationError(f"manifest.json bukti fisik tidak ditemukan di {manifest_file}")

        actual_manifest_sha = hashlib.sha256(manifest_file.read_bytes()).hexdigest()
        if actual_manifest_sha != oracle_result.manifest_sha256:
            raise InvariantViolationError(
                f"Integritas SHA-256 manifest.json gagal ({actual_manifest_sha} != {oracle_result.manifest_sha256})."
            )

        if len(oracle_result.evidence_refs) < 3:
            raise InvariantViolationError(
                "evidence_refs kurang dari batas minimum (wajib verification_spec + minimal 2 replay JSON)."
            )

        replay_artifacts = 0
        for ref in oracle_result.evidence_refs:
            rel_name = str(ref.get("file") or "")
            expected_sha = str(ref.get("sha256") or "")
            if not rel_name or "/" in rel_name or "\\" in rel_name or len(expected_sha) != 64:
                raise InvariantViolationError(f"Referensi bukti tidak valid: {ref}")
            fpath = ev_dir / rel_name
            if not fpath.is_file():
                raise InvariantViolationError(f"Artefak bukti hilang di disk: {fpath}")
            disk_sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
            if disk_sha != expected_sha:
                raise InvariantViolationError(
                    f"Tampering / mismatch SHA-256 pada artefak {rel_name}: {disk_sha} != {expected_sha}"
                )
            if rel_name.startswith("replay_"):
                replay_artifacts += 1

        if replay_artifacts < 2:
            raise InvariantViolationError("Bukti fisik replay_<NN>.json kurang dari 2 file.")

        with self._connect() as conn:
            hyp = conn.execute(
                """
                SELECT h.*, r.require_independent_skeptic, r.distinct_models_configured
                FROM hypotheses h
                JOIN runs r ON r.run_id = h.run_id
                WHERE h.hypothesis_id = ?
                """,
                (hypothesis_id,),
            ).fetchone()
            if hyp is None:
                raise InvariantViolationError(f"Hipotesis tidak terdaftar di SQLite: {hypothesis_id!r}")

            if int(hyp["is_known_duplicate"]) != 0:
                raise InvariantViolationError(
                    f"Hipotesis {hypothesis_id} terdeteksi duplikat advisory Wordfence dan dilarang dipromosikan ke CONFIRMED_FINDING."
                )

            if int(hyp["require_independent_skeptic"]) == 1:
                if hyp["skeptic_decision"] != "APPROVE_FOR_ORACLE" or not hyp["skeptic_call_id"]:
                    raise InvariantViolationError(
                        f"Run mewajibkan persetujuan @skeptic sebelum CONFIRMED_FINDING (skeptic_decision={hyp['skeptic_decision']!r})."
                    )
                if int(hyp["distinct_models_configured"]) >= 2 and int(hyp["independent_skeptic"]) != 1:
                    raise InvariantViolationError(
                        "Independensi model @skeptic dilanggar: skeptic_model sama dengan analyst_model padahal >=2 model tersedia."
                    )

            # Gate 7: Wordfence Bug Bounty Program eligibility (anti PR:H, anti-noise, anti-vacuous assertions)
            from ..report.cvss import derive_cvss31_for_finding

            calls = conn.execute(
                "SELECT * FROM llm_calls WHERE hypothesis_id = ? ORDER BY created_at ASC",
                (hypothesis_id,),
            ).fetchall()
            cand_doc = self._row_to_hypothesis_dict(hyp, [dict(c) for c in calls])
            cand_doc["oracle"] = {
                **(cand_doc.get("oracle") or {}),
                "passed": True,
                "verdict": oracle_result.verdict,
                "replay_count": oracle_result.replay_count,
                "replay_consistent": True,
                "manifest_sha256": oracle_result.manifest_sha256,
                "evidence_dir": str(ev_dir),
                "detail": oracle_result.to_dict(),
            }
            cvss_est = derive_cvss31_for_finding(cand_doc)
            elig = WordfenceEligibilityGate.evaluate(
                cand_doc,
                cvss_base_score=cvss_est.base_score,
                active_installs=active_installs,
                is_closed=is_closed,
                holiday_slowdown=holiday_slowdown,
            )
            elig_error: str | None = None
            if not elig.eligible:
                conn.execute(
                    """
                    UPDATE hypotheses
                    SET oracle_passed = 1,
                        oracle_verdict = ?,
                        replay_count = ?,
                        replay_consistent = 1,
                        manifest_sha256 = ?,
                        evidence_dir = ?,
                        oracle_result_json = ?,
                        status = ?,
                        updated_at = ?
                    WHERE hypothesis_id = ?
                    """,
                    (
                        oracle_result.verdict,
                        oracle_result.replay_count,
                        oracle_result.manifest_sha256,
                        str(ev_dir),
                        json.dumps(oracle_result.to_dict(), ensure_ascii=False),
                        STATUS_OUT_OF_SCOPE,
                        _utc_now_iso(),
                        hypothesis_id,
                    ),
                )
                run_id = str(hyp["run_id"])
                self._sync_after_ineligible_conn(conn, hypothesis_id, run_id)
                elig_error = (
                    f"Temuan ditolak oleh Wordfence Eligibility Gate ({elig.rejection_code}): {'; '.join(elig.reasons)}"
                )
            else:
                conn.execute(
                    """
                    UPDATE hypotheses
                    SET oracle_passed = 1,
                        oracle_verdict = ?,
                        replay_count = ?,
                        replay_consistent = 1,
                        manifest_sha256 = ?,
                        evidence_dir = ?,
                        oracle_result_json = ?,
                        status = ?,
                        updated_at = ?
                    WHERE hypothesis_id = ?
                    """,
                    (
                        oracle_result.verdict,
                        oracle_result.replay_count,
                        oracle_result.manifest_sha256,
                        str(ev_dir),
                        json.dumps(oracle_result.to_dict(), ensure_ascii=False),
                        STATUS_CONFIRMED,
                        _utc_now_iso(),
                        hypothesis_id,
                    ),
                )
                confirmed_total = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM hypotheses WHERE run_id = ? AND status = ?",
                        (hyp["run_id"], STATUS_CONFIRMED),
                    ).fetchone()[0]
                )
                conn.execute(
                    "UPDATE runs SET confirmed_count = ? WHERE run_id = ?",
                    (confirmed_total, hyp["run_id"]),
                )
                run_id = str(hyp["run_id"])

        doc = self._sync_hypothesis_mirror(hypothesis_id)
        self.checkpoint_state(run_id)
        if elig_error:
            raise InvariantViolationError(elig_error)
        return doc

    def hypothesis_exists(self, hypothesis_id: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM hypotheses WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
        return row is not None

    @staticmethod
    def _sync_after_ineligible_conn(conn: sqlite3.Connection, hypothesis_id: str, run_id: str) -> None:
        confirmed_total = int(
            conn.execute(
                "SELECT COUNT(*) FROM hypotheses WHERE run_id = ? AND status = ?",
                (run_id, STATUS_CONFIRMED),
            ).fetchone()[0]
        )
        conn.execute(
            "UPDATE runs SET confirmed_count = ? WHERE run_id = ?",
            (confirmed_total, run_id),
        )

    def mark_out_of_scope(
        self,
        hypothesis_id: str,
        *,
        reasons: list[str] | None = None,
    ) -> dict[str, Any]:
        """Downgrade a finding to OUT_OF_SCOPE (e.g. post-audit PR:H or non-eligible noise) and refresh counts."""
        with self._connect() as conn:
            hyp = conn.execute(
                "SELECT run_id, skeptic_reasons_json FROM hypotheses WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
            if hyp is None:
                raise KeyError(f"Hipotesis tidak ditemukan: {hypothesis_id!r}")
            merged_reasons = list(json.loads(str(hyp["skeptic_reasons_json"] or "[]")))
            for r in reasons or []:
                if r not in merged_reasons:
                    merged_reasons.append(r)
            conn.execute(
                """
                UPDATE hypotheses
                SET status = ?,
                    skeptic_reasons_json = ?,
                    updated_at = ?
                WHERE hypothesis_id = ?
                """,
                (
                    STATUS_OUT_OF_SCOPE,
                    json.dumps(merged_reasons, ensure_ascii=False),
                    _utc_now_iso(),
                    hypothesis_id,
                ),
            )
            run_id = str(hyp["run_id"])
            self._sync_after_ineligible_conn(conn, hypothesis_id, run_id)
        doc = self._sync_hypothesis_mirror(hypothesis_id)
        self.checkpoint_state(run_id)
        return doc

    def mark_post_freeze_duplicate(
        self,
        hypothesis_id: str,
        advisories: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Mark a post-freeze confirmed finding as a public Wordfence duplicate after evidence freeze."""
        with self._connect() as conn:
            hyp = conn.execute(
                "SELECT run_id FROM hypotheses WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
            if hyp is None:
                raise KeyError(f"Hipotesis tidak ditemukan: {hypothesis_id!r}")
            conn.execute(
                """
                UPDATE hypotheses
                SET is_known_duplicate = 1,
                    duplicate_advisories_json = ?,
                    status = ?,
                    updated_at = ?
                WHERE hypothesis_id = ?
                """,
                (
                    json.dumps(advisories, ensure_ascii=False),
                    STATUS_DUPLICATE_SKIPPED,
                    _utc_now_iso(),
                    hypothesis_id,
                ),
            )
            confirmed_total = int(
                conn.execute(
                    "SELECT COUNT(*) FROM hypotheses WHERE run_id = ? AND status = ?",
                    (hyp["run_id"], STATUS_CONFIRMED),
                ).fetchone()[0]
            )
            conn.execute(
                "UPDATE runs SET confirmed_count = ? WHERE run_id = ?",
                (confirmed_total, hyp["run_id"]),
            )
            run_id = str(hyp["run_id"])
        doc = self._sync_hypothesis_mirror(hypothesis_id)
        self.checkpoint_state(run_id)
        return doc

    def get_hypothesis(self, hypothesis_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM hypotheses WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Hipotesis tidak ditemukan: {hypothesis_id!r}")
            calls = conn.execute(
                "SELECT * FROM llm_calls WHERE hypothesis_id = ? ORDER BY created_at ASC",
                (hypothesis_id,),
            ).fetchall()

        return self._row_to_hypothesis_dict(row, [dict(c) for c in calls])

    def list_hypotheses(self, *, run_id: str | None = None, status: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM hypotheses WHERE 1=1"
        params: list[Any] = []
        if run_id:
            query += " AND run_id = ?"
            params.append(run_id)
        if status:
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY priority_score DESC, hypothesis_id ASC"

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                calls = conn.execute(
                    "SELECT * FROM llm_calls WHERE hypothesis_id = ? ORDER BY created_at ASC",
                    (r["hypothesis_id"],),
                ).fetchall()
                out.append(self._row_to_hypothesis_dict(r, [dict(c) for c in calls]))
        return out

    def list_llm_calls(
        self,
        *,
        run_id: str | None = None,
        slice_id: str | None = None,
        hypothesis_id: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM llm_calls WHERE 1=1"
        params: list[Any] = []
        if run_id:
            query += " AND run_id = ?"
            params.append(run_id)
        if slice_id:
            query += " AND slice_id = ?"
            params.append(slice_id)
        if hypothesis_id:
            query += " AND hypothesis_id = ?"
            params.append(hypothesis_id)
        query += " ORDER BY created_at ASC LIMIT ?"
        params.append(max(1, int(limit)))
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def _row_to_hypothesis_dict(row: sqlite3.Row, llm_calls: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "hypothesis_id": str(row["hypothesis_id"]),
            "run_id": str(row["run_id"]),
            "slice_id": str(row["slice_id"]),
            "plugin_slug": str(row["plugin_slug"]),
            "plugin_version": str(row["plugin_version"]),
            "status": str(row["status"]),
            "track": str(row["track"]),
            "severity_tier": str(row["severity_tier"]),
            "priority_score": float(row["priority_score"]),
            "title": str(row["title"]),
            "violated_invariant": str(row["violated_invariant"]),
            "root_cause_summary": str(row["root_cause_summary"]),
            "entrypoint": json.loads(str(row["entrypoint_json"])),
            "call_chain": json.loads(str(row["call_chain_json"])),
            "verification_spec": (
                json.loads(str(row["verification_spec_json"])) if row["verification_spec_json"] else None
            ),
            "attribution": {
                "analyst_call_id": str(row["analyst_call_id"]),
                "analyst_model": str(row["analyst_model"]),
                "skeptic_call_id": row["skeptic_call_id"],
                "skeptic_model": row["skeptic_model"],
                "independent_skeptic": bool(row["independent_skeptic"]),
                "skeptic_decision": row["skeptic_decision"],
                "skeptic_reasons": json.loads(str(row["skeptic_reasons_json"])),
                "llm_calls": llm_calls,
            },
            "deduplication": {
                "is_known_duplicate": bool(row["is_known_duplicate"]),
                "matched_advisories": json.loads(str(row["duplicate_advisories_json"])),
            },
            "oracle": {
                "attempts": int(row["attempts"]),
                "passed": bool(row["oracle_passed"]),
                "verdict": row["oracle_verdict"],
                "replay_count": int(row["replay_count"]),
                "replay_consistent": bool(row["replay_consistent"]),
                "manifest_sha256": str(row["manifest_sha256"]),
                "evidence_dir": str(row["evidence_dir"]),
                "detail": json.loads(str(row["oracle_result_json"])) if row["oracle_result_json"] else None,
            },
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def _sync_hypothesis_mirror(self, hypothesis_id: str) -> dict[str, Any]:
        doc = self.get_hypothesis(hypothesis_id)
        _atomic_write_json(self.hypotheses_dir / f"{hypothesis_id}.json", doc)
        return doc

    def summary(self, run_id: str | None = None) -> dict[str, Any]:
        with self._connect() as conn:
            if run_id:
                run_row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            else:
                run_row = conn.execute("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()

            if run_row is None:
                return {"engagement_dir": str(self.engagement_dir), "active_run": None}

            rid = str(run_row["run_id"])
            status_rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM hypotheses WHERE run_id = ? GROUP BY status",
                (rid,),
            ).fetchall()
            status_counts = {str(r["status"]): int(r["cnt"]) for r in status_rows}

            role_tok_rows = conn.execute(
                """
                SELECT agent_role, model_selector, COUNT(*) AS calls,
                       SUM(input_tokens) AS tok_in, SUM(output_tokens) AS tok_out, SUM(total_tokens) AS tok_total
                FROM llm_calls
                WHERE run_id = ?
                GROUP BY agent_role, model_selector
                """,
                (rid,),
            ).fetchall()

        return {
            "engagement_dir": str(self.engagement_dir),
            "run_id": rid,
            "plugin_slug": str(run_row["plugin_slug"]),
            "plugin_version": str(run_row["plugin_version"]),
            "mode": str(run_row["mode"]),
            "run_status": str(run_row["status"]),
            "started_at": str(run_row["started_at"]),
            "finished_at": run_row["finished_at"],
            "slicing": {
                "entrypoints_total": int(run_row["entrypoints_total"]),
                "slices_candidate": int(run_row["slices_candidate"]),
                "static_reduction_pct": round(float(run_row["static_reduction_pct"]), 2),
                "slices_processed": int(run_row["slices_processed"]),
            },
            "budget_usage": {
                "llm_calls_made": int(run_row["llm_calls_made"]),
                "tokens_used": int(run_row["tokens_used"]),
                "by_role_and_model": [
                    {
                        "role": str(r["agent_role"]),
                        "model": str(r["model_selector"]),
                        "calls": int(r["calls"] or 0),
                        "input_tokens": int(r["tok_in"] or 0),
                        "output_tokens": int(r["tok_out"] or 0),
                        "total_tokens": int(r["tok_total"] or 0),
                    }
                    for r in role_tok_rows
                ],
            },
            "hypothesis_counts": status_counts,
            "confirmed_count": int(run_row["confirmed_count"]),
        }

    def checkpoint_state(self, run_id: str | None = None) -> dict[str, Any]:
        state_doc = self.summary(run_id=run_id)
        _atomic_write_json(self.state_file, state_doc)
        return state_doc
