"""Version 2.0 domain-agnostic data contracts for PKG, Invariants, Hypotheses, Oracle, and Novelty."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..errors import InvariantViolationError

PROVENANCE_TIERS = frozenset({"DOCUMENTED", "PEER_INFERRED", "ASSUMED"})

INVARIANT_CATEGORIES = frozenset(
    {
        "authentication",
        "authorization",
        "resource_ownership",
        "tenant_isolation",
        "data_confidentiality",
        "state_lifecycle_integrity",
        "transaction_consistency",
        "cross_component_trust",
    }
)

GUARD_CATEGORIES = frozenset(
    {
        "auth_presence",
        "role_or_capability",
        "tenant_or_owner_binding",
        "state_lifecycle_guard",
        "csrf_or_origin",
        "transaction_or_cas",
    }
)

EDGE_RELATIONS = frozenset(
    {
        "CALLS",
        "READS_STATE",
        "MUTATES_STATE",
        "TRANSITIONS_STATE",
        "INDIRECT_DATAFLOW_TO",
        "DOMINATED_BY_MIDDLEWARE",
    }
)

ORACLE_OUTCOMES_V2 = frozenset(
    {
        "VERIFIED_SECURITY_PROPERTY_VIOLATION",
        "BENIGN_INTENDED_BEHAVIOR",
        "FALSIFIED_HYPOTHESIS",
        "REPRODUCIBLE_BEHAVIOR_UNPROVEN_SECURITY_PROPERTY",
        "INCONCLUSIVE_EXPERIMENT",
    }
)


@dataclass(frozen=True)
class PKGComponent:
    component_id: str
    kind: str  # external_api_boundary | internal_service | reconciler_worker | data_repository | cli_admin
    trust_level: str  # untrusted_external | authenticated_client | privileged_internal
    files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "component_id": self.component_id,
            "kind": self.kind,
            "trust_level": self.trust_level,
            "files": list(self.files),
        }


@dataclass(frozen=True)
class PKGGuardPredicate:
    predicate: str
    category: str
    enforced_on_all_paths: bool
    line: int
    detail: str = ""

    def __post_init__(self) -> None:
        if self.category not in GUARD_CATEGORIES:
            raise ValueError(f"Kategori guard tidak dikenal: {self.category!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "predicate": self.predicate,
            "category": self.category,
            "enforced_on_all_paths": self.enforced_on_all_paths,
            "line": self.line,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class PKGStateAccess:
    entity_identifier: str
    entity_kind: str  # sql_table | kv_or_option | crd_or_resource | queue_or_topic | filesystem_store
    operation: str  # READ | INSERT | UPDATE | DELETE | TRANSITION
    line: int
    fields_touched: list[str] = field(default_factory=list)
    lifecycle_from: str | None = None
    lifecycle_to: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_identifier": self.entity_identifier,
            "entity_kind": self.entity_kind,
            "operation": self.operation,
            "line": self.line,
            "fields_touched": list(self.fields_touched),
            "lifecycle_from": self.lifecycle_from,
            "lifecycle_to": self.lifecycle_to,
        }


@dataclass(frozen=True)
class PKGSymbol:
    symbol_id: str
    component_id: str
    language: str
    kind: str  # function | method | rpc_handler | reconciler | closure | top_level
    file: str
    line_start: int
    line_end: int
    is_entrypoint: bool = False
    entrypoint_protocol: str = ""  # HTTP_REST | GRPC | WP_AJAX | WP_HOOK | RECONCILE_LOOP | DIRECT_FILE
    entrypoint_route: str = ""
    default_auth: str = "unknown"
    guards: list[PKGGuardPredicate] = field(default_factory=list)
    input_sources: list[dict[str, Any]] = field(default_factory=list)
    state_accesses: list[PKGStateAccess] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    doc_annotations: list[str] = field(default_factory=list)
    code: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "symbol_id": self.symbol_id,
            "component_id": self.component_id,
            "language": self.language,
            "kind": self.kind,
            "file": self.file,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "is_entrypoint": self.is_entrypoint,
            "entrypoint_protocol": self.entrypoint_protocol,
            "entrypoint_route": self.entrypoint_route,
            "default_auth": self.default_auth,
            "guards": [g.to_dict() for g in self.guards],
            "input_sources": [dict(s) for s in self.input_sources],
            "state_accesses": [a.to_dict() for a in self.state_accesses],
            "calls": list(self.calls),
            "doc_annotations": list(self.doc_annotations),
            "code": self.code,
        }


@dataclass(frozen=True)
class PKGStateEntity:
    entity_id: str
    kind: str
    identifier: str
    sensitivity: str
    lifecycle_states: list[str] = field(default_factory=list)
    readers: list[str] = field(default_factory=list)
    writers: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "kind": self.kind,
            "identifier": self.identifier,
            "sensitivity": self.sensitivity,
            "lifecycle_states": list(self.lifecycle_states),
            "readers": list(self.readers),
            "writers": list(self.writers),
        }


@dataclass(frozen=True)
class PKGEdge:
    src: str
    dst: str
    relation: str
    file: str
    line: int

    def __post_init__(self) -> None:
        if self.relation not in EDGE_RELATIONS:
            raise ValueError(f"Relasi edge PKG tidak dikenal: {self.relation!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.src,
            "dst": self.dst,
            "relation": self.relation,
            "file": self.file,
            "line": self.line,
        }


@dataclass(frozen=True)
class PKGDocument:
    """Contract #1: Machine-readable Program Knowledge Graph with source provenance."""

    pkg_id: str
    target_id: str
    provenance_hash: str
    adapter_name: str
    detected_stacks: list[str]
    dependencies: dict[str, str]
    components: list[PKGComponent]
    symbols: dict[str, PKGSymbol]
    state_entities: dict[str, PKGStateEntity]
    edges: list[PKGEdge]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "2.0",
            "pkg_id": self.pkg_id,
            "target_id": self.target_id,
            "provenance_hash": self.provenance_hash,
            "adapter_name": self.adapter_name,
            "detected_stacks": list(self.detected_stacks),
            "dependencies": dict(self.dependencies),
            "components": [c.to_dict() for c in self.components],
            "state_entities": [e.to_dict() for e in self.state_entities.values()],
            "symbols": {k: v.to_dict() for k, v in self.symbols.items()},
            "edges": [e.to_dict() for e in self.edges],
        }


@dataclass(frozen=True)
class SecurityInvariant:
    """Contract #2: Formalized security property with mandatory provenance tier separation."""

    invariant_id: str
    pkg_id: str
    category: str
    provenance_tier: str  # DOCUMENTED | PEER_INFERRED | ASSUMED
    formal_statement: str
    protected_entity_id: str
    required_predicate: str
    peer_support_ratio: float
    supporting_citations: list[dict[str, Any]]
    deviating_symbols: list[dict[str, Any]]
    requires_differential_impact_proof: bool = False

    def __post_init__(self) -> None:
        if self.category not in INVARIANT_CATEGORIES:
            raise InvariantViolationError(f"Kategori SecurityInvariant tidak valid: {self.category!r}")
        if self.provenance_tier not in PROVENANCE_TIERS:
            raise InvariantViolationError(f"Provenance tier tidak valid: {self.provenance_tier!r}")
        if self.provenance_tier in ("DOCUMENTED", "PEER_INFERRED") and not self.supporting_citations:
            raise InvariantViolationError(
                f"Invarian {self.provenance_tier} wajib memiliki supporting_citations primer (tidak boleh asumsi kosong)."
            )
        if self.provenance_tier == "ASSUMED" and not self.requires_differential_impact_proof:
            object.__setattr__(self, "requires_differential_impact_proof", True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "2.0",
            "invariant_id": self.invariant_id,
            "pkg_id": self.pkg_id,
            "category": self.category,
            "provenance_tier": self.provenance_tier,
            "formal_statement": self.formal_statement,
            "protected_entity_id": self.protected_entity_id,
            "required_predicate": self.required_predicate,
            "peer_support_ratio": round(self.peer_support_ratio, 4),
            "supporting_citations": [dict(c) for c in self.supporting_citations],
            "deviating_symbols": [dict(d) for d in self.deviating_symbols],
            "requires_differential_impact_proof": self.requires_differential_impact_proof,
        }


@dataclass(frozen=True)
class VulnerabilityHypothesisV2:
    """Contract #3: Independently derived, falsifiable security hypothesis with mandatory benign alternatives."""

    hypothesis_id: str
    run_id: str
    violated_invariant_id: str
    discovery_mechanism: str
    entrypoint: dict[str, Any]
    source_evidence: list[dict[str, Any]]
    explicit_assumptions: list[str]
    alternative_benign_explanations: list[str]
    expected_secure_behavior: str
    falsifiable_prediction: str
    blind_discovery_mode: bool = True

    def __post_init__(self) -> None:
        if not self.violated_invariant_id:
            raise InvariantViolationError("Hipotesis wajib merujuk violated_invariant_id yang terdaftar.")
        if not self.source_evidence:
            raise InvariantViolationError("Hipotesis tidak boleh hanya berdasar kecurigaan tanpa source_evidence.")
        if not self.explicit_assumptions:
            raise InvariantViolationError("Hipotesis wajib mencantumkan explicit_assumptions.")
        if not self.alternative_benign_explanations:
            raise InvariantViolationError(
                "Hipotesis wajib mencantumkan minimal 1 alternative_benign_explanations untuk diuji falsifikasi."
            )
        if not self.falsifiable_prediction.strip():
            raise InvariantViolationError("Hipotesis wajib memiliki falsifiable_prediction.")

    def to_blind_falsifier_claim(self) -> dict[str, Any]:
        """Strip persuasive narrative so the Independent Falsifier evaluates cold structural claims only."""
        return {
            "hypothesis_id": self.hypothesis_id,
            "violated_invariant_id": self.violated_invariant_id,
            "entrypoint": dict(self.entrypoint),
            "claimed_source_locations": [
                {"file": e.get("file"), "lines": e.get("lines")} for e in self.source_evidence
            ],
            "explicit_assumptions_to_challenge": list(self.explicit_assumptions),
            "candidate_benign_explanations": list(self.alternative_benign_explanations),
            "falsifiable_prediction": self.falsifiable_prediction,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "2.0",
            "hypothesis_id": self.hypothesis_id,
            "run_id": self.run_id,
            "blind_discovery_mode": self.blind_discovery_mode,
            "violated_invariant_id": self.violated_invariant_id,
            "discovery_mechanism": self.discovery_mechanism,
            "entrypoint": dict(self.entrypoint),
            "source_evidence": [dict(e) for e in self.source_evidence],
            "explicit_assumptions": list(self.explicit_assumptions),
            "alternative_benign_explanations": list(self.alternative_benign_explanations),
            "expected_secure_behavior": self.expected_secure_behavior,
            "falsifiable_prediction": self.falsifiable_prediction,
        }


@dataclass(frozen=True)
class ExperimentSpecV2:
    """Contract #4: Controlled validation experiment requiring authorized positive & negative controls."""

    experiment_id: str
    hypothesis_id: str
    methodology: str
    authorized_positive_control: dict[str, Any]
    counterfactual_negative_control: dict[str, Any]
    primary_probe: dict[str, Any]
    state_assertions: list[dict[str, Any]]
    min_clean_replays: int = 2
    resource_limits: dict[str, Any] = field(
        default_factory=lambda: {"timeout_sec": 30, "max_requests": 15, "concurrency": 1}
    )

    def __post_init__(self) -> None:
        if self.min_clean_replays < 2:
            raise InvariantViolationError("ExperimentSpecV2 mewajibkan min_clean_replays >= 2.")
        if not self.authorized_positive_control or not self.counterfactual_negative_control:
            raise InvariantViolationError(
                "ExperimentSpecV2 mewajibkan authorized_positive_control dan counterfactual_negative_control."
            )
        if not self.primary_probe:
            raise InvariantViolationError("ExperimentSpecV2 wajib memiliki primary_probe.")


@dataclass(frozen=True)
class EvidenceRecordV2:
    """Contract #5: Auditable laboratory execution record with control & replay hashes."""

    evidence_id: str
    experiment_id: str
    target_provenance_hash: str
    container_isolation_verified: bool
    positive_control_passed: bool
    negative_control_blocked: bool
    replays: list[dict[str, Any]]
    manifest_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "2.0",
            "evidence_id": self.evidence_id,
            "experiment_id": self.experiment_id,
            "target_provenance_hash": self.target_provenance_hash,
            "container_isolation_verified": self.container_isolation_verified,
            "positive_control_passed": self.positive_control_passed,
            "negative_control_blocked": self.negative_control_blocked,
            "replays": [dict(r) for r in self.replays],
            "manifest_sha256": self.manifest_sha256,
        }


@dataclass(frozen=True)
class OracleVerdictV2:
    """Contract #6: Deterministic 5-valued Evidence Oracle outcome."""

    verdict_id: str
    hypothesis_id: str
    evidence_id: str
    outcome: str
    reasons: list[str]
    evidence_frozen: bool

    def __post_init__(self) -> None:
        if self.outcome not in ORACLE_OUTCOMES_V2:
            raise InvariantViolationError(f"Outcome OracleVerdictV2 tidak valid: {self.outcome!r}")

    @classmethod
    def evaluate_deterministically(
        cls,
        *,
        hypothesis_id: str,
        invariant: SecurityInvariant,
        evidence: EvidenceRecordV2,
        artifacts_verified_on_disk: bool,
    ) -> OracleVerdictV2:
        """Deterministic 5-valued classifier distinguishing true violations from benign reproducible behavior."""
        vid = f"ORC-{hypothesis_id}"
        reasons: list[str] = []

        if not artifacts_verified_on_disk or len(evidence.manifest_sha256) != 64:
            return cls(
                verdict_id=vid,
                hypothesis_id=hypothesis_id,
                evidence_id=evidence.evidence_id,
                outcome="INCONCLUSIVE_EXPERIMENT",
                reasons=["Artefak SHA-256 di disk belum lengkap atau gagal verifikasi integritas."],
                evidence_frozen=False,
            )

        if not evidence.positive_control_passed:
            return cls(
                verdict_id=vid,
                hypothesis_id=hypothesis_id,
                evidence_id=evidence.evidence_id,
                outcome="INCONCLUSIVE_EXPERIMENT",
                reasons=["Authorized positive control gagal mengeksekusi aksi dasar; setup eksperimen belum valid."],
                evidence_frozen=True,
            )

        if len(evidence.replays) < 2:
            return cls(
                verdict_id=vid,
                hypothesis_id=hypothesis_id,
                evidence_id=evidence.evidence_id,
                outcome="INCONCLUSIVE_EXPERIMENT",
                reasons=["Jumlah clean-reset replay kurang dari 2."],
                evidence_frozen=True,
            )

        violated_flags = [bool(r.get("violated")) for r in evidence.replays]
        state_sigs = {str(r.get("mutation_signature") or "") for r in evidence.replays}

        if not any(violated_flags):
            return cls(
                verdict_id=vid,
                hypothesis_id=hypothesis_id,
                evidence_id=evidence.evidence_id,
                outcome="FALSIFIED_HYPOTHESIS",
                reasons=["Target memblokir probe secara konsisten pada seluruh replay."],
                evidence_frozen=True,
            )

        if not all(violated_flags) or len(state_sigs) != 1:
            return cls(
                verdict_id=vid,
                hypothesis_id=hypothesis_id,
                evidence_id=evidence.evidence_id,
                outcome="INCONCLUSIVE_EXPERIMENT",
                reasons=["Hasil antar-replay tidak konsisten (flaky atau state bocor)."],
                evidence_frozen=True,
            )

        # Crucial scientific distinction: reproducible state change when counterfactual negative control
        # ALSO allows public/peer mutation means the state entity is intentionally public/benign!
        if not evidence.negative_control_blocked:
            return cls(
                verdict_id=vid,
                hypothesis_id=hypothesis_id,
                evidence_id=evidence.evidence_id,
                outcome="BENIGN_INTENDED_BEHAVIOR",
                reasons=[
                    "Perubahan state dapat direproduksi, TETAPI kontrol negatif/peer menunjukkan entitas tersebut memang terbuka/publik secara desain (bukan pelanggaran batas keamanan)."
                ],
                evidence_frozen=True,
            )

        if invariant.provenance_tier == "ASSUMED" and not all(
            bool(r.get("cross_actor_impact_proven")) for r in evidence.replays
        ):
            return cls(
                verdict_id=vid,
                hypothesis_id=hypothesis_id,
                evidence_id=evidence.evidence_id,
                outcome="REPRODUCIBLE_BEHAVIOR_UNPROVEN_SECURITY_PROPERTY",
                reasons=[
                    "Perilaku konsisten, namun invarian hanya bertingkat ASSUMED dan dampak lintas-aktor/tenant belum dibuktikan."
                ],
                evidence_frozen=True,
            )

        reasons.append(
            f"Melanggar invarian {invariant.invariant_id} ({invariant.provenance_tier}) secara konsisten di {len(evidence.replays)} clean-reset replay dengan positive & counterfactual negative control terverifikasi."
        )
        return cls(
            verdict_id=vid,
            hypothesis_id=hypothesis_id,
            evidence_id=evidence.evidence_id,
            outcome="VERIFIED_SECURITY_PROPERTY_VIOLATION",
            reasons=reasons,
            evidence_frozen=True,
        )
