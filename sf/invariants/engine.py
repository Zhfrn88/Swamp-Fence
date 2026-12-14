"""Security Invariant Discovery Engine (Documented Specs, Statistical Peer Deviance, Lifecycle, & Cross-Component Trust)."""

from __future__ import annotations

import hashlib
from typing import Any

from ..contracts.v2 import SecurityInvariant
from ..errors import InvariantViolationError
from ..pkg.graph_store import PKGGraphStore
from ..pkg.state_mapper import EffectiveEntityAccess

_GUARD_CAT_TO_INVARIANT_CAT: dict[str, str] = {
    "auth_presence": "authentication",
    "role_or_capability": "authorization",
    "tenant_or_owner_binding": "tenant_isolation",
    "state_lifecycle_guard": "state_lifecycle_integrity",
    "csrf_or_origin": "authorization",
    "transaction_or_cas": "transaction_consistency",
}


class SecurityInvariantDiscoveryEngine:
    """Extracts and validates target-specific security invariants from PKG without CVE/CWE pattern lists."""

    def __init__(self, store: PKGGraphStore, *, min_peer_support_ratio: float = 0.60) -> None:
        if not (0.50 <= min_peer_support_ratio <= 1.0):
            raise ValueError("min_peer_support_ratio harus berada pada rentang [0.50, 1.0].")
        self.store = store
        self.min_peer_support_ratio = min_peer_support_ratio

    def discover_all(self) -> list[SecurityInvariant]:
        """Run all 3 pattern-free invariant discovery passes over the Program Knowledge Graph."""
        meta = self.store.metadata()
        pkg_id = str(meta.get("pkg_id") or "pkg_unknown")

        discovered: list[SecurityInvariant] = []
        discovered.extend(self._discover_documented_invariants(pkg_id))
        discovered.extend(self._discover_peer_consistency_invariants(pkg_id))
        discovered.extend(self._discover_cross_component_trust_invariants(pkg_id))

        for inv in discovered:
            self.validate_invariant_provenance(inv)

        return discovered

    def _discover_documented_invariants(self, pkg_id: str) -> list[SecurityInvariant]:
        """Extract DOCUMENTED invariants from explicit code/route/RPC security annotations."""
        out: list[SecurityInvariant] = []
        all_accesses = self.store.get_effective_accesses()
        access_by_root: dict[str, list[EffectiveEntityAccess]] = {}
        for acc in all_accesses:
            access_by_root.setdefault(acc.root_symbol_id, []).append(acc)

        for ep in self.store.list_entrypoints():
            if not ep.doc_annotations:
                continue
            ep_accesses = access_by_root.get(ep.symbol_id, [])
            target_entity = ep_accesses[0].entity_id if ep_accesses else f"entrypoint:{ep.symbol_id}"
            effective_cats: set[str] = set()
            for ea in ep_accesses:
                effective_cats.update(ea.guard_categories_present)
            for g in ep.guards:
                if g.enforced_on_all_paths:
                    effective_cats.add(g.category)

            for annot in ep.doc_annotations:
                low = annot.lower()
                if any(k in low for k in ("tenant", "owner", "org")):
                    req_cat = "tenant_or_owner_binding"
                    inv_cat = "tenant_isolation"
                elif any(k in low for k in ("state", "active", "lifecycle")):
                    req_cat = "state_lifecycle_guard"
                    inv_cat = "state_lifecycle_integrity"
                else:
                    req_cat = "role_or_capability"
                    inv_cat = "authorization"

                deviating: list[dict[str, Any]] = []
                if req_cat not in effective_cats:
                    deviating.append(
                        {
                            "symbol_id": ep.symbol_id,
                            "file": ep.file,
                            "line": ep.line_start,
                            "missing_guard_category": req_cat,
                        }
                    )

                inv_hash = hashlib.sha256(f"DOC|{ep.symbol_id}|{annot}".encode("utf-8")).hexdigest()[:8]
                out.append(
                    SecurityInvariant(
                        invariant_id=f"INV-DOC-{inv_hash}",
                        pkg_id=pkg_id,
                        category=inv_cat,
                        provenance_tier="DOCUMENTED",
                        formal_statement=(
                            f"Documented specification on `{ep.symbol_id}` requires `{annot}` ({req_cat}) "
                            f"before accessing `{target_entity}`."
                        ),
                        protected_entity_id=target_entity,
                        required_predicate=f"{req_cat}:{annot}",
                        peer_support_ratio=1.0,
                        supporting_citations=[
                            {
                                "symbol_id": ep.symbol_id,
                                "file": ep.file,
                                "line": ep.line_start,
                                "doc_annotation": annot,
                            }
                        ],
                        deviating_symbols=deviating,
                    )
                )
        return out

    def _discover_peer_consistency_invariants(self, pkg_id: str) -> list[SecurityInvariant]:
        """Engler-style Statistical Peer-Consistency Mining over StateEntity mutators and sensitive readers."""
        out: list[SecurityInvariant] = []

        for entity in self.store.list_state_entities():
            accesses = self.store.get_effective_accesses(entity.entity_id)
            if not accesses:
                continue

            # Filter to external entrypoints (exclude internal background reconcilers from peer denominator)
            ext_mutators: list[EffectiveEntityAccess] = []
            ext_readers: list[EffectiveEntityAccess] = []

            for acc in accesses:
                sym = self.store.get_symbol(acc.root_symbol_id)
                if sym is None or not sym.is_entrypoint or sym.entrypoint_protocol == "RECONCILE_LOOP":
                    continue
                if any(op in ("INSERT", "UPDATE", "DELETE", "TRANSITION") for op in acc.operations):
                    ext_mutators.append(acc)
                elif "READ" in acc.operations:
                    ext_readers.append(acc)

            # Audit mutator peer consistency across all guard categories
            if len(ext_mutators) >= 2:
                total_m = len(ext_mutators)
                for guard_cat, inv_cat in _GUARD_CAT_TO_INVARIANT_CAT.items():
                    supporters = [m for m in ext_mutators if guard_cat in m.guard_categories_present]
                    deviators = [m for m in ext_mutators if guard_cat not in m.guard_categories_present]
                    ratio = len(supporters) / total_m

                    if ratio < self.min_peer_support_ratio:
                        continue

                    sup_citations = []
                    for sup in supporters:
                        sym = self.store.get_symbol(sup.root_symbol_id)
                        if sym is not None:
                            matched_preds = [
                                g.predicate for g in sup.effective_guards if g.category == guard_cat
                            ]
                            sup_citations.append(
                                {
                                    "symbol_id": sym.symbol_id,
                                    "file": sym.file,
                                    "line": sym.line_start,
                                    "predicates": matched_preds,
                                }
                            )

                    dev_records = []
                    for dev in deviators:
                        sym = self.store.get_symbol(dev.root_symbol_id)
                        if sym is not None:
                            dev_records.append(
                                {
                                    "symbol_id": sym.symbol_id,
                                    "file": sym.file,
                                    "line": sym.line_start,
                                    "route": sym.entrypoint_route,
                                    "call_chain": dev.shortest_call_chain,
                                    "missing_guard_category": guard_cat,
                                }
                            )

                    inv_hash = hashlib.sha256(
                        f"PEER_W|{entity.entity_id}|{guard_cat}".encode("utf-8")
                    ).hexdigest()[:8]
                    out.append(
                        SecurityInvariant(
                            invariant_id=f"INV-PEER-{inv_hash}",
                            pkg_id=pkg_id,
                            category=inv_cat,
                            provenance_tier="PEER_INFERRED",
                            formal_statement=(
                                f"{len(supporters)}/{total_m} ({ratio:.0%}) external mutators of `{entity.entity_id}` "
                                f"enforce `{guard_cat}`; all mutators of `{entity.identifier}` are expected to preserve this property."
                            ),
                            protected_entity_id=entity.entity_id,
                            required_predicate=guard_cat,
                            peer_support_ratio=ratio,
                            supporting_citations=sup_citations,
                            deviating_symbols=dev_records,
                        )
                    )

            # Audit reader peer consistency on high-sensitivity entities (confidentiality / tenant read leaks)
            if entity.sensitivity == "high_security_or_tenant_state" and len(ext_readers) >= 2:
                total_r = len(ext_readers)
                for guard_cat in ("role_or_capability", "tenant_or_owner_binding"):
                    supporters = [r for r in ext_readers if guard_cat in r.guard_categories_present]
                    deviators = [r for r in ext_readers if guard_cat not in r.guard_categories_present]
                    ratio = len(supporters) / total_r
                    if ratio < self.min_peer_support_ratio:
                        continue

                    sup_citations = []
                    for sup in supporters:
                        sym = self.store.get_symbol(sup.root_symbol_id)
                        if sym is not None:
                            sup_citations.append(
                                {"symbol_id": sym.symbol_id, "file": sym.file, "line": sym.line_start}
                            )

                    dev_records = []
                    for dev in deviators:
                        sym = self.store.get_symbol(dev.root_symbol_id)
                        if sym is not None:
                            dev_records.append(
                                {
                                    "symbol_id": sym.symbol_id,
                                    "file": sym.file,
                                    "line": sym.line_start,
                                    "route": sym.entrypoint_route,
                                    "call_chain": dev.shortest_call_chain,
                                    "missing_guard_category": guard_cat,
                                }
                            )

                    inv_hash = hashlib.sha256(
                        f"PEER_R|{entity.entity_id}|{guard_cat}".encode("utf-8")
                    ).hexdigest()[:8]
                    out.append(
                        SecurityInvariant(
                            invariant_id=f"INV-READ-{inv_hash}",
                            pkg_id=pkg_id,
                            category="data_confidentiality",
                            provenance_tier="PEER_INFERRED",
                            formal_statement=(
                                f"{len(supporters)}/{total_r} ({ratio:.0%}) external readers of sensitive entity "
                                f"`{entity.entity_id}` enforce `{guard_cat}`."
                            ),
                            protected_entity_id=entity.entity_id,
                            required_predicate=guard_cat,
                            peer_support_ratio=ratio,
                            supporting_citations=sup_citations,
                            deviating_symbols=dev_records,
                        )
                    )

        return out

    def _discover_cross_component_trust_invariants(self, pkg_id: str) -> list[SecurityInvariant]:
        """Detect Producer (Untrusted Boundary) -> StateEntity -> Privileged Reconciler trust desynchronizations."""
        out: list[SecurityInvariant] = []
        flows = self.store.get_cross_component_flows()

        for flow in flows:
            prod_id = str(flow["producer_entrypoint"])
            cons_id = str(flow["consumer_reconciler"])
            ent_id = str(flow["state_entity_id"])
            prod_guards = set(flow["producer_guard_categories"])

            prod_sym = self.store.get_symbol(prod_id)
            cons_sym = self.store.get_symbol(cons_id)
            if prod_sym is None or cons_sym is None:
                continue

            # Privileged reconcilers assume persisted rows were already authorized by role or tenant binding
            has_strong_producer_guard = bool(
                prod_guards & {"role_or_capability", "tenant_or_owner_binding"}
            )
            deviating = []
            if not has_strong_producer_guard:
                deviating.append(
                    {
                        "symbol_id": prod_sym.symbol_id,
                        "file": prod_sym.file,
                        "line": prod_sym.line_start,
                        "route": prod_sym.entrypoint_route,
                        "call_chain": flow["producer_call_chain"],
                        "downstream_privileged_consumer": cons_sym.symbol_id,
                        "missing_guard_category": "role_or_capability_or_tenant_binding",
                    }
                )

            inv_hash = hashlib.sha256(f"XCOMP|{prod_id}|{ent_id}|{cons_id}".encode("utf-8")).hexdigest()[:8]
            out.append(
                SecurityInvariant(
                    invariant_id=f"INV-XCOMP-{inv_hash}",
                    pkg_id=pkg_id,
                    category="cross_component_trust",
                    provenance_tier="PEER_INFERRED",
                    formal_statement=(
                        f"Privileged reconciler/worker `{cons_sym.symbol_id}` consumes `{ent_id}`; "
                        f"upstream external writer `{prod_sym.symbol_id}` must enforce role or tenant isolation before persisting state."
                    ),
                    protected_entity_id=ent_id,
                    required_predicate="role_or_capability OR tenant_or_owner_binding",
                    peer_support_ratio=1.0 if not deviating else 0.5,
                    supporting_citations=[
                        {
                            "symbol_id": cons_sym.symbol_id,
                            "file": cons_sym.file,
                            "line": cons_sym.line_start,
                            "role": "privileged_state_consumer",
                        }
                    ],
                    deviating_symbols=deviating,
                )
            )
        return out

    def validate_invariant_provenance(self, invariant: SecurityInvariant) -> None:
        """Verify every symbol/file cited in an invariant physically exists in PKG (blocks LLM hallucination)."""
        for cite in invariant.supporting_citations:
            sym_id = str(cite.get("symbol_id") or "")
            file_hint = str(cite.get("file") or "")
            if not sym_id or not self.store.symbol_exists_at(sym_id, file_hint=file_hint):
                raise InvariantViolationError(
                    f"Invarian {invariant.invariant_id} mengutip simbol fiktif/tidak cocok di PKG: {sym_id!r} ({file_hint!r})."
                )
        for dev in invariant.deviating_symbols:
            sym_id = str(dev.get("symbol_id") or "")
            file_hint = str(dev.get("file") or "")
            if not sym_id or not self.store.symbol_exists_at(sym_id, file_hint=file_hint):
                raise InvariantViolationError(
                    f"Invarian {invariant.invariant_id} mencantumkan deviating_symbol yang tidak ada di PKG: {sym_id!r}."
                )


def verify_falsifier_refutation(
    store: PKGGraphStore,
    *,
    entrypoint_symbol_id: str,
    entity_id: str,
    claimed_guard_symbol_id: str,
    required_guard_category: str,
) -> tuple[bool, str]:
    """Symmetrically verify a Falsifier Agent's claim that `claimed_guard_symbol_id` protects `entrypoint_symbol_id`."""
    guard_sym = store.get_symbol(claimed_guard_symbol_id)
    if guard_sym is None:
        return False, f"Simbol guard {claimed_guard_symbol_id!r} tidak ditemukan di PKG."

    has_cat = any(
        g.category == required_guard_category and g.enforced_on_all_paths
        for g in guard_sym.guards
    )
    if not has_cat:
        return (
            False,
            f"Simbol {claimed_guard_symbol_id!r} tidak menegakkan guard kategori {required_guard_category!r} pada seluruh jalur.",
        )

    # Check if claimed_guard_symbol_id is either a dominating middleware OR lies on the shortest call chain
    mws = {m.symbol_id for m in store.get_dominating_middlewares(entrypoint_symbol_id)}
    if claimed_guard_symbol_id in mws:
        return True, f"Terverifikasi sebagai dominating middleware atas {entrypoint_symbol_id}."

    for acc in store.get_effective_accesses(entity_id):
        if acc.root_symbol_id == entrypoint_symbol_id and claimed_guard_symbol_id in acc.shortest_call_chain:
            return True, f"Terverifikasi berada di call chain {acc.shortest_call_chain}."

    return (
        False,
        f"Simbol {claimed_guard_symbol_id!r} ada di repo tetapi TIDAK mendominasi rute {entrypoint_symbol_id!r}.",
    )
