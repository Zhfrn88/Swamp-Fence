"""Inter-procedural State-Entity Mapper & Cross-Component Indirect Dataflow Synthesizer."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

from ..contracts.v2 import (
    PKGComponent,
    PKGEdge,
    PKGGuardPredicate,
    PKGStateAccess,
    PKGStateEntity,
    PKGSymbol,
)

_HIGH_SENSITIVITY_TOKENS = (
    "acl",
    "role",
    "perm",
    "user",
    "auth",
    "token",
    "secret",
    "key",
    "cred",
    "cert",
    "tenant",
    "org",
    "project",
    "cluster",
    "quota",
    "billing",
    "option",
    "config",
    "setting",
    "policy",
)


def classify_entity_sensitivity(identifier: str, kind: str) -> str:
    low = identifier.lower()
    if any(tok in low for tok in _HIGH_SENSITIVITY_TOKENS):
        return "high_security_or_tenant_state"
    if kind in ("crd_or_resource", "kv_or_option"):
        return "medium_configuration_state"
    return "application_domain_state"


@dataclass(frozen=True)
class EffectiveEntityAccess:
    """Represents an entrypoint or worker reaching a StateEntity along a call chain with effective guards."""

    root_symbol_id: str
    component_id: str
    entity_id: str
    operations: list[str]
    shortest_call_chain: list[str]
    effective_guards: list[PKGGuardPredicate]
    guard_categories_present: frozenset[str]
    lifecycle_transitions: list[tuple[str | None, str | None]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_symbol_id": self.root_symbol_id,
            "component_id": self.component_id,
            "entity_id": self.entity_id,
            "operations": list(self.operations),
            "shortest_call_chain": list(self.shortest_call_chain),
            "effective_guards": [g.to_dict() for g in self.effective_guards],
            "guard_categories_present": sorted(self.guard_categories_present),
            "lifecycle_transitions": [list(t) for t in self.lifecycle_transitions],
        }


class StateEntityMapper:
    """Maps direct & inter-procedural state accesses, lifecycle states, and cross-component trust flows."""

    def __init__(self, *, max_call_depth: int = 12) -> None:
        self.max_call_depth = max_call_depth

    def enrich_graph(
        self,
        *,
        components: list[PKGComponent],
        symbols: dict[str, PKGSymbol],
        base_edges: list[PKGEdge],
    ) -> tuple[dict[str, PKGStateEntity], list[PKGEdge], list[EffectiveEntityAccess]]:
        """Build `state_entities`, complete `PKGEdge` list, and inter-procedural `EffectiveEntityAccess` records."""
        comp_by_id = {c.component_id: c for c in components}
        edges_out: list[PKGEdge] = list(base_edges)
        seen_edges: set[tuple[str, str, str, int]] = {
            (e.src, e.dst, e.relation, e.line) for e in edges_out
        }

        def _add_edge(src: str, dst: str, rel: str, file: str, line: int) -> None:
            key = (src, dst, rel, line)
            if key not in seen_edges:
                seen_edges.add(key)
                edges_out.append(PKGEdge(src=src, dst=dst, relation=rel, file=file, line=line))

        # Index dominating middlewares per symbol
        middlewares_of: dict[str, list[str]] = {}
        for e in base_edges:
            if e.relation == "DOMINATED_BY_MIDDLEWARE" and e.dst in symbols:
                middlewares_of.setdefault(e.src, []).append(e.dst)

        # 1. Collect direct state accesses across every symbol in the repository
        entity_kinds: dict[str, str] = {}
        entity_identifiers: dict[str, str] = {}
        entity_states: dict[str, set[str]] = {}
        direct_readers: dict[str, set[str]] = {}
        direct_writers: dict[str, set[str]] = {}

        for sym_id, sym in symbols.items():
            for cal in sym.calls:
                if cal in symbols:
                    _add_edge(sym_id, cal, "CALLS", sym.file, sym.line_start)

            for acc in sym.state_accesses:
                ent_id = f"{acc.entity_kind}:{acc.entity_identifier}"
                entity_kinds[ent_id] = acc.entity_kind
                entity_identifiers[ent_id] = acc.entity_identifier
                st_bucket = entity_states.setdefault(ent_id, set())
                if acc.lifecycle_from:
                    st_bucket.add(acc.lifecycle_from)
                if acc.lifecycle_to:
                    st_bucket.add(acc.lifecycle_to)

                if acc.operation == "READ":
                    direct_readers.setdefault(ent_id, set()).add(sym_id)
                    _add_edge(sym_id, ent_id, "READS_STATE", sym.file, acc.line)
                elif acc.operation == "TRANSITION":
                    direct_writers.setdefault(ent_id, set()).add(sym_id)
                    _add_edge(sym_id, ent_id, "TRANSITIONS_STATE", sym.file, acc.line)
                    _add_edge(sym_id, ent_id, "MUTATES_STATE", sym.file, acc.line)
                else:
                    direct_writers.setdefault(ent_id, set()).add(sym_id)
                    _add_edge(sym_id, ent_id, "MUTATES_STATE", sym.file, acc.line)

        # 2. Inter-procedural BFS from every entrypoint & reconciler loop
        effective_accesses: list[EffectiveEntityAccess] = []
        entrypoint_writers_of: dict[str, set[str]] = {}
        reconciler_readers_of: dict[str, set[str]] = {}

        root_candidates = [
            s for s in symbols.values()
            if s.is_entrypoint or s.kind == "reconciler" or (
                comp_by_id.get(s.component_id) is not None
                and comp_by_id[s.component_id].kind == "reconciler_worker"
            )
        ]

        for root in root_candidates:
            visited: list[str] = [root.symbol_id]
            parent: dict[str, str | None] = {root.symbol_id: None}
            queue: deque[tuple[str, int]] = deque([(root.symbol_id, 0)])

            while queue:
                curr_id, depth = queue.popleft()
                if depth >= self.max_call_depth:
                    continue
                curr_sym = symbols.get(curr_id)
                if curr_sym is None:
                    continue
                for callee_id in curr_sym.calls:
                    if callee_id in symbols and callee_id not in parent:
                        parent[callee_id] = curr_id
                        visited.append(callee_id)
                        queue.append((callee_id, depth + 1))

            # Group reachable state accesses by entity_id & collect subgraph lifecycle states
            per_entity_ops: dict[str, list[tuple[str, PKGStateAccess]]] = {}
            subgraph_transitions: list[tuple[str | None, str | None]] = []
            subgraph_state_tokens: set[str] = set()

            for node_id in visited:
                for g in symbols[node_id].guards:
                    if g.category == "state_lifecycle_guard" and g.detail:
                        subgraph_state_tokens.add(g.detail)
                for acc in symbols[node_id].state_accesses:
                    if acc.lifecycle_from:
                        subgraph_state_tokens.add(acc.lifecycle_from)
                    if acc.lifecycle_to:
                        subgraph_state_tokens.add(acc.lifecycle_to)
                    if acc.lifecycle_from or acc.lifecycle_to:
                        subgraph_transitions.append((acc.lifecycle_from, acc.lifecycle_to))
                    ent_id = f"{acc.entity_kind}:{acc.entity_identifier}"
                    per_entity_ops.setdefault(ent_id, []).append((node_id, acc))

            if not per_entity_ops:
                continue

            # Propagate caller lifecycle states onto concrete persisted entities mutated in the same call subgraph
            concrete_mutated_entities = [
                eid for eid, hits in per_entity_ops.items()
                if eid != "crd_or_resource:managed_resource"
                and any(a.operation in ("INSERT", "UPDATE", "DELETE", "TRANSITION") for _, a in hits)
            ]
            if concrete_mutated_entities and subgraph_state_tokens:
                for ceid in concrete_mutated_entities:
                    entity_states.setdefault(ceid, set()).update(subgraph_state_tokens)
                # Drop synthetic placeholder if concrete persisted entities exist in this call chain
                if "crd_or_resource:managed_resource" in per_entity_ops:
                    per_entity_ops.pop("crd_or_resource:managed_resource", None)

            # Root-level & dominating middleware guards apply unconditionally to the entrypoint
            base_guards: list[PKGGuardPredicate] = []
            for mw_id in middlewares_of.get(root.symbol_id, []):
                base_guards.extend(g for g in symbols[mw_id].guards if g.enforced_on_all_paths)
            # Also include class constructor guards if root is `Class::method`
            if "::" in root.symbol_id:
                cls_prefix = root.symbol_id.rsplit("::", 1)[0]
                for ctor_name in (f"{cls_prefix}::__construct", f"{cls_prefix}.Init"):
                    if ctor_name in symbols:
                        base_guards.extend(
                            g for g in symbols[ctor_name].guards if g.enforced_on_all_paths
                        )

            for ent_id, hits in sorted(per_entity_ops.items()):
                first_target_sym = hits[0][0]
                chain: list[str] = []
                cur: str | None = first_target_sym
                while cur is not None:
                    chain.append(cur)
                    cur = parent.get(cur)
                chain.reverse()

                # Collect guards enforced along the shortest call chain to the state access
                chain_guards = list(base_guards)
                for c_sym_id in chain:
                    for g in symbols[c_sym_id].guards:
                        if g.enforced_on_all_paths and g not in chain_guards:
                            chain_guards.append(g)

                ops = sorted({acc.operation for _, acc in hits})
                transitions = [
                    (acc.lifecycle_from, acc.lifecycle_to)
                    for _, acc in hits
                    if acc.lifecycle_from or acc.lifecycle_to
                ]
                guard_cats = frozenset(g.category for g in chain_guards)

                effective_accesses.append(
                    EffectiveEntityAccess(
                        root_symbol_id=root.symbol_id,
                        component_id=root.component_id,
                        entity_id=ent_id,
                        operations=ops,
                        shortest_call_chain=chain,
                        effective_guards=chain_guards,
                        guard_categories_present=guard_cats,
                        lifecycle_transitions=transitions,
                    )
                )

                is_mut = any(op in ("INSERT", "UPDATE", "DELETE", "TRANSITION") for op in ops)
                is_read = "READ" in ops
                comp = comp_by_id.get(root.component_id)
                is_reconciler = (
                    root.kind == "reconciler"
                    or root.entrypoint_protocol == "RECONCILE_LOOP"
                    or (comp is not None and comp.kind == "reconciler_worker")
                )

                if is_mut and not is_reconciler:
                    entrypoint_writers_of.setdefault(ent_id, set()).add(root.symbol_id)
                    direct_writers.setdefault(ent_id, set()).add(root.symbol_id)
                if is_read:
                    direct_readers.setdefault(ent_id, set()).add(root.symbol_id)
                    if is_reconciler:
                        reconciler_readers_of.setdefault(ent_id, set()).add(root.symbol_id)

        # 3. Synthesize cross-component INDIRECT_DATAFLOW_TO edges (External Writer -> Entity -> Internal Reconciler)
        for ent_id, ext_writers in entrypoint_writers_of.items():
            rec_readers = reconciler_readers_of.get(ent_id, set())
            if ext_writers and rec_readers:
                for rec_sym_id in sorted(rec_readers):
                    rec_sym = symbols[rec_sym_id]
                    _add_edge(
                        ent_id,
                        rec_sym_id,
                        "INDIRECT_DATAFLOW_TO",
                        rec_sym.file,
                        rec_sym.line_start,
                    )

        # 4. Assemble canonical PKGStateEntity map
        all_entity_ids = sorted(set(entity_kinds.keys()))
        entities_out: dict[str, PKGStateEntity] = {}
        for ent_id in all_entity_ids:
            kind = entity_kinds[ent_id]
            ident = entity_identifiers[ent_id]
            entities_out[ent_id] = PKGStateEntity(
                entity_id=ent_id,
                kind=kind,
                identifier=ident,
                sensitivity=classify_entity_sensitivity(ident, kind),
                lifecycle_states=sorted(entity_states.get(ent_id, set())),
                readers=sorted(direct_readers.get(ent_id, set())),
                writers=sorted(direct_writers.get(ent_id, set())),
            )

        return entities_out, edges_out, effective_accesses
