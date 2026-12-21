"""Deterministic multi-step workflow planning from PKG state access traces."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable


@dataclass(frozen=True)
class WorkflowPlan:
    workflow_id: str
    entity_id: str
    hypothesis: str
    steps: list[dict[str, Any]]
    differential_dimensions: list[str]
    priority: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "workflow_id": self.workflow_id,
            "entity_id": self.entity_id,
            "hypothesis": self.hypothesis,
            "steps": list(self.steps),
            "differential_dimensions": list(self.differential_dimensions),
            "priority": round(self.priority, 2),
        }


def _actor_for_auth(auth: str) -> str:
    low = (auth or "").lower()
    if "unauth" in low or "public" in low:
        return "unauthenticated"
    if "subscriber" in low or "customer" in low or "authenticated" in low:
        return "subscriber"
    if "contributor" in low or "author" in low:
        return "contributor"
    return "administrator"


def derive_workflow_plans(
    pkg_doc: Any,
    effective_accesses: Iterable[Any],
    *,
    cross_component_flows: Iterable[dict[str, Any]] = (),
    limit: int = 48,
) -> list[dict[str, Any]]:
    """Return source-cited workflow candidates, without claiming any is exploitable."""
    symbols = getattr(pkg_doc, "symbols", {}) or {}
    entities = getattr(pkg_doc, "state_entities", {}) or {}
    by_entity: dict[str, list[Any]] = {}
    for access in effective_accesses:
        by_entity.setdefault(str(getattr(access, "entity_id", "")), []).append(access)

    plans: list[WorkflowPlan] = []
    for entity_id, accesses in by_entity.items():
        entity = entities.get(entity_id)
        if entity is None:
            continue
        writers = [a for a in accesses if any(op in {"INSERT", "UPDATE", "DELETE", "TRANSITION"} for op in (getattr(a, "operations", []) or []))]
        readers = [a for a in accesses if "READ" in (getattr(a, "operations", []) or [])]
        if not writers or not readers:
            continue
        for w in writers[:4]:
            writer_sym = symbols.get(str(getattr(w, "root_symbol_id", "")))
            if writer_sym is None:
                continue
            for r in readers[:4]:
                reader_sym = symbols.get(str(getattr(r, "root_symbol_id", "")))
                if reader_sym is None or reader_sym.symbol_id == writer_sym.symbol_id:
                    continue
                writer_actor = _actor_for_auth(str(getattr(writer_sym, "default_auth", "unknown")))
                reader_auth = str(getattr(reader_sym, "default_auth", "unknown"))
                transitions = list(getattr(w, "lifecycle_transitions", []) or []) + list(getattr(r, "lifecycle_transitions", []) or [])
                priority = 78.0
                if writer_actor in {"unauthenticated", "subscriber", "contributor"}:
                    priority += 12.0
                if "reconcile" in str(getattr(reader_sym, "entrypoint_protocol", "")).lower() or getattr(reader_sym, "kind", "") == "reconciler":
                    priority += 8.0
                if transitions:
                    priority += 5.0
                plans.append(
                    WorkflowPlan(
                        workflow_id=f"WF-{entity_id}-{writer_sym.symbol_id}-{reader_sym.symbol_id}",
                        entity_id=entity_id,
                        hypothesis=(
                            f"State `{getattr(entity, 'identifier', entity_id)}` can be written through `{writer_sym.symbol_id}` "
                            f"by `{writer_actor}`, then trusted by `{reader_sym.symbol_id}` ({reader_auth}). "
                            "The security property depends on provenance, ordering, and lifecycle validation across steps."
                        ),
                        steps=[
                            {
                                "order": 1,
                                "symbol_id": writer_sym.symbol_id,
                                "route": writer_sym.entrypoint_route,
                                "file": writer_sym.file,
                                "line": writer_sym.line_start,
                                "actor": writer_actor,
                                "operations": list(getattr(w, "operations", []) or []),
                                "guards": sorted(getattr(w, "guard_categories_present", []) or []),
                            },
                            {
                                "order": 2,
                                "action": "persist_and_reset",
                                "entity_id": entity_id,
                                "lifecycle_transitions": [list(t) for t in transitions],
                            },
                            {
                                "order": 3,
                                "symbol_id": reader_sym.symbol_id,
                                "route": reader_sym.entrypoint_route,
                                "file": reader_sym.file,
                                "line": reader_sym.line_start,
                                "actor": _actor_for_auth(reader_auth),
                                "operations": list(getattr(r, "operations", []) or []),
                                "guards": sorted(getattr(r, "guard_categories_present", []) or []),
                            },
                        ],
                        differential_dimensions=[
                            "writer actor: unauthenticated vs subscriber vs administrator",
                            "ordering: expected lifecycle order vs replay/out-of-order",
                            "provenance: attacker-created state vs administrator-created state",
                            "reset: clean reset between every replay",
                        ],
                        priority=priority,
                    )
                )

    # Explicit indirect flows get a small bonus because they represent the strongest
    # cross-component trust boundary in the graph.
    flow_keys = {(str(f.get("state_entity_id")), str(f.get("producer_entrypoint")), str(f.get("consumer_reconciler"))) for f in cross_component_flows}
    for plan in plans:
        if (plan.entity_id, plan.steps[0].get("symbol_id", ""), plan.steps[-1].get("symbol_id", "")) in flow_keys:
            object.__setattr__(plan, "priority", plan.priority + 7.0)

    plans.sort(key=lambda p: (-p.priority, p.workflow_id))
    return [p.to_dict() for p in plans[: max(1, int(limit))]]
