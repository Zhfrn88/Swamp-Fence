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


_LOW_SIGNAL_HOUSEKEEPING_TOKENS = (
    "flush_rewrite_rules",
    "rewrite_rules",
    "clear_cache",
    "purge_cache",
    "delete_transient",
    "clean_transient",
    "cleanup_log",
    "cron_heartbeat",
    "maybe_disable_cache",
    "dismiss_notice",
    "hide_notice",
    "rating_notice",
)

_HIGH_SIGNAL_SECURITY_TOKENS = (
    "role",
    "cap",
    "perm",
    "auth",
    "login",
    "token",
    "secret",
    "key",
    "pass",
    "user",
    "admin",
    "option",
    "setting",
    "config",
    "plugin",
    "theme",
    "file",
    "upload",
    "import",
    "export",
    "backup",
    "restore",
    "template",
    "sql",
    "query",
    "webhook",
    "payment",
    "order",
    "member",
    "subscription",
    "form",
    "meta",
    "queue",
    "job",
    "acl",
    "policy",
    "callback",
    "dispatch",
)


def _is_low_signal_housekeeping(identifier: str, symbol_id: str = "") -> bool:
    blob = f"{identifier} {symbol_id}".lower()
    return any(tok in blob for tok in _LOW_SIGNAL_HOUSEKEEPING_TOKENS)


def _is_high_signal_entity(identifier: str, entity_id: str = "") -> bool:
    blob = f"{identifier} {entity_id}".lower()
    return any(tok in blob for tok in _HIGH_SIGNAL_SECURITY_TOKENS)


def _actor_rank(actor: str) -> int:
    return {
        "unauthenticated": 0,
        "subscriber": 1,
        "contributor": 2,
        "administrator": 3,
    }.get(actor, 4)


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

    flow_keys = {
        (str(f.get("state_entity_id")), str(f.get("producer_entrypoint")), str(f.get("consumer_reconciler")))
        for f in cross_component_flows
    }

    plans: list[WorkflowPlan] = []
    for entity_id, accesses in by_entity.items():
        entity = entities.get(entity_id)
        if entity is None:
            continue
        entity_ident = str(getattr(entity, "identifier", entity_id) or entity_id)
        writers = [a for a in accesses if any(op in {"INSERT", "UPDATE", "DELETE", "TRANSITION"} for op in (getattr(a, "operations", []) or []))]
        readers = [a for a in accesses if "READ" in (getattr(a, "operations", []) or [])]
        if not writers or not readers:
            continue

        # Sort by attacker reachability & security sensitivity BEFORE slicing so low-priv writers
        # and security-critical consumers are never dropped behind arbitrary dict order.
        def _writer_sort_key(a: Any) -> tuple[int, int, str]:
            sym = symbols.get(str(getattr(a, "root_symbol_id", "")))
            actor = _actor_for_auth(str(getattr(sym, "default_auth", "unknown"))) if sym else "administrator"
            guards = set(getattr(a, "guard_categories_present", []) or [])
            guarded_rank = 1 if (guards & {"role_or_capability", "tenant_or_owner_binding"}) else 0
            return (_actor_rank(actor), guarded_rank, str(getattr(a, "root_symbol_id", "")))

        def _reader_sort_key(a: Any) -> tuple[int, int, str]:
            sym = symbols.get(str(getattr(a, "root_symbol_id", "")))
            sid = str(getattr(a, "root_symbol_id", ""))
            housekeeping = 1 if _is_low_signal_housekeeping(entity_ident, sid) else 0
            reconciler = 0 if (sym and ("reconcile" in str(getattr(sym, "entrypoint_protocol", "")).lower() or getattr(sym, "kind", "") == "reconciler")) else 1
            return (housekeeping, reconciler, sid)

        writers = sorted(writers, key=_writer_sort_key)[:6]
        readers = sorted(readers, key=_reader_sort_key)[:6]

        for w in writers:
            writer_sym = symbols.get(str(getattr(w, "root_symbol_id", "")))
            if writer_sym is None:
                continue
            for r in readers:
                reader_sym = symbols.get(str(getattr(r, "root_symbol_id", "")))
                if reader_sym is None or reader_sym.symbol_id == writer_sym.symbol_id:
                    continue
                writer_actor = _actor_for_auth(str(getattr(writer_sym, "default_auth", "unknown")))
                writer_guards = set(getattr(w, "guard_categories_present", []) or [])
                reader_auth = str(getattr(reader_sym, "default_auth", "unknown"))
                transitions = list(getattr(w, "lifecycle_transitions", []) or []) + list(getattr(r, "lifecycle_transitions", []) or [])
                is_housekeeping = _is_low_signal_housekeeping(entity_ident, reader_sym.symbol_id)
                is_dynamic_key = "<dynamic" in entity_ident.lower() or "<dynamic" in entity_id.lower()

                priority = 72.0
                if writer_actor == "unauthenticated":
                    priority += 18.0
                elif writer_actor == "subscriber":
                    priority += 13.0
                elif writer_actor == "contributor":
                    priority += 7.0
                else:
                    # Strictly admin-only writers are much lower priority for Wordfence PR:N/PR:L hunting.
                    priority -= 14.0
                if not (writer_guards & {"role_or_capability", "tenant_or_owner_binding"}):
                    priority += 6.0
                if _is_high_signal_entity(entity_ident, entity_id):
                    priority += 9.0
                if is_dynamic_key:
                    priority += 8.0
                if "reconcile" in str(getattr(reader_sym, "entrypoint_protocol", "")).lower() or getattr(reader_sym, "kind", "") == "reconciler":
                    priority += 6.0
                if transitions:
                    priority += 5.0
                if (entity_id, writer_sym.symbol_id, reader_sym.symbol_id) in flow_keys:
                    priority += 7.0
                if is_housekeeping:
                    # Keep housekeeping workflows in the graph for completeness, but never let them
                    # hijack top-priority rounds ahead of real security state transitions.
                    priority -= 55.0

                plans.append(
                    WorkflowPlan(
                        workflow_id=f"WF-{entity_id}-{writer_sym.symbol_id}-{reader_sym.symbol_id}",
                        entity_id=entity_id,
                        hypothesis=(
                            f"State `{entity_ident}` can be written through `{writer_sym.symbol_id}` "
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
                                "guards": sorted(writer_guards),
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

    plans.sort(key=lambda p: (-p.priority, p.workflow_id))
    selected: list[dict[str, Any]] = []
    per_entity_count: dict[str, int] = {}
    max_per_entity = 4
    max_total = max(1, int(limit))
    for plan in plans:
        cnt = per_entity_count.get(plan.entity_id, 0)
        if cnt >= max_per_entity:
            continue
        per_entity_count[plan.entity_id] = cnt + 1
        selected.append(plan.to_dict())
        if len(selected) >= max_total:
            break
    return selected
