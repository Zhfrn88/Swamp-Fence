"""Target-derived novelty missions for deep research.

This module does not declare a vulnerability. It turns the program knowledge graph into
falsifiable research missions that ordinary pattern scanners usually miss: state-machine
confusion, trust relays, peer asymmetry, and unresolved boundary contracts. Every mission
has source-backed evidence and a concrete differential check for the investigator.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable


@dataclass(frozen=True)
class NoveltyMission:
    mission_id: str
    axis: str
    hypothesis: str
    evidence: list[dict[str, Any]]
    checks: list[str]
    suggested_actors: list[str]
    priority: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "mission_id": self.mission_id,
            "axis": self.axis,
            "hypothesis": self.hypothesis,
            "evidence": list(self.evidence),
            "checks": list(self.checks),
            "suggested_actors": list(self.suggested_actors),
            "priority": round(self.priority, 2),
        }


_LOW_SIGNAL_RELAY_TOKENS = (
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
)


def _is_low_signal_relay(entity_id: str, consumer_symbol_id: str) -> bool:
    blob = f"{entity_id} {consumer_symbol_id}".lower()
    return any(tok in blob for tok in _LOW_SIGNAL_RELAY_TOKENS)


def _citation(symbol: Any) -> dict[str, Any]:
    return {
        "symbol_id": str(getattr(symbol, "symbol_id", "")),
        "file": str(getattr(symbol, "file", "")),
        "line": int(getattr(symbol, "line_start", 0) or 0),
        "route": str(getattr(symbol, "entrypoint_route", "")),
    }


def derive_novelty_missions(
    pkg_doc: Any,
    invariants: Iterable[Any],
    *,
    ast_inventory: dict[str, Any] | None = None,
    attack_leads: Iterable[dict[str, Any]] = (),
    cross_component_flows: Iterable[dict[str, Any]] = (),
    multi_hop_chains: Iterable[dict[str, Any]] = (),
    limit: int = 36,
) -> list[dict[str, Any]]:
    """Build balanced, evidence-cited missions with per-axis quotas so no single axis starves the others."""
    missions: list[NoveltyMission] = []
    symbols = getattr(pkg_doc, "symbols", {}) or {}
    entities = getattr(pkg_doc, "state_entities", {}) or {}

    # 0. Multi-hop unguarded exploit chains (1-to-4 hops across calls, hooks, & persisted state).
    # Highest priority because these are the exact cross-file bugs plain single-pass AI misses.
    for chain in multi_hop_chains or ():
        if not isinstance(chain, dict):
            continue
        cid = str(chain.get("chain_id") or "")
        if not cid:
            continue
        hops = list(chain.get("hops") or [])
        hop_summary = " -> ".join(f"{h.get('symbol_id')} [{h.get('edge_kind')}]" for h in hops)
        missions.append(
            NoveltyMission(
                mission_id=f"NM-{cid}",
                axis="multi_hop_chain",
                hypothesis=(
                    f"Unguarded {chain.get('hop_count', len(hops))}-hop chain from `{chain.get('entry_auth')}` "
                    f"`{chain.get('entry_symbol')}` ({chain.get('entry_route')}) to `{chain.get('sink_class')}` "
                    f"`{chain.get('sink_function')}` at `{chain.get('sink_file')}:{chain.get('sink_line')}` "
                    f"via: {hop_summary}."
                ),
                evidence=[
                    {"chain_id": cid, "shared_entities": chain.get("shared_entities") or [], "weakness_flags": chain.get("weakness_flags") or []},
                    *[{"symbol_id": h.get("symbol_id"), "file": h.get("file"), "line": h.get("line"), "edge_kind": h.get("edge_kind")} for h in hops[:4]],
                ],
                checks=[
                    "Verify every hop's guard condition in full (including constructors, parent callers, and filters).",
                    "Design a benign Docker lab probe hitting the entry route (with setup_requests if STATE_RELAY).",
                    "Include explicit non-vacuous assertions and a counterfactual control before promoting.",
                ],
                suggested_actors=[str(chain.get("entry_auth") or "unauthenticated"), "subscriber"],
                priority=min(120.0, float(chain.get("priority") or 98.0)),
            )
        )

    # 1. State-machine confusion. A low-privilege writer and a lifecycle transition are
    # more interesting than a single sink because the privileged consumer may trust the
    # persisted state created by the writer.
    for entity in entities.values():
        lifecycle = list(getattr(entity, "lifecycle_states", []) or [])
        writers = [symbols.get(sid) for sid in (getattr(entity, "writers", []) or [])]
        writers = [s for s in writers if s is not None]
        if len(lifecycle) >= 2 and writers:
            evidence = [_citation(s) for s in writers[:3]]
            evidence.append({"entity_id": entity.entity_id, "identifier": entity.identifier, "lifecycle_states": lifecycle})
            missions.append(
                NoveltyMission(
                    mission_id=f"NM-STATE-{entity.entity_id}",
                    axis="state_machine_confusion",
                    hypothesis=(
                        f"The lifecycle of `{entity.identifier}` may accept an out-of-order or replayed transition "
                        "from a lower-privilege writer, causing a later trusted consumer to treat attacker-created state as valid."
                    ),
                    evidence=evidence,
                    checks=[
                        "Trace every transition guard and compare the accepted predecessor state.",
                        "Probe the same transition twice and with an out-of-order state marker.",
                        "Compare subscriber and administrator setup paths with a clean-reset control.",
                    ],
                    suggested_actors=["subscriber", "contributor"],
                    priority=96.0 if len(lifecycle) >= 3 else 88.0,
                )
            )

    # 2. Cross-component trust relays. These are the multi-step bugs a normal agent tends
    # to miss because the write and privileged effect live in different callbacks.
    for idx, flow in enumerate(cross_component_flows or []):
        producer = symbols.get(str(flow.get("producer_entrypoint") or ""))
        consumer = symbols.get(str(flow.get("consumer_reconciler") or ""))
        if producer is None or consumer is None:
            continue
        guards = set(flow.get("producer_guard_categories") or [])
        if guards & {"role_or_capability", "tenant_or_owner_binding"}:
            continue
        state_entity_id = str(flow.get("state_entity_id") or "")
        prod_auth = str(getattr(producer, "default_auth", "unknown") or "unknown").lower()
        relay_priority = 96.0
        if "unauth" in prod_auth or "public" in prod_auth:
            relay_priority += 4.0
        elif "subscriber" in prod_auth or "customer" in prod_auth:
            relay_priority += 2.0
        elif "admin" in prod_auth:
            relay_priority -= 15.0
        if _is_low_signal_relay(state_entity_id, consumer.symbol_id):
            relay_priority -= 50.0
        missions.append(
            NoveltyMission(
                mission_id=f"NM-RELAY-{idx + 1:03d}",
                axis="cross_component_trust_relay",
                hypothesis=(
                    f"`{producer.symbol_id}` writes state later consumed by privileged `{consumer.symbol_id}` "
                    "without a strong producer authorization or ownership binding."
                ),
                evidence=[_citation(producer), _citation(consumer), {"state_entity_id": state_entity_id}],
                checks=[
                    "Plant only benign state through the public/low-privilege writer.",
                    "Trigger or wait for the consumer and capture the exact privileged side effect.",
                    "Run a counterfactual with administrator-created state and compare provenance.",
                ],
                suggested_actors=["unauthenticated", "subscriber", "contributor"],
                priority=relay_priority,
            )
        )

    # 3. Peer asymmetry turns a statistical invariant into a novel route comparison.
    for inv in invariants:
        deviating = list(getattr(inv, "deviating_symbols", []) or [])
        if not deviating:
            continue
        citations = [dict(d) for d in deviating[:4] if isinstance(d, dict)]
        missions.append(
            NoveltyMission(
                mission_id=f"NM-PEER-{getattr(inv, 'invariant_id', 'unknown')}",
                axis="peer_guard_asymmetry",
                hypothesis=(
                    f"One entrypoint deviates from the target's own guard convention for `{getattr(inv, 'protected_entity_id', '')}`; "
                    "the difference may be an authorization or ownership bypass rather than an intentional exception."
                ),
                evidence=citations,
                checks=[
                    "Read the deviating handler and at least two supporting peers in full.",
                    "Use the same benign input across the peer route and the deviating route.",
                    "Record whether the response, telemetry, or state transition differs materially.",
                ],
                suggested_actors=["unauthenticated", "subscriber", "contributor"],
                priority=92.0,
            )
        )

    # 4. Dynamic and unmodelled boundaries deliberately force human-like exploration.
    for lead in attack_leads:
        kind = str(lead.get("kind") or "")
        if kind not in {"dynamic_dispatch", "unresolved_callback", "dynamic_registration", "unmodeled_surface"}:
            continue
        missions.append(
            NoveltyMission(
                mission_id=f"NM-DYNAMIC-{lead.get('lead_id', len(missions) + 1)}",
                axis="dynamic_boundary_reconstruction",
                hypothesis=str(lead.get("statement") or "Reconstruct the unresolved runtime boundary and its deepest sink."),
                evidence=[{"lead_id": lead.get("lead_id"), "evidence": lead.get("evidence"), "callback": lead.get("callback")}],
                checks=[
                    "Identify the attacker-controlled selector or registration input.",
                    "Enumerate at least two reachable callbacks or methods.",
                    "Test the deepest benign state/file/authorization effect and a blocked control.",
                ],
                suggested_actors=["unauthenticated", "subscriber"],
                priority=90.0,
            )
        )

    # Per-axis balanced selection so no single axis (e.g. peer_guard_asymmetry) can evict
    # multi-hop chains, cross-component relays, state-machine confusion, or dynamic boundaries.
    by_axis: dict[str, list[NoveltyMission]] = {}
    for m in missions:
        by_axis.setdefault(m.axis, []).append(m)
    for bucket in by_axis.values():
        bucket.sort(key=lambda m: (-m.priority, m.mission_id))

    axis_order = (
        "multi_hop_chain",
        "cross_component_trust_relay",
        "state_machine_confusion",
        "dynamic_boundary_reconstruction",
        "peer_guard_asymmetry",
    )
    axis_quotas = {
        "multi_hop_chain": 12,
        "cross_component_trust_relay": 8,
        "state_machine_confusion": 6,
        "dynamic_boundary_reconstruction": 6,
        "peer_guard_asymmetry": 8,
    }
    cap = max(1, int(limit))
    selected: list[NoveltyMission] = []
    used_ids: set[str] = set()

    for ax in axis_order:
        quota = axis_quotas.get(ax, 4)
        for m in (by_axis.get(ax) or ())[:quota]:
            if len(selected) >= cap:
                break
            if m.mission_id not in used_ids:
                selected.append(m)
                used_ids.add(m.mission_id)

    # Backfill remaining capacity with highest-priority unselected missions across all axes.
    if len(selected) < cap:
        rest = sorted(
            (m for m in missions if m.mission_id not in used_ids),
            key=lambda m: (-m.priority, m.mission_id),
        )
        for m in rest:
            if len(selected) >= cap:
                break
            selected.append(m)
            used_ids.add(m.mission_id)

    selected.sort(key=lambda m: (-m.priority, m.mission_id))
    return [m.to_dict() for m in selected]
