"""Relevance-driven, token-budget-bounded PKG context retriever (replaces rigid fixed line caps)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..novelty.blind_guard import BlindLeakageGuard
from .graph_store import PKGGraphStore


def _estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4)


@dataclass(frozen=True)
class AdaptiveContextBundle:
    """Blind-verified, relevance-ranked multi-symbol code context bounded by token budget."""

    focal_symbols: list[str]
    entity_id: str | None
    token_budget: int
    estimated_tokens_used: int
    included_blocks: list[dict[str, Any]]
    deferred_neighbors: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "focal_symbols": list(self.focal_symbols),
            "entity_id": self.entity_id,
            "token_budget": self.token_budget,
            "estimated_tokens_used": self.estimated_tokens_used,
            "included_blocks": [dict(b) for b in self.included_blocks],
            "deferred_neighbors": list(self.deferred_neighbors),
        }


class AdaptiveContextRetriever:
    """Expands callers, callees, middlewares, peer mutators, and reconcilers dynamically under a token budget."""

    def __init__(self, store: PKGGraphStore, *, blind_mode: bool = True) -> None:
        self.store = store
        self.blind_mode = blind_mode

    def retrieve_context(
        self,
        *,
        focal_symbols: list[str],
        entity_id: str | None = None,
        token_budget: int = 6_000,
    ) -> AdaptiveContextBundle:
        candidates: list[tuple[float, str, str]] = []  # (-score, role, symbol_id)
        seen_queued: set[str] = set()

        def _enqueue(sym_id: str, score: float, role: str) -> None:
            if sym_id and sym_id not in seen_queued:
                seen_queued.add(sym_id)
                candidates.append((-score, role, sym_id))

        for fs in focal_symbols:
            _enqueue(fs, 100.0, "focal_symbol")
            for mw in self.store.get_dominating_middlewares(fs):
                _enqueue(mw.symbol_id, 96.0, "dominating_middleware")

        if entity_id:
            accesses = self.store.get_effective_accesses(entity_id)
            for acc in accesses:
                if acc.root_symbol_id in focal_symbols:
                    for hop in acc.shortest_call_chain:
                        _enqueue(hop, 90.0, "entity_call_chain")
                else:
                    # Include peer mutators/readers so agent can contrast peer guards directly!
                    _enqueue(acc.root_symbol_id, 76.0, "peer_entity_handler")

            for flow in self.store.get_cross_component_flows():
                if flow["state_entity_id"] == entity_id:
                    _enqueue(flow["consumer_reconciler"], 85.0, "cross_component_reconciler_consumer")

        for fs in focal_symbols:
            for callee in self.store.get_callees(fs):
                _enqueue(callee, 80.0, "direct_callee")
            for caller in self.store.get_callers(fs):
                _enqueue(caller, 68.0, "upstream_caller")

        candidates.sort(key=lambda item: (item[0], item[2]))

        included: list[dict[str, Any]] = []
        deferred: list[str] = []
        tokens_used = 0

        for neg_score, role, sym_id in candidates:
            sym = self.store.get_symbol(sym_id)
            if sym is None or not sym.code.strip():
                continue
            sym_tokens = _estimate_tokens(sym.code) + 25

            # Always include primary focal symbol even if large; respect budget strictly for expansions
            if included and (tokens_used + sym_tokens) > token_budget:
                deferred.append(sym_id)
                continue

            included.append(
                {
                    "symbol_id": sym.symbol_id,
                    "relevance_role": role,
                    "relevance_score": round(-neg_score, 1),
                    "component_id": sym.component_id,
                    "file": sym.file,
                    "line_start": sym.line_start,
                    "line_end": sym.line_end,
                    "guards": [g.to_dict() for g in sym.guards],
                    "state_accesses": [a.to_dict() for a in sym.state_accesses],
                    "code": sym.code,
                }
            )
            tokens_used += sym_tokens

        bundle = AdaptiveContextBundle(
            focal_symbols=list(focal_symbols),
            entity_id=entity_id,
            token_budget=token_budget,
            estimated_tokens_used=tokens_used,
            included_blocks=included,
            deferred_neighbors=deferred,
        )

        if self.blind_mode:
            BlindLeakageGuard.assert_blind_payload(bundle.to_dict(), allowed_tools=[])

        return bundle
