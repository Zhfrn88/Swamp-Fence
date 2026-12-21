"""Derive target-specific attack leads from a plugin's own program model.

The framework's older discovery path fed the AI a fixed vocabulary of vulnerability classes plus a fixed
list of ~30 sinks. That constructs the answer in advance: anything the vocabulary does not name cannot be
found. This module inverts the process - it reads the target's *own* structure (entrypoints, guards, sinks,
flags, hook graph, cron schedule, admin pages) and states, in the target's own terms, which trust
boundaries are asymmetric, which guards are present-but-ineffective, and which surfaces the static model
could not resolve at all. Those statements are the hypotheses the AI then falsifies or extends.

Everything here is deterministic, evidence-cited (`file:line`) and derived from the target; no bug-class
enumeration and no advisory knowledge is involved.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

# Attacker reachability ordering: lower is more reachable.
_AUTH_RANK: dict[str, int] = {
    "unauthenticated": 0,
    "contributor_or_public": 1,
    "authenticated": 2,
    "custom_permission_callback": 3,
    "unknown": 4,
}

# Per-lead impact weighting, used only to order the leads inside the prompt budget.
_KIND_WEIGHT: dict[str, float] = {
    "unmodeled_surface": 30.0,
    "unresolved_callback": 32.0,
    "dynamic_registration": 33.0,
    "cron_async_entrypoint": 34.0,
    "dynamic_dispatch": 38.0,
    "weak_admin_page_capability": 40.0,
    "filter_overridable_capability": 42.0,
    "ignored_guard_return": 44.0,
    "nonce_without_capability": 46.0,
    "is_admin_trap": 48.0,
    "unchecked_privileged_sink": 50.0,
    "arbitrary_option_key": 52.0,
    "post_prepare_sql_concat": 53.0,
    "js_contract_without_php_handler": 36.0,
}


@dataclass(frozen=True)
class AttackLead:
    """One derived, evidence-cited starting hypothesis about the target's trust model."""

    lead_id: str
    kind: str
    statement: str
    evidence: str
    reachable_by: str
    entrypoint_kind: str
    hook_or_route: str
    callback: str
    suggested_invariants: tuple[str, ...] = ()
    score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "lead_id": self.lead_id,
            "kind": self.kind,
            "statement": self.statement,
            "evidence": self.evidence,
            "reachable_by": self.reachable_by,
            "entrypoint_kind": self.entrypoint_kind,
            "hook_or_route": self.hook_or_route,
            "callback": self.callback,
            "suggested_invariants": list(self.suggested_invariants),
            "score": round(self.score, 2),
        }


@dataclass
class LeadFactory:
    """Builds `AttackLead`s from a raw `ast_slicer.php` inventory plus optional PKG state entities."""

    plugin_slug: str
    leads: list[AttackLead] = field(default_factory=list)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _evidence(entrypoint: dict[str, Any], symbol: dict[str, Any] | None = None) -> str:
        sym_file = (symbol or {}).get("file")
        sym_line = (symbol or {}).get("start_line")
        reg_file = entrypoint.get("registered_file")
        reg_line = entrypoint.get("registered_line")
        if sym_file:
            return f"{sym_file}:{sym_line or 0}"
        return f"{reg_file or '?'}:{reg_line or 0}"

    @staticmethod
    def _sinks_of_symbols(symbols: dict[str, dict[str, Any]], ids: Iterable[str]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for sid in ids:
            rec = symbols.get(sid)
            if isinstance(rec, dict):
                for snk in rec.get("sinks") or []:
                    out.append({**snk, "symbol": sid})
        return out

    def _add(
        self,
        *,
        entrypoint: dict[str, Any],
        symbol: dict[str, Any] | None,
        kind: str,
        statement: str,
        invariants: tuple[str, ...],
    ) -> None:
        auth = str(entrypoint.get("default_auth") or "unknown")
        score = _KIND_WEIGHT.get(kind, 35.0) + max(0, 4 - _AUTH_RANK.get(auth, 4)) * 6.0
        if str(entrypoint.get("reachability") or "") == "cron":
            score += 4.0
        self.leads.append(
            AttackLead(
                lead_id=f"LEAD-{len(self.leads) + 1:03d}",
                kind=kind,
                statement=statement,
                evidence=self._evidence(entrypoint, symbol),
                reachable_by=auth,
                entrypoint_kind=str(entrypoint.get("kind") or "unknown"),
                hook_or_route=str(entrypoint.get("hook_or_route") or ""),
                callback=str(entrypoint.get("callback") or "<unresolved>"),
                suggested_invariants=invariants,
                score=score,
            )
        )

    # ------------------------------------------------------------------ builder
    def build(
        self,
        ast_inventory: dict[str, Any],
        *,
        analyzer_slices: list[dict[str, Any]] | None = None,
        js_ajax_actions: Iterable[str] | None = None,
        max_per_kind: int = 12,
    ) -> list[AttackLead]:
        symbols: dict[str, dict[str, Any]] = ast_inventory.get("symbols") or {}
        entrypoints: list[dict[str, Any]] = ast_inventory.get("entrypoints") or []
        per_kind: dict[str, int] = {}

        def _budget(kind: str) -> bool:
            per_kind[kind] = per_kind.get(kind, 0) + 1
            return per_kind[kind] <= max_per_kind

        for ep in entrypoints:
            cb = ep.get("callback")
            sym = symbols.get(str(cb)) if cb else None
            kind = str(ep.get("kind") or "")
            auth = str(ep.get("default_auth") or "unknown")
            # Flags carry the target's own admissions about its guards.
            flags: set[str] = set()
            if isinstance(sym, dict):
                flags.update(str(f) for f in (sym.get("flags") or []))
            guards = (sym or {}).get("guards") or []
            enforced_caps = [
                str(g.get("capability") or "")
                for g in guards
                if isinstance(g, dict) and g.get("kind") == "capability" and g.get("enforced", True)
            ]
            has_enforced_nonce = any(
                isinstance(g, dict) and g.get("kind") == "nonce" and g.get("enforced", True) for g in guards
            )

            if ep.get("resolution") == "unresolved_callback" and _budget("unresolved_callback"):
                self._add(
                    entrypoint=ep,
                    symbol=None,
                    kind="unresolved_callback",
                    statement=(
                        f"`{ep.get('hook_or_route')}` is {auth}-reachable but its callback cannot be resolved "
                        "statically (filter-injected, variable, or runtime-built): the guard and sink model for "
                        "this entrypoint is unknown, so it must be read by hand."
                    ),
                    invariants=("unauthorized_state_mutation", "authorization_bypass"),
                )

            if ep.get("resolution") in ("dynamic_route_table", "dynamic_block_config") and _budget("dynamic_registration"):
                self._add(
                    entrypoint=ep,
                    symbol=None,
                    kind="dynamic_registration",
                    statement=(
                        f"Route/block registration `{ep.get('hook_or_route')}` is built dynamically, so every "
                        "method/permission_callback in the table is invisible to static analysis."
                    ),
                    invariants=("authorization_bypass",),
                )

            if kind == "cron_hook" and _budget("cron_async_entrypoint"):
                self._add(
                    entrypoint=ep,
                    symbol=sym,
                    kind="cron_async_entrypoint",
                    statement=(
                        f"`{ep.get('hook_or_route')}` runs async via WP-Cron/Action Scheduler "
                        f"({ep.get('scheduled_by') or 'scheduler'}) and executes with no authenticated user; "
                        "anything it trusts from state, request-agnostic options, or a previous low-privilege "
                        "write is attacker-controlled."
                    ),
                    invariants=("unauthorized_state_mutation", "authorization_bypass", "open_redirect_or_ssrf"),
                )

            if kind == "admin_page" and _budget("weak_admin_page_capability"):
                cap = str(ep.get("permission_callback") or "")
                if cap in ("read", "exist", "level_0", "<dynamic>", "?"):
                    self._add(
                        entrypoint=ep,
                        symbol=sym,
                        kind="weak_admin_page_capability",
                        statement=(
                            f"Admin page `{ep.get('hook_or_route')}` is registered with the non-privileged "
                            f"capability `{cap or '?'}`, so any Subscriber reaches its handler; check whether the "
                            "handler itself re-checks a stronger capability before acting."
                        ),
                        invariants=("authorization_bypass", "unauthorized_state_mutation"),
                    )

            if "IS_ADMIN_TRAP" in flags and _budget("is_admin_trap"):
                self._add(
                    entrypoint=ep,
                    symbol=sym,
                    kind="is_admin_trap",
                    statement=(
                        "`is_admin()` is used as the authorization guard; it is true on admin-ajax.php / "
                        "admin-post.php for Subscribers and often for unauthenticated requests, so it proves nothing."
                    ),
                    invariants=("authorization_bypass", "unauthorized_state_mutation"),
                )

            if "NONCE_WITHOUT_CAPABILITY" in flags and _budget("nonce_without_capability"):
                self._add(
                    entrypoint=ep,
                    symbol=sym,
                    kind="nonce_without_capability",
                    statement=(
                        "A nonce is enforced but no capability check exists: the boundary reduces to nonce "
                        "secrecy, so any page that renders this nonce to a Subscriber (or to the front end) "
                        "converts into a full privilege-escalation primitive."
                    ),
                    invariants=("unauthorized_state_mutation", "authorization_bypass"),
                )

            if flags & {"IGNORED_NONCE_RETURN", "IGNORED_CAPABILITY_RETURN", "AJAX_REFERER_DIE_DISABLED_IGNORED"} and _budget("ignored_guard_return"):
                ignored = sorted(flags & {"IGNORED_NONCE_RETURN", "IGNORED_CAPABILITY_RETURN", "AJAX_REFERER_DIE_DISABLED_IGNORED"})
                self._add(
                    entrypoint=ep,
                    symbol=sym,
                    kind="ignored_guard_return",
                    statement=(
                        f"Guard return value is discarded ({', '.join(ignored)}): the check runs but cannot "
                        "block execution, so the protected action is reachable regardless of its result."
                    ),
                    invariants=("authorization_bypass", "csrf_state_mutation", "unauthorized_state_mutation"),
                )

            if "FILTER_OVERRIDABLE_CAP" in flags and _budget("filter_overridable_capability"):
                self._add(
                    entrypoint=ep,
                    symbol=sym,
                    kind="filter_overridable_capability",
                    statement=(
                        "The required capability is read through `apply_filters(...)`; any plugin (or "
                        "lower-privileged feature) that registers that filter can lower the bar or replace the "
                        "capability string with one the attacker holds."
                    ),
                    invariants=("authorization_bypass",),
                )

            if "ARBITRARY_OPTION_KEY" in flags and _budget("arbitrary_option_key"):
                self._add(
                    entrypoint=ep,
                    symbol=sym,
                    kind="arbitrary_option_key",
                    statement=(
                        "The option name written here is attacker-influenced (`dynamic_key`): the write is not "
                        "scoped to a plugin-owned key, so critical WordPress options are reachable."
                    ),
                    invariants=("unauthorized_state_mutation", "csrf_state_mutation"),
                )

            if flags & {"POST_PREPARE_SQL_CONCAT", "RAW_WPDB_QUERY"} and _budget("post_prepare_sql_concat"):
                self._add(
                    entrypoint=ep,
                    symbol=sym,
                    kind="post_prepare_sql_concat",
                    statement=(
                        "SQL is assembled after a `$wpdb->prepare()`/raw query boundary "
                        f"({', '.join(sorted(flags & {'POST_PREPARE_SQL_CONCAT', 'RAW_WPDB_QUERY'}))}), so at "
                        "least one fragment is not parameterised."
                    ),
                    invariants=("sql_structure_anomaly",),
                )

            if "DYNAMIC_METHOD_DISPATCH" in flags and _budget("dynamic_dispatch"):
                self._add(
                    entrypoint=ep,
                    symbol=sym,
                    kind="dynamic_dispatch",
                    statement=(
                        "The handler dispatches on a runtime method/function name, so the reachable sink set "
                        "cannot be derived statically - trace which names an attacker can supply."
                    ),
                    invariants=("authorization_bypass", "unauthorized_state_mutation"),
                )

        # Surfaces the sink vocabulary could not model but which read attacker input.
        analyzed = analyzer_slices or []
        for sl in analyzed:
            if str(sl.get("track")) != "surface_lead":
                continue
            ep = sl.get("entrypoint") or {}
            if not _budget("unmodeled_surface"):
                break
            src_desc = ", ".join(
                sorted({f"{s.get('source')}[{s.get('param')}]" for s in (sl.get("reachable_sources") or []) if isinstance(s, dict)})
            )
            self._add(
                entrypoint=ep,
                symbol=None,
                kind="unmodeled_surface",
                statement=(
                    f"Reads attacker input ({src_desc or 'unparsed source'}) but reaches no sink in our static "
                    "vocabulary: either the sink is unmodelled (custom table/API, adapter, dynamic call) or the "
                    "flow is indirect. This is exactly where novel bug classes hide - read the handler in full."
                ),
                invariants=("unauthorized_state_mutation", "authorization_bypass", "arbitrary_file_operation"),
            )

        # JS callers naming an ajax action with no matching PHP registration (contract mismatch).
        def _ajax_action_name(ep: dict[str, Any]) -> str:
            hook = str(ep.get("action_name") or ep.get("hook_or_route") or "")
            for prefix in ("wp_ajax_nopriv_", "wp_ajax_", "wc_ajax_", "admin_post_nopriv_", "admin_post_"):
                if hook.startswith(prefix):
                    return hook[len(prefix):]
            return hook

        registered = {
            _ajax_action_name(ep)
            for ep in entrypoints
            if str(ep.get("kind") or "").startswith(("wp_ajax", "wc_ajax"))
        }
        for action in js_ajax_actions or ():
            clean = str(action).strip()
            if not clean or clean in registered:
                continue
            if not _budget("js_contract_without_php_handler"):
                break
            self._add(
                entrypoint={"kind": "js_contract", "hook_or_route": f"action={clean}", "default_auth": "unknown"},
                symbol=None,
                kind="js_contract_without_php_handler",
                statement=(
                    f"Front-end JS posts `action={clean}` but no PHP handler was registered under that name in "
                    "this plugin: the handler may live in an add-on/companion plugin or be built dynamically, and "
                    "its authorization model is unaudited."
                ),
                invariants=("authorization_bypass",),
            )

        self.leads.sort(key=lambda ld: (-ld.score, ld.hook_or_route, ld.kind))
        # Re-number after sorting so lead IDs are stable and ordered.
        self.leads = [
            AttackLead(
                lead_id=f"LEAD-{i:03d}",
                kind=ld.kind,
                statement=ld.statement,
                evidence=ld.evidence,
                reachable_by=ld.reachable_by,
                entrypoint_kind=ld.entrypoint_kind,
                hook_or_route=ld.hook_or_route,
                callback=ld.callback,
                suggested_invariants=ld.suggested_invariants,
                score=ld.score,
            )
            for i, ld in enumerate(self.leads, start=1)
        ]
        return self.leads


def derive_attack_leads(
    ast_inventory: dict[str, Any],
    *,
    plugin_slug: str = "target",
    analyzer_slices: list[dict[str, Any]] | None = None,
    js_ajax_actions: Iterable[str] | None = None,
    limit: int = 60,
) -> list[dict[str, Any]]:
    """Convenience entry point returning serialized leads for prompts, atlases, and CLI output."""
    factory = LeadFactory(plugin_slug=plugin_slug)
    factory.build(
        ast_inventory,
        analyzer_slices=analyzer_slices,
        js_ajax_actions=js_ajax_actions,
    )
    return [ld.to_dict() for ld in factory.leads[:limit]]
