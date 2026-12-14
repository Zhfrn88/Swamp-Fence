"""Inter-procedural WordPress call-graph analyzer, conservative safe-endpoint filter, and slice scorer."""

from __future__ import annotations

import hashlib
from collections import deque
from typing import Any

from ..intake.patch_diff import PatchDiffReport
from ..intake.wordfence import KnownAdvisory
from .models import CompactSlice, SliceReport

# Priority rank of vulnerability tracks (higher = more severe impact ceiling in Wordfence Bug Bounty)
_TRACK_BASE_IMPACT: dict[str, float] = {
    "code_exec": 52.0,
    "deserialization": 50.0,
    "auth_priv_esc": 48.0,
    "sqli": 47.0,
    "file_ops": 45.0,
    "data_exposure": 43.0,
    "idor_post_mutation": 32.0,
    "xss_echo": 28.0,
    "xss_csrf": 26.0,
}

_WEAK_SUBSCRIBER_CAPS = frozenset({"read", "exist", "level_0"})


class StaticSliceAnalyzer:
    """Transforms raw `ast_slicer.php` JSON into scored, minimal-token CompactSlices."""

    def __init__(
        self,
        *,
        max_call_depth: int = 8,
        max_lines_per_slice: int = 360,
    ) -> None:
        self.max_call_depth = max_call_depth
        self.max_lines_per_slice = max_lines_per_slice

    def _collect_subgraph(
        self,
        root_sym: str,
        symbols: dict[str, dict[str, Any]],
        *,
        max_depth: int | None = None,
    ) -> tuple[list[str], dict[str, str | None]]:
        """Cycle-safe BFS returning (visited_order, parent_pointer_map) for shortest-path reconstruction."""
        limit = self.max_call_depth if max_depth is None else max_depth
        if root_sym not in symbols:
            return [], {}

        visited: list[str] = [root_sym]
        parent: dict[str, str | None] = {root_sym: None}
        queue: deque[tuple[str, int]] = deque([(root_sym, 0)])

        while queue:
            curr, depth = queue.popleft()
            if depth >= limit:
                continue
            rec = symbols.get(curr)
            if not isinstance(rec, dict):
                continue
            for callee in rec.get("calls") or []:
                if not isinstance(callee, str) or callee not in symbols:
                    continue
                if callee not in parent:
                    parent[callee] = curr
                    visited.append(callee)
                    queue.append((callee, depth + 1))

        return visited, parent

    @staticmethod
    def _reconstruct_chain(target: str, parent: dict[str, str | None]) -> list[str]:
        path: list[str] = []
        cursor: str | None = target
        seen: set[str] = set()
        while cursor is not None and cursor not in seen:
            seen.add(cursor)
            path.append(cursor)
            cursor = parent.get(cursor)
        path.reverse()
        return path

    @staticmethod
    def _summarize_guards(
        guard_syms: list[str],
        symbols: dict[str, dict[str, Any]],
        *,
        rest_permission_cb: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        has_strong_cap = False
        has_any_enforced_cap = False
        has_dynamic_cap = False
        caps_seen: list[str] = []
        has_enforced_nonce = False
        uses_is_admin = False
        uses_login_only = False
        flags: list[str] = []

        if rest_permission_cb in ("__return_true", "<missing_permission_callback>"):
            flags.append("REST_PERMISSION_RETURN_TRUE")
        elif rest_permission_cb == "is_user_logged_in":
            uses_login_only = True
            flags.append("REST_PERMISSION_LOGIN_ONLY")

        for sym_id in guard_syms:
            rec = symbols.get(sym_id)
            if not isinstance(rec, dict):
                continue
            for flg in rec.get("flags") or []:
                if flg not in flags:
                    flags.append(str(flg))

            for g in rec.get("guards") or []:
                gkind = g.get("kind")
                enforced = bool(g.get("enforced", True))
                if gkind == "capability":
                    cap_name = str(g.get("capability") or "<dynamic>")
                    if cap_name not in caps_seen:
                        caps_seen.append(cap_name)
                    if enforced:
                        if cap_name == "<dynamic>":
                            has_dynamic_cap = True
                        elif cap_name in _WEAK_SUBSCRIBER_CAPS:
                            flags.append(f"WEAK_CAPABILITY:{cap_name}")
                        else:
                            has_any_enforced_cap = True
                            if g.get("is_strong"):
                                has_strong_cap = True
                elif gkind == "nonce":
                    if enforced:
                        has_enforced_nonce = True
                elif gkind == "weak_context_check" and g.get("function") == "is_admin":
                    uses_is_admin = True
                elif gkind == "login_only":
                    uses_login_only = True

        if uses_is_admin and not has_any_enforced_cap:
            flags.append("IS_ADMIN_TRAP")
        if has_enforced_nonce and not has_any_enforced_cap:
            flags.append("NONCE_WITHOUT_CAPABILITY")
        if has_dynamic_cap and not has_strong_cap:
            flags.append("DYNAMIC_CAPABILITY_CHECK")

        summary = {
            "has_strong_capability": has_strong_cap,
            "has_any_enforced_capability": has_any_enforced_cap,
            "has_dynamic_capability": has_dynamic_cap,
            "capabilities_seen": caps_seen,
            "has_enforced_nonce": has_enforced_nonce,
            "uses_is_admin_only": uses_is_admin and not has_any_enforced_cap,
            "uses_login_only": uses_login_only and not has_any_enforced_cap,
        }
        return summary, flags

    @staticmethod
    def _select_primary_track(sinks: list[dict[str, Any]], guard_summary: dict[str, Any], ep_kind: str) -> str:
        best_track = "xss_csrf"
        best_weight = -1.0
        for s in sinks:
            trk = str(s.get("track") or "xss_csrf")
            # Discount prepared SQL sinks unless unparameterized SQL also exists
            if trk == "sqli" and s.get("is_prepared") is True:
                continue
            w = _TRACK_BASE_IMPACT.get(trk, 20.0)
            if w > best_weight:
                best_weight = w
                best_track = trk

        # If all reachable sinks are state mutations with strong capability check but missing nonce -> CSRF track
        if (
            best_track in ("auth_priv_esc", "idor_post_mutation")
            and guard_summary["has_strong_capability"]
            and not guard_summary["has_enforced_nonce"]
            and ep_kind in ("wp_ajax", "admin_post", "wp_lifecycle_admin")
        ):
            return "xss_csrf"

        return best_track

    @staticmethod
    def _score_candidate(
        *,
        ep: dict[str, Any],
        track: str,
        sinks: list[dict[str, Any]],
        sources: list[dict[str, Any]],
        guard_summary: dict[str, Any],
        risk_flags: list[str],
        has_patch_boost: bool,
    ) -> tuple[float, str]:
        score = _TRACK_BASE_IMPACT.get(track, 25.0)

        auth = str(ep.get("default_auth") or "authenticated")
        ep_kind = str(ep.get("kind") or "")

        if auth == "unauthenticated" or ep_kind in ("wp_ajax_nopriv", "admin_post_nopriv", "direct_php_file"):
            score += 30.0
        elif auth in ("authenticated", "contributor_or_public") and not guard_summary["has_strong_capability"]:
            score += 20.0

        if not guard_summary["has_any_enforced_capability"] and not guard_summary["has_dynamic_capability"]:
            score += 10.0
        if "IS_ADMIN_TRAP" in risk_flags:
            score += 8.0
        if "NONCE_WITHOUT_CAPABILITY" in risk_flags:
            score += 7.0
        if any(f in risk_flags for f in ("IGNORED_NONCE_RETURN", "IGNORED_CAPABILITY_RETURN", "AJAX_REFERER_DIE_DISABLED_IGNORED")):
            score += 10.0
        if "POST_PREPARE_SQL_CONCAT" in risk_flags or "RAW_WPDB_QUERY" in risk_flags:
            score += 9.0
        if "ARBITRARY_OPTION_KEY" in risk_flags:
            score += 10.0
        if any(bool(s.get("direct_input")) for s in sinks):
            score += 6.0
        if sources:
            score += 4.0
        if has_patch_boost:
            score += 10.0

        # If strong capability is already enforced and this is only missing nonce (CSRF) or post-auth check
        if guard_summary["has_strong_capability"] and track == "xss_csrf":
            score = min(score, 66.0)

        clamped = max(5.0, min(100.0, score))
        if clamped >= 85.0:
            tier = "CRITICAL"
        elif clamped >= 68.0:
            tier = "HIGH"
        else:
            tier = "MEDIUM"
        return clamped, tier

    def _build_code_blocks(
        self,
        *,
        ordered_symbols: list[tuple[str, str]],
        all_subgraph_symbols: list[str],
        symbols: dict[str, dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], int, list[str]]:
        blocks: list[dict[str, Any]] = []
        included_ids: set[str] = set()
        total_lines = 0

        for sym_id, role in ordered_symbols:
            if sym_id in included_ids or sym_id not in symbols:
                continue
            rec = symbols[sym_id]
            code_str = str(rec.get("code") or "")
            lines = code_str.splitlines()
            if not lines:
                continue

            remaining = self.max_lines_per_slice - total_lines
            if remaining <= 6 and blocks:
                break
            if len(lines) > remaining and blocks:
                trimmed = lines[: max(8, remaining)] + [
                    f" ... | [slice budget cap reached; expand_symbol('{sym_id}') available]"
                ]
                code_str = "\n".join(trimmed)
                line_cnt = len(trimmed)
            else:
                line_cnt = len(lines)

            blocks.append(
                {
                    "symbol": sym_id,
                    "role": role,
                    "file": rec.get("file"),
                    "start_line": rec.get("start_line"),
                    "end_line": rec.get("end_line"),
                    "code": code_str,
                }
            )
            included_ids.add(sym_id)
            total_lines += line_cnt

        omitted = [s for s in all_subgraph_symbols if s not in included_ids]
        return blocks, total_lines, omitted

    def analyze_inventory(
        self,
        ast_inventory: dict[str, Any],
        *,
        plugin_slug: str,
        patch_diff: PatchDiffReport | None = None,
        known_advisories: list[KnownAdvisory] | None = None,
    ) -> SliceReport:
        """Build scored CompactSlices and prune deterministically safe/sinkless entrypoints."""
        symbols: dict[str, dict[str, Any]] = ast_inventory.get("symbols") or {}
        raw_entrypoints: list[dict[str, Any]] = ast_inventory.get("entrypoints") or []

        # Deduplicate entrypoints
        seen_ep_keys: set[tuple[str, str, str, str]] = set()
        entrypoints: list[dict[str, Any]] = []
        for ep in raw_entrypoints:
            key = (
                str(ep.get("kind") or ""),
                str(ep.get("hook_or_route") or ""),
                str(ep.get("callback") or ""),
                str(ep.get("permission_callback") or ""),
            )
            if key not in seen_ep_keys:
                seen_ep_keys.add(key)
                entrypoints.append(ep)

        advisory_summaries = [
            {
                "cve": a.cve,
                "title": a.title,
                "cvss_score": a.cvss_score,
                "cwe_id": a.cwe_id,
            }
            for a in (known_advisories or [])[:10]
        ]

        pruned_records: list[dict[str, Any]] = []
        safe_pruned = 0
        no_sink_pruned = 0
        raw_candidates: list[dict[str, Any]] = []

        for ep in entrypoints:
            ep_kind = str(ep.get("kind") or "")
            cb_sym = str(ep.get("callback") or "")
            perm_cb = ep.get("permission_callback")
            perm_sym = str(perm_cb) if isinstance(perm_cb, str) else None

            if cb_sym not in symbols:
                no_sink_pruned += 1
                pruned_records.append(
                    {
                        "hook_or_route": ep.get("hook_or_route"),
                        "callback": cb_sym,
                        "reason": "unresolved_or_external_callback",
                    }
                )
                continue

            subgraph_syms, parent_map = self._collect_subgraph(cb_sym, symbols)

            # Include constructor & REST permission_callback in guard analysis
            guard_check_syms = list(subgraph_syms)
            cb_class = symbols[cb_sym].get("class")
            ctor_sym: str | None = None
            if isinstance(cb_class, str) and f"{cb_class}::__construct" in symbols:
                ctor_sym = f"{cb_class}::__construct"
                if ctor_sym not in guard_check_syms:
                    guard_check_syms.insert(0, ctor_sym)

            perm_subgraph: list[str] = []
            if ep_kind == "rest_route" and perm_sym and perm_sym in symbols:
                perm_subgraph, _ = self._collect_subgraph(perm_sym, symbols, max_depth=4)
                for ps in perm_subgraph:
                    if ps not in guard_check_syms:
                        guard_check_syms.insert(0, ps)

            # Gather reachable sinks and input sources across callback subgraph
            actionable_sinks: list[dict[str, Any]] = []
            sink_bearing_syms: list[str] = []
            reachable_sources: list[dict[str, Any]] = []

            for sym_id in subgraph_syms:
                srec = symbols[sym_id]
                for src in srec.get("sources") or []:
                    reachable_sources.append({**src, "symbol": sym_id, "file": srec.get("file")})
                for snk in srec.get("sinks") or []:
                    # Prepared `$wpdb` queries with zero post-prepare concat are safe SQL calls, not actionable sinks
                    if snk.get("track") == "sqli" and snk.get("is_prepared") is True:
                        if "POST_PREPARE_SQL_CONCAT" not in (srec.get("flags") or []):
                            continue
                    actionable_sinks.append({**snk, "symbol": sym_id, "file": srec.get("file")})
                    if sym_id not in sink_bearing_syms:
                        sink_bearing_syms.append(sym_id)

            # 1. Prune entrypoints that reach zero actionable sinks
            if not actionable_sinks:
                no_sink_pruned += 1
                pruned_records.append(
                    {
                        "hook_or_route": ep.get("hook_or_route"),
                        "callback": cb_sym,
                        "reason": "no_actionable_sink_reachable",
                    }
                )
                continue

            # 2. Prune benign WordPress boot/lifecycle hooks (`init`, `admin_init`) that read zero user input
            if ep_kind in ("wp_lifecycle_public", "wp_lifecycle_admin") and not reachable_sources:
                no_sink_pruned += 1
                pruned_records.append(
                    {
                        "hook_or_route": ep.get("hook_or_route"),
                        "callback": cb_sym,
                        "reason": "lifecycle_hook_without_user_input_source",
                    }
                )
                continue

            guard_summary, risk_flags = self._summarize_guards(
                guard_check_syms,
                symbols,
                rest_permission_cb=perm_sym if ep_kind == "rest_route" else None,
            )

            if ep.get("default_auth") == "unauthenticated" or ep_kind in ("wp_ajax_nopriv", "admin_post_nopriv", "direct_php_file"):
                if "UNAUTH_ENTRYPOINT" not in risk_flags:
                    risk_flags.insert(0, "UNAUTH_ENTRYPOINT")
            if not guard_summary["has_any_enforced_capability"] and not guard_summary["has_dynamic_capability"]:
                risk_flags.append("NO_CAPABILITY_CHECK")

            has_critical_post_auth_sink = any(
                snk.get("track") in ("sqli", "deserialization", "code_exec")
                or (snk.get("track") == "file_ops" and snk.get("direct_input"))
                for snk in actionable_sinks
            )
            has_ignored_guard_bug = any(
                f in risk_flags
                for f in ("IGNORED_NONCE_RETURN", "IGNORED_CAPABILITY_RETURN", "AJAX_REFERER_DIE_DISABLED_IGNORED")
            )

            # 3. Conservative Safe-Endpoint Pruning:
            # Drop ONLY when strong admin capability + CSRF protection are enforced AND no raw SQLi/RCE/Deser/LFI exists.
            csrf_protected = guard_summary["has_enforced_nonce"] or (
                ep_kind == "rest_route" and guard_summary["has_strong_capability"]
            )
            if (
                guard_summary["has_strong_capability"]
                and csrf_protected
                and not has_critical_post_auth_sink
                and not has_ignored_guard_bug
                and ep_kind not in ("wp_ajax_nopriv", "admin_post_nopriv", "direct_php_file")
            ):
                safe_pruned += 1
                pruned_records.append(
                    {
                        "hook_or_route": ep.get("hook_or_route"),
                        "callback": cb_sym,
                        "reason": "strong_capability_and_csrf_guard_enforced",
                        "capabilities": guard_summary["capabilities_seen"],
                    }
                )
                continue

            # Reconstruct shortest call chains to every sink-bearing symbol
            ordered_chain: list[str] = []
            ordered_roles: list[tuple[str, str]] = [(cb_sym, "entrypoint")]
            if perm_sym and perm_sym in symbols:
                ordered_roles.append((perm_sym, "permission_callback"))
                for ps in perm_subgraph[1:3]:
                    ordered_roles.append((ps, "permission_helper"))
            if ctor_sym and symbols[ctor_sym].get("guards"):
                ordered_roles.append((ctor_sym, "constructor_guard"))

            for s_sym in sink_bearing_syms:
                chain = self._reconstruct_chain(s_sym, parent_map)
                for node_sym in chain:
                    if node_sym not in ordered_chain:
                        ordered_chain.append(node_sym)
                    role = "entrypoint" if node_sym == cb_sym else ("sink_callee" if node_sym == s_sym else "call_chain_helper")
                    ordered_roles.append((node_sym, role))

            # Also include any helper along subgraph that provided a guard
            for g_sym in subgraph_syms:
                if symbols[g_sym].get("guards"):
                    ordered_roles.append((g_sym, "guard_helper"))

            # Check patch-diff variant boost across files touched by this call chain
            patch_ctx: str | None = None
            if patch_diff is not None:
                touched_files = {
                    str(symbols[s].get("file") or "")
                    for s, _ in ordered_roles
                    if s in symbols
                }
                matched_notes = [
                    f"{f}: {patch_diff.variant_boost_files[f]}"
                    for f in sorted(touched_files)
                    if f in patch_diff.variant_boost_files
                ]
                if matched_notes:
                    patch_ctx = " | ".join(matched_notes)
                    risk_flags.append("VARIANT_PATCH_SIBLING")

            primary_track = self._select_primary_track(actionable_sinks, guard_summary, ep_kind)
            score, tier = self._score_candidate(
                ep=ep,
                track=primary_track,
                sinks=actionable_sinks,
                sources=reachable_sources,
                guard_summary=guard_summary,
                risk_flags=risk_flags,
                has_patch_boost=(patch_ctx is not None),
            )

            code_blocks, total_lines, omitted = self._build_code_blocks(
                ordered_symbols=ordered_roles,
                all_subgraph_symbols=subgraph_syms,
                symbols=symbols,
            )

            raw_candidates.append(
                {
                    "track": primary_track,
                    "tier": tier,
                    "score": score,
                    "ep": ep,
                    "chain": ordered_chain or [cb_sym],
                    "sinks": actionable_sinks,
                    "sources": reachable_sources,
                    "guards": guard_summary,
                    "flags": risk_flags,
                    "patch_ctx": patch_ctx,
                    "blocks": code_blocks,
                    "lines": total_lines,
                    "omitted": omitted,
                }
            )

        # Sort deterministically by priority_score DESC, hook_or_route ASC, callback ASC
        raw_candidates.sort(
            key=lambda c: (
                -float(c["score"]),
                str(c["ep"].get("hook_or_route") or ""),
                str(c["ep"].get("callback") or ""),
            )
        )

        final_slices: list[CompactSlice] = []
        for idx_num, cand in enumerate(raw_candidates, start=1):
            digest = hashlib.sha256(
                f"{plugin_slug}|{cand['ep'].get('kind')}|{cand['ep'].get('hook_or_route')}|{cand['ep'].get('callback')}".encode(
                    "utf-8"
                )
            ).hexdigest()[:8]
            slice_id = f"SL-{idx_num:03d}-{digest}"
            final_slices.append(
                CompactSlice(
                    slice_id=slice_id,
                    plugin_slug=plugin_slug,
                    track=cand["track"],
                    severity_tier=cand["tier"],
                    priority_score=cand["score"],
                    entrypoint=cand["ep"],
                    call_chain=cand["chain"],
                    reachable_sinks=cand["sinks"],
                    reachable_sources=cand["sources"],
                    effective_guards=cand["guards"],
                    static_risk_flags=cand["flags"],
                    code_blocks=cand["blocks"],
                    total_code_lines=cand["lines"],
                    expandable_callees=cand["omitted"],
                    prior_patch_context=cand["patch_ctx"],
                    known_advisory_overlap=advisory_summaries,
                )
            )

        total_ep = len(entrypoints)
        pruned_total = safe_pruned + no_sink_pruned
        reduction_pct = ((pruned_total / total_ep) * 100.0) if total_ep > 0 else 0.0

        return SliceReport(
            plugin_slug=plugin_slug,
            php_files_scanned=int(ast_inventory.get("php_files_scanned") or 0),
            php_files_parsed=int(ast_inventory.get("php_files_parsed") or 0),
            parse_error_count=int(ast_inventory.get("parse_error_count") or 0),
            total_symbols=len(symbols),
            total_entrypoints_found=total_ep,
            safe_pruned_count=safe_pruned,
            no_sink_or_input_pruned_count=no_sink_pruned,
            candidate_slice_count=len(final_slices),
            static_reduction_pct=reduction_pct,
            pruned_entrypoints=pruned_records,
            slices=final_slices,
        )
