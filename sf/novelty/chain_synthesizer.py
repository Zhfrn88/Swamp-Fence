"""Zero-token Multi-Hop Unguarded Exploit-Chain Synthesizer over 100% of a plugin's PKG & AST inventory.

Unlike `shortest_call_chain` single-path analysis or raw `grep`, this module builds a unified
multi-edge graph across the entire codebase combining:
  1. Direct / method CALLS edges
  2. Cross-request STATE_RELAY edges (writer -> option/meta/table/queue -> reader/cron/worker)
  3. HOOK_DISPATCH edges (do_action / apply_filters emitter -> listener)

It enumerates multiple distinct UNGUARDED paths (2 to 4 hops) from unprivileged entrypoints
(`unauthenticated`, `subscriber`, `customer`, weak `admin_page`, `init`/`template_redirect`)
to Holiday High-Threat sinks (arbitrary options update, auth/role escalation, file upload/write,
file read/delete, RCE/deserialization/LFI) and attaches exact `file:line` source excerpts per hop.
"""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

_SINK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "rce_or_deser_or_lfi",
        re.compile(
            r"\b(?:eval|unserialize|maybe_unserialize|call_user_func|call_user_func_array|"
            r"system|exec|shell_exec|passthru|proc_open|popen|include_once|require_once|include|require)\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "auth_or_role_elevation",
        re.compile(
            r"\b(?:wp_set_auth_cookie|wp_set_current_user|wp_update_user|wp_insert_user|"
            r"set_role|add_role|add_cap|update_user_meta)\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "file_upload_write",
        re.compile(
            r"\b(?:move_uploaded_file|wp_handle_upload|file_put_contents|fwrite|extractTo|copy)\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "file_read_delete",
        re.compile(
            r"\b(?:unlink|wp_delete_file|rmdir|rename|file_get_contents|readfile|fopen|show_source)\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "arbitrary_option_write",
        re.compile(
            r"\b(?:update_option|update_site_option|add_option|delete_option|delete_site_option)\s*\(",
            re.IGNORECASE,
        ),
    ),
)

_SINK_WEIGHT: dict[str, float] = {
    "rce_or_deser_or_lfi": 28.0,
    "auth_or_role_elevation": 26.0,
    "file_upload_write": 24.0,
    "file_read_delete": 22.0,
    "arbitrary_option_write": 20.0,
}

_LOW_SIGNAL_HOUSEKEEPING = (
    "flush_rewrite_rules",
    "rewrite_rules",
    "clear_cache",
    "clearcache",
    "purge_cache",
    "delete_transient",
    "clean_transient",
    "cleanup_log",
    "cron_heartbeat",
    "maybe_disable_cache",
    "maybe_record_sync",
    "has_synced",
    "synced_at",
    "dismiss_notice",
    "hide_notice",
    "rating_notice",
)

_VENDOR_PATH_MARKERS = (
    "/vendor/",
    "/node_modules/",
    "/action-scheduler/",
    "/freemius/",
    "/composer/",
    "/phpunit/",
    "/tests/",
    "/wp-cli/",
    "vendor/",
    "action-scheduler/",
    "freemius/",
)


def _is_vendor_file(rel_file: str) -> bool:
    norm = (rel_file or "").replace("\\", "/").lower()
    return any(m in norm for m in _VENDOR_PATH_MARKERS)

_ADMIN_CAP_PATTERN = re.compile(
    r"current_user_can\s*\(\s*['\"](?:manage_options|manage_network|manage_network_options|"
    r"install_plugins|activate_plugins|edit_plugins|delete_plugins|edit_themes|"
    r"create_users|edit_users|delete_users|promote_users)['\"]\s*\)",
    re.IGNORECASE,
)

_DYNAMIC_OPTION_WRITE_RE = re.compile(
    r"\b(?:update_option|update_site_option|add_option|delete_option)\s*\(\s*(?:\$[A-Za-z_]|[\w]+->|\w+\s*\()",
    re.IGNORECASE,
)


_NOISE_EDGE_TARGETS = (
    "::instance",
    "::get_instance",
    "::init",
    "::hooks",
    "::register",
)

_NOISE_ENTRY_SUBSTRINGS = (
    "enqueue_scripts",
    "enqueue_assets",
    "enqueue_editor_assets",
    "enqueue_style",
    "admin_notices",
    "plugin_action_links",
    "plugin_row_meta",
)


def _is_housekeeping(text: str) -> bool:
    low = (text or "").lower()
    return any(tok in low for tok in _LOW_SIGNAL_HOUSEKEEPING)


def _is_noise_call_edge(target_symbol: str) -> bool:
    low = (target_symbol or "").lower()
    return any(low.endswith(suf) for suf in _NOISE_EDGE_TARGETS)


def _is_noise_entry(symbol_id: str, route: str) -> bool:
    blob = f"{symbol_id} {route}".lower()
    return any(tok in blob for tok in _NOISE_ENTRY_SUBSTRINGS)


def _auth_tier(default_auth: str, route: str = "") -> tuple[str, int]:
    low = (default_auth or "").lower()
    rt = (route or "").lower()
    if "nopriv" in rt or "unauth" in low or "public" in low:
        return "unauthenticated", 0
    if "subscriber" in low or "customer" in low or "authenticated" in low or "wp_ajax_" in rt or "wc_ajax_" in rt:
        return "subscriber", 1
    if "contributor" in low or "author" in low:
        return "contributor", 2
    if "custom_permission" in low or "unknown" in low:
        return "unknown", 2
    return "administrator", 4


def _read_snippet(source_dir: Path | None, rel_file: str, line: int, radius: int = 8) -> str:
    if source_dir is None or not rel_file:
        return ""
    try:
        fpath = (source_dir / rel_file.lstrip("./")).resolve()
        if not fpath.is_file():
            return ""
        # Enforce strict containment inside staged plugin directory.
        fpath.relative_to(source_dir.resolve())
        lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, ValueError):
        return ""
    start = max(1, int(line or 1) - radius)
    end = min(len(lines), int(line or 1) + radius)
    return "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(start, end + 1))


def _detect_sinks(code: str, ast_sinks: Iterable[dict[str, Any]] = ()) -> list[tuple[str, str]]:
    """Return list of `(sink_class, matched_call)` for a symbol body + AST sink metadata."""
    hits: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    body = code or ""
    for sink_class, pat in _SINK_PATTERNS:
        for m in pat.finditer(body):
            call = m.group(0).rstrip("(").strip()
            # Filter noisy constant-only `require_once plugin_dir_path(...)` / ABSPATH bootstrap includes.
            if call.lower() in ("require", "require_once", "include", "include_once"):
                tail = body[m.end() : m.end() + 140]
                tail_low = tail.lower()
                if "$" not in tail:
                    continue
                if any(c in tail_low for c in ("__dir__", "abspath", "plugin_dir_path", "dirname(")) and not re.search(
                    r"\$_(?:get|post|request|cookie)|\bjson_decode\b", tail_low
                ):
                    continue
            if call.lower() == "update_user_meta":
                tail = body[m.end() : m.end() + 120].lower()
                if not any(tok in tail for tok in ("capabilit", "user_level", "role", "$")):
                    continue
            key = (sink_class, call.lower())
            if key not in seen:
                seen.add(key)
                hits.append((sink_class, call))
    for s in ast_sinks or ():
        if not isinstance(s, dict):
            continue
        cat = str(s.get("category") or "").lower()
        fn = str(s.get("function") or s.get("sink") or "")
        if not fn:
            continue
        if "option" in cat:
            mapped = "arbitrary_option_write"
        elif "auth" in cat or "priv" in cat or "role" in cat or "user" in cat:
            mapped = "auth_or_role_elevation"
        elif "upload" in cat or "write" in cat:
            mapped = "file_upload_write"
        elif "file" in cat or "lfi" in cat or "delete" in cat:
            mapped = "file_read_delete"
        elif "exec" in cat or "rce" in cat or "deser" in cat:
            mapped = "rce_or_deser_or_lfi"
        else:
            continue
        key = (mapped, fn.lower())
        if key not in seen:
            seen.add(key)
            hits.append((mapped, fn))
    return hits


def _has_real_strong_guard(sym: Any, ast_sym: dict[str, Any] | None) -> tuple[bool, list[str]]:
    """Return `(has_hard_admin_guard, weakness_flags)` without getting fooled by `is_admin()` or weak nonces."""
    flags: list[str] = []
    if isinstance(ast_sym, dict):
        flags.extend(str(f) for f in (ast_sym.get("flags") or []))
    code = str(getattr(sym, "code", "") or "")
    guards = getattr(sym, "guards", ()) or ()
    has_hard_cap = bool(_ADMIN_CAP_PATTERN.search(code))
    for g in guards:
        cat = str(getattr(g, "category", "") or "")
        enforced = bool(getattr(g, "enforced_on_all_paths", False))
        pred = str(getattr(g, "predicate", "") or "").lower()
        if cat == "role_or_capability" and enforced and not any(weak in pred for weak in ("is_admin", "apply_filters", "'read'", '"read"')):
            has_hard_cap = True
    if any(f in flags for f in ("FILTER_OVERRIDABLE_CAP", "IGNORED_CAPABILITY_RETURN", "IS_ADMIN_TRAP", "NONCE_WITHOUT_CAPABILITY")):
        has_hard_cap = False
    if _DYNAMIC_OPTION_WRITE_RE.search(code) and "DYNAMIC_OPTION_KEY" not in flags:
        flags.append("DYNAMIC_OPTION_KEY")
    return has_hard_cap, sorted(set(flags))


@dataclass(frozen=True)
class MultiHopChain:
    chain_id: str
    sink_class: str
    hop_count: int
    entry_symbol: str
    entry_route: str
    entry_auth: str
    sink_symbol: str
    sink_function: str
    sink_file: str
    sink_line: int
    shared_entities: list[str]
    weakness_flags: list[str]
    hops: list[dict[str, Any]]
    priority: float
    code_excerpts: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "sink_class": self.sink_class,
            "hop_count": self.hop_count,
            "entry_symbol": self.entry_symbol,
            "entry_route": self.entry_route,
            "entry_auth": self.entry_auth,
            "sink_symbol": self.sink_symbol,
            "sink_function": self.sink_function,
            "sink_file": self.sink_file,
            "sink_line": self.sink_line,
            "shared_entities": list(self.shared_entities),
            "weakness_flags": list(self.weakness_flags),
            "hops": list(self.hops),
            "priority": round(self.priority, 2),
            "code_excerpts": list(self.code_excerpts),
        }


def synthesize_multi_hop_chains(
    pkg_doc: Any,
    *,
    ast_inventory: dict[str, Any] | None = None,
    source_dir: Path | None = None,
    max_hops: int = 4,
    max_chains: int = 48,
    max_paths_per_entry: int = 6,
) -> list[dict[str, Any]]:
    """Synthesize distinct unguarded 1-to-4-hop chains from 100% of PKG/AST symbols to Holiday High-Threat sinks."""
    symbols: dict[str, Any] = dict(getattr(pkg_doc, "symbols", {}) or {})
    if not symbols:
        return []
    ast_syms: dict[str, dict[str, Any]] = dict((ast_inventory or {}).get("symbols") or {})
    ast_eps: list[dict[str, Any]] = list((ast_inventory or {}).get("entrypoints") or [])

    # 0. Merge any AST symbols not present in pkg_doc.symbols so 100% of parsed PHP functions are reachable.
    for sid, ast_s in ast_syms.items():
        if sid in symbols:
            continue
        if not isinstance(ast_s, dict) or _is_vendor_file(str(ast_s.get("file") or "")):
            continue
        symbols[sid] = type(
            "_AstSym",
            (),
            {
                "symbol_id": sid,
                "file": str(ast_s.get("file") or ""),
                "line_start": int(ast_s.get("start_line") or 0),
                "is_entrypoint": False,
                "entrypoint_route": "",
                "default_auth": "unknown",
                "guards": (),
                "calls": tuple(str(c) for c in (ast_s.get("calls") or ()) if isinstance(c, str)),
                "state_accesses": (),
                "code": str(ast_s.get("code") or ""),
            },
        )()

    # 1. Build unified multi-edge adjacency graph: CALLS + HOOK_DISPATCH + STATE_RELAY
    adj: dict[str, list[tuple[str, str, str]]] = defaultdict(list)  # src -> [(dst, edge_kind, label)]
    seen_edge: set[tuple[str, str, str, str]] = set()

    def _add_edge(src: str, dst: str, kind: str, label: str = "") -> None:
        if src == dst or src not in symbols or dst not in symbols:
            return
        if kind == "CALLS" and _is_noise_call_edge(dst):
            return
        k = (src, dst, kind, label)
        if k not in seen_edge:
            seen_edge.add(k)
            adj[src].append((dst, kind, label))

    for sid, sym in symbols.items():
        for callee in getattr(sym, "calls", ()) or ():
            _add_edge(sid, str(callee), "CALLS")
    for sid, ast_s in ast_syms.items():
        if not isinstance(ast_s, dict):
            continue
        if _is_vendor_file(str(ast_s.get("file") or "")):
            continue
        for callee in (ast_s.get("calls") or ast_s.get("callees") or ()):
            if isinstance(callee, dict):
                callee_name = str(callee.get("target") or callee.get("symbol") or callee.get("name") or "")
            else:
                callee_name = str(callee)
            if callee_name:
                _add_edge(sid, callee_name, "CALLS")

    # Cross-request STATE_RELAY: writer -> shared entity -> reader (skips housekeeping noise keys)
    writers_by_ent: dict[str, list[str]] = defaultdict(list)
    readers_by_ent: dict[str, list[str]] = defaultdict(list)
    for sid, sym in symbols.items():
        for acc in getattr(sym, "state_accesses", ()) or ():
            ent_id = f"{getattr(acc, 'entity_kind', 'state')}:{getattr(acc, 'entity_identifier', '')}"
            if _is_housekeeping(ent_id):
                continue
            op = str(getattr(acc, "operation", "") or "").upper()
            if op in ("INSERT", "UPDATE", "DELETE", "TRANSITION"):
                if sid not in writers_by_ent[ent_id]:
                    writers_by_ent[ent_id].append(sid)
            elif op == "READ":
                if sid not in readers_by_ent[ent_id]:
                    readers_by_ent[ent_id].append(sid)

    for ent_id, writers in writers_by_ent.items():
        readers = readers_by_ent.get(ent_id) or []
        if not readers or len(writers) * len(readers) > 120:
            # Cap hyper-common generic keys (like `<dynamic>` with 100x100 edges) to keep graph crisp.
            writers = writers[:8]
            readers = readers[:8]
        for w in writers:
            for r in readers:
                _add_edge(w, r, "STATE_RELAY", ent_id)

    # HOOK_DISPATCH: do_action/apply_filters emitters -> registered hook listeners
    listeners_by_hook: dict[str, list[str]] = defaultdict(list)
    for ep in ast_eps:
        hook_name = str(ep.get("hook_or_route") or "").strip()
        cb = str(ep.get("callback") or "").strip()
        if hook_name and cb in symbols and not _is_housekeeping(hook_name):
            listeners_by_hook[hook_name].append(cb)
    for sid, sym in symbols.items():
        code = str(getattr(sym, "code", "") or "")
        if "do_action" in code or "apply_filters" in code:
            for m in re.finditer(r"\b(?:do_action|apply_filters)\s*\(\s*['\"]([A-Za-z0-9_./-]+)['\"]", code):
                hook = m.group(1)
                for listener in (listeners_by_hook.get(hook) or ())[:6]:
                    _add_edge(sid, listener, "HOOK_DISPATCH", hook)

    # 2. Precompute sinks & guard strength for every symbol in the codebase
    sym_sinks: dict[str, list[tuple[str, str]]] = {}
    sym_guard: dict[str, tuple[bool, list[str]]] = {}
    for sid, sym in symbols.items():
        ast_s = ast_syms.get(sid)
        sym_guard[sid] = _has_real_strong_guard(sym, ast_s)
        if _is_vendor_file(str(getattr(sym, "file", "") or "")):
            continue
        sinks = _detect_sinks(str(getattr(sym, "code", "") or ""), (ast_s or {}).get("sinks") or ())
        if sinks and not _is_housekeeping(sid):
            sym_sinks[sid] = sinks

    # Case-insensitive index for resolving REST permission_callback symbols (e.g. Api_Base::validate_permission).
    symbols_by_lower: dict[str, str] = {sid.lower(): sid for sid in symbols}

    def _resolve_perm_symbol(perm_name: str) -> str | None:
        raw = (perm_name or "").strip()
        if not raw:
            return None
        if raw in symbols:
            return raw
        low = raw.lower()
        if low in symbols_by_lower:
            return symbols_by_lower[low]
        return None

    # 3. Identify ALL unprivileged HTTP entrypoints from BOTH PKG AND AST inventory (100%!)
    # Internal cron hooks are kept as graph nodes for STATE_RELAY targets, NOT ranked as direct
    # unauthenticated HTTP entrypoints. REST routes with admin-only permission_callback symbols
    # (1-hop lookup) are promoted to `administrator` and skipped.
    entries: list[tuple[int, str, str, str]] = []
    seen_entries: set[tuple[str, str]] = set()
    for ep in ast_eps:
        if not isinstance(ep, dict):
            continue
        cb = str(ep.get("callback") or "").strip()
        if not cb or cb not in symbols:
            continue
        kind = str(ep.get("kind") or "").strip().lower()
        if kind == "cron_hook":
            continue
        route = str(ep.get("hook_or_route") or ep.get("action_name") or "")
        ep_auth = str(ep.get("default_auth") or "unknown")
        perm_cb_raw = str(ep.get("permission_callback") or "").strip()
        perm_cb = perm_cb_raw.lower()
        if perm_cb in ("__return_true", ""):
            if kind == "rest_route":
                ep_auth = "unauthenticated"
        elif kind == "rest_route":
            perm_sym = _resolve_perm_symbol(perm_cb_raw)
            if perm_sym is not None:
                perm_hard_guard, _ = sym_guard.get(perm_sym, (False, []))
                if perm_hard_guard:
                    ep_auth = "administrator"
        auth_label, rank = _auth_tier(ep_auth, route)
        if rank <= 2 and not _is_housekeeping(f"{cb} {route}") and not _is_noise_entry(cb, route) and (cb, route) not in seen_entries:
            seen_entries.add((cb, route))
            entries.append((rank, cb, route, auth_label))
    for sid, sym in symbols.items():
        if not getattr(sym, "is_entrypoint", False):
            continue
        proto = str(getattr(sym, "entrypoint_protocol", "") or "").lower()
        if "cron" in proto or "reconcile" in proto:
            continue
        route = str(getattr(sym, "entrypoint_route", "") or "")
        auth_label, rank = _auth_tier(str(getattr(sym, "default_auth", "unknown")), route)
        if rank <= 2 and not _is_housekeeping(f"{sid} {route}") and not _is_noise_entry(sid, route) and (sid, route) not in seen_entries:
            seen_entries.add((sid, route))
            entries.append((rank, sid, route, auth_label))
    entries.sort(key=lambda t: (t[0], t[1], t[2]))

    # 4. Bounded multi-path BFS (enumerates MULTIPLE unguarded routes per entry, not just shortest_call_chain!)
    chains: list[MultiHopChain] = []
    seen_chain_sigs: set[str] = set()

    for auth_rank, entry_sid, entry_route, entry_auth in entries:
        entry_guarded, _ = sym_guard[entry_sid]
        if entry_guarded:
            continue
        found_for_entry = 0
        # Queue holds `(current_sid, path_hops, shared_entities, flags_acc)`
        queue: deque[tuple[str, list[tuple[str, str, str]], list[str], list[str]]] = deque(
            [(entry_sid, [(entry_sid, "ENTRY", entry_route)], [], list(sym_guard[entry_sid][1]))]
        )
        visited_depth: dict[str, int] = {entry_sid: 0}

        while queue and found_for_entry < max_paths_per_entry:
            curr_sid, path, shared_ents, flags_acc = queue.popleft()
            depth = len(path) - 1

            # Check if current node holds a Holiday High-Threat sink
            sinks_here = sym_sinks.get(curr_sid) or ()
            if sinks_here and (depth >= 1 or sym_guard[curr_sid][1]):
                for sink_class, sink_fn in sinks_here:
                    if found_for_entry >= max_paths_per_entry:
                        break
                    # Avoid trivial 1-node constant update_option without dynamic key or cross-hop flow.
                    if depth == 0 and sink_class == "arbitrary_option_write" and "DYNAMIC_OPTION_KEY" not in flags_acc:
                        continue
                    sig_raw = f"{entry_sid}->{curr_sid}|{sink_class}|{sink_fn}|{'|'.join(shared_ents)}"
                    if sig_raw in seen_chain_sigs:
                        continue
                    seen_chain_sigs.add(sig_raw)
                    found_for_entry += 1

                    # Score prioritizing Holiday High-Threat + Unauth + Multi-Hop Cross-Component + Dynamic Weakness
                    score = 70.0 + _SINK_WEIGHT.get(sink_class, 15.0)
                    if entry_auth == "unauthenticated":
                        score += 18.0
                    elif entry_auth == "subscriber":
                        score += 12.0
                    if depth >= 2:
                        score += 12.0
                    elif depth == 1:
                        score += 6.0
                    if shared_ents:
                        score += 10.0
                    if any(edge_k == "HOOK_DISPATCH" for _, edge_k, _ in path):
                        score += 6.0
                    if any(f in flags_acc for f in ("DYNAMIC_OPTION_KEY", "DYNAMIC_METHOD_DISPATCH", "FILTER_OVERRIDABLE_CAP", "NONCE_WITHOUT_CAPABILITY", "IS_ADMIN_TRAP", "IGNORED_CAPABILITY_RETURN")):
                        score += 9.0
                    if any(f in flags_acc for f in ("POST_PREPARE_SQL_CONCAT",)):
                        score -= 5.0

                    hops_out: list[dict[str, Any]] = []
                    excerpts: list[dict[str, Any]] = []
                    for h_sid, h_edge, h_label in path:
                        hs = symbols[h_sid]
                        h_guarded, h_flags = sym_guard[h_sid]
                        h_file = str(getattr(hs, "file", "") or "")
                        h_line = int(getattr(hs, "line_start", 0) or 0)
                        hops_out.append(
                            {
                                "symbol_id": h_sid,
                                "file": h_file,
                                "line": h_line,
                                "edge_kind": h_edge,
                                "edge_label": h_label,
                                "has_strong_guard": h_guarded,
                                "flags": h_flags,
                            }
                        )
                        if source_dir is not None and len(excerpts) < 4:
                            ex = _read_snippet(source_dir, h_file, h_line, radius=6)
                            if ex:
                                excerpts.append({"symbol_id": h_sid, "file": h_file, "line": h_line, "snippet": ex})

                    sink_sym = symbols[curr_sid]
                    cid = "CHAIN-" + hashlib.sha256(sig_raw.encode("utf-8")).hexdigest()[:10]
                    chains.append(
                        MultiHopChain(
                            chain_id=cid,
                            sink_class=sink_class,
                            hop_count=len(path),
                            entry_symbol=entry_sid,
                            entry_route=entry_route,
                            entry_auth=entry_auth,
                            sink_symbol=curr_sid,
                            sink_function=sink_fn,
                            sink_file=str(getattr(sink_sym, "file", "") or ""),
                            sink_line=int(getattr(sink_sym, "line_start", 0) or 0),
                            shared_entities=list(dict.fromkeys(shared_ents)),
                            weakness_flags=sorted(set(flags_acc)),
                            hops=hops_out,
                            priority=score,
                            code_excerpts=excerpts,
                        )
                    )

            if depth >= max_hops:
                continue

            for nxt_sid, edge_kind, label in adj.get(curr_sid) or ():
                if any(p_sid == nxt_sid for p_sid, _, _ in path):
                    continue
                nxt_guarded, nxt_flags = sym_guard[nxt_sid]
                # Stop expanding across hard admin-only capability gates (keeps only unguarded paths!).
                # For STATE_RELAY, the downstream cron/admin consumer is ALLOWED to be privileged —
                # that is precisely the cross-component trust violation!
                if nxt_guarded and edge_kind != "STATE_RELAY":
                    continue
                if visited_depth.get(nxt_sid, 99) < depth:
                    continue
                visited_depth[nxt_sid] = depth + 1
                new_shared = list(shared_ents)
                if edge_kind in ("STATE_RELAY", "HOOK_DISPATCH") and label:
                    new_shared.append(label)
                queue.append(
                    (
                        nxt_sid,
                        path + [(nxt_sid, edge_kind, label)],
                        new_shared,
                        flags_acc + nxt_flags,
                    )
                )

    chains.sort(key=lambda c: (-c.priority, -c.hop_count, c.chain_id))
    return [c.to_dict() for c in chains[: max(1, int(max_chains))]]
