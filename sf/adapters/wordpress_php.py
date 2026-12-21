"""WordPress & Wordfence Ecosystem PKG Adapter (Plugins, Themes, WooCommerce, Gutenberg, Cron, & Custom Tables)."""

from __future__ import annotations

import hashlib
import re
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from ..contracts.v2 import (
    PKGComponent,
    PKGDocument,
    PKGEdge,
    PKGGuardPredicate,
    PKGStateAccess,
    PKGSymbol,
    SecurityInvariant,
)
from ..intake.wp_org import safe_extract_zip
from ..pkg.graph_store import PKGGraphStore
from ..pkg.retriever import AdaptiveContextRetriever
from ..pkg.state_mapper import EffectiveEntityAccess, StateEntityMapper
from ..scope.intelligence import compute_source_provenance_hash
from ..wp_slicer.models import CompactSlice
from .detector import WordPressEcosystemDetector

_SKIP_DIRS = frozenset({".git", "node_modules", "vendor", "tests", "__pycache__"})

_SQL_DML_TABLE_RE = re.compile(
    r"\b(SELECT\s+.+?\s+FROM|INSERT\s+(?:IGNORE\s+)?INTO|REPLACE\s+INTO|UPDATE|DELETE\s+FROM)\s+"
    r"[`\"']?(\{\s*\$wpdb->(?:base_)?prefix\s*\}|\$wpdb->(?:base_)?prefix\s*\.\s*['\"]|\{\$table_prefix\})?([A-Za-z0-9_]+)[`\"']?",
    re.IGNORECASE | re.DOTALL,
)

_WPDB_HELPER_METHOD_RE = re.compile(
    r"\$wpdb\s*->\s*(insert|update|delete|replace)\s*\(\s*"
    r"(\$wpdb\s*->\s*(?:base_)?prefix\s*\.\s*)?['\"]([A-Za-z0-9_]+)['\"]",
    re.IGNORECASE,
)

_WPDB_PROP_TABLE_RE = re.compile(
    r"\$wpdb\s*->\s*(insert|update|delete|replace)\s*\(\s*\$wpdb\s*->\s*(?!(?:base_)?prefix\b)([A-Za-z0-9_]+)",
    re.IGNORECASE,
)

_OPTION_CALL_RE = re.compile(
    r"\b(get_option|update_option|add_option|delete_option|update_site_option|get_site_option)\s*\(\s*"
    r"(?:['\"]([A-Za-z0-9_:-]+)['\"]|\$([A-Za-z_][A-Za-z0-9_]*(?:->[A-Za-z_][A-Za-z0-9_]*)?))",
)

_USER_META_CALL_RE = re.compile(
    r"\b(get_user_meta|update_user_meta|add_user_meta|delete_user_meta)\s*\(\s*[^,;]+,\s*"
    r"(?:['\"]([A-Za-z0-9_:-]+)['\"]|\$([A-Za-z_][A-Za-z0-9_]*(?:->[A-Za-z_][A-Za-z0-9_]*)?))",
)

_USER_ROLE_CALL_RE = re.compile(
    r"\b(wp_insert_user|wp_create_user|wp_update_user|wp_delete_user|set_role|wp_set_auth_cookie)\s*\(",
)

_POST_META_CALL_RE = re.compile(
    r"\b(get_post_meta|update_post_meta|add_post_meta|delete_post_meta)\s*\(\s*[^,;]+,\s*"
    r"(?:['\"]([A-Za-z0-9_:-]+)['\"]|\$([A-Za-z_][A-Za-z0-9_]*(?:->[A-Za-z_][A-Za-z0-9_]*)?))",
)

_POST_MUTATION_CALL_RE = re.compile(
    r"\b(wp_insert_post|wp_update_post|wp_delete_post)\s*\(",
)

_FILE_OP_CALL_RE = re.compile(
    r"\b(move_uploaded_file|wp_handle_upload|file_put_contents|unlink|wp_delete_file)\s*\(",
)

_ASYNC_SCHEDULE_RE = re.compile(
    r"\b(?:wp_schedule_single_event|wp_schedule_event|as_enqueue_async_action|as_schedule_single_action)\s*\([^;]*?['\"]([A-Za-z0-9_:-]+)['\"]",
)

_CAP_CHECK_RE = re.compile(
    r"\b(current_user_can|user_can|is_super_admin|wc_current_user_has_role)\s*\(\s*(?:['\"]([^'\"]+)['\"])?",
)
_NONCE_CHECK_RE = re.compile(
    r"\b(check_ajax_referer|check_admin_referer|wp_verify_nonce)\s*\(\s*(?:['\"]([^'\"]*)['\"])?",
)
_OWNERSHIP_CHECK_RE = re.compile(
    r"(?:post_author|user_id|owner_id|tenant_id|customer_id|vendor_id)\s*===?\s*(?:get_current_user_id\s*\(\)|\$current_user|\$user_id)",
    re.IGNORECASE,
)
_DOC_ANNOTATION_RE = re.compile(r"@(?:capability|access|auth|permission|role)\s+([^\r\n*]+)", re.IGNORECASE)


@contextmanager
def _open_wp_dir(source_path: Path) -> Iterator[Path]:
    resolved = Path(source_path).resolve()
    if resolved.is_dir():
        yield resolved
        return
    with tempfile.TemporaryDirectory(prefix="sf_wp_pkg_") as tmp:
        yield safe_extract_zip(resolved, Path(tmp))


def _strip_php_comments_keep_lines(code: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        return "\n" * m.group(0).count("\n")

    no_block = re.sub(r"/\*.*?\*/", _repl, code, flags=re.DOTALL)
    return "\n".join(re.sub(r"(?<!:)//.*$", "", ln) for ln in no_block.splitlines())


def _extract_balanced_call_args(text: str, call_regex: re.Pattern[str]) -> list[tuple[int, str]]:
    """Return `(1_indexed_line, inner_args_str)` for every call matching `call_regex` with balanced parens."""
    results: list[tuple[int, str]] = []
    for m in call_regex.finditer(text):
        open_idx = text.find("(", m.start())
        if open_idx == -1:
            continue
        depth = 0
        pos = open_idx
        in_sq = False
        in_dq = False
        esc = False
        while pos < len(text):
            ch = text[pos]
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif in_sq:
                if ch == "'":
                    in_sq = False
            elif in_dq:
                if ch == '"':
                    in_dq = False
            elif ch == "'":
                in_sq = True
            elif ch == '"':
                in_dq = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            pos += 1
        line_no = text.count("\n", 0, m.start()) + 1
        results.append((line_no, text[open_idx + 1 : pos]))
    return results


class WordPressPhpAdapter:
    """Builds a full State-Entity Program Knowledge Graph across WordPress Plugins, Themes, & WooCommerce/Gutenberg."""

    adapter_name = "wordpress_php"

    def __init__(self, *, state_mapper: StateEntityMapper | None = None) -> None:
        self.state_mapper = state_mapper or StateEntityMapper()

    def build_pkg(
        self,
        source_path: Path,
        *,
        target_id: str | None = None,
    ) -> tuple[PKGDocument, list[EffectiveEntityAccess]]:
        prov_hash, _ = compute_source_provenance_hash(Path(source_path))
        with _open_wp_dir(Path(source_path)) as root:
            det = WordPressEcosystemDetector().detect(root)
            tid = (target_id or root.name.split(".")[0]).strip().lower()
            pkg_id = f"pkg_wp_{hashlib.sha256(f'{tid}|{prov_hash}'.encode()).hexdigest()[:12]}"

            php_files: dict[str, Path] = {}
            for item in sorted(root.rglob("*")):
                if not item.is_file() or item.suffix.lower() not in (".php", ".inc", ".phtml"):
                    continue
                rel = item.relative_to(root).as_posix()
                if any(seg in _SKIP_DIRS for seg in rel.split("/")):
                    continue
                if item.stat().st_size <= 2 * 1024 * 1024:
                    php_files[rel] = item

            components = [
                PKGComponent("comp_wp_external_hooks", "external_api_boundary", "untrusted_external", []),
                PKGComponent("comp_wp_internal_domain", "internal_service", "authenticated_client", []),
                PKGComponent("comp_wp_cron_workers", "reconciler_worker", "privileged_internal", []),
            ]
            comp_files: dict[str, set[str]] = {c.component_id: set() for c in components}

            raw_symbols: dict[str, dict[str, Any]] = {}
            short_method_map: dict[str, list[str]] = {}
            hook_bindings: list[dict[str, Any]] = []
            scheduled_async_hooks: set[str] = set()

            func_header_re = re.compile(
                r"^\s*(?:(?:public|protected|private|static|final)\s+)*function\s+&?\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(",
            )
            class_header_re = re.compile(r"^\s*(?:(?:final|abstract)\s+)?class\s+([A-Za-z_][A-Za-z0-9_]*)")
            ns_re = re.compile(r"^\s*namespace\s+([A-Za-z0-9_\\]+)\s*;")

            # Pre-scan async scheduled hook names (WP-Cron & WooCommerce Action Scheduler)
            file_texts: dict[str, tuple[str, str]] = {}
            for rel_file, full_path in php_files.items():
                raw_t = full_path.read_text(encoding="utf-8", errors="replace")
                clean_t = _strip_php_comments_keep_lines(raw_t)
                file_texts[rel_file] = (raw_t, clean_t)
                for m_async in _ASYNC_SCHEDULE_RE.finditer(clean_t):
                    scheduled_async_hooks.add(m_async.group(1))

            # Pass 1: Extract classes, methods, functions, and all WordPress/WooCommerce/Gutenberg entrypoints
            for rel_file, (raw_text, clean_text) in file_texts.items():
                raw_lines = raw_text.splitlines()
                clean_lines = clean_text.splitlines()

                # 1. `add_action` / `add_filter` (WP AJAX, WooCommerce wc_ajax / woocommerce_api, admin_post, init, cron)
                for m_act in re.finditer(
                    r"add_(?:action|filter)\s*\(\s*['\"]([A-Za-z0-9_/-]+)['\"]\s*,\s*"
                    r"(?:(?:array\s*\(|\[)\s*[^,]+,\s*['\"]([A-Za-z0-9_]+)['\"]\s*(?:\)|\])|['\"]([A-Za-z0-9_\\:]+)['\"])",
                    clean_text,
                ):
                    hook_name = m_act.group(1)
                    cb_name = (m_act.group(2) or m_act.group(3) or "").split("::")[-1]
                    line_no = clean_text.count("\n", 0, m_act.start()) + 1
                    is_relevant = (
                        hook_name.startswith(("wp_ajax_", "wc_ajax_", "woocommerce_api_", "admin_post_"))
                        or hook_name in ("init", "wp_loaded", "template_redirect", "parse_request", "admin_init")
                        or hook_name.endswith(("_cron", "_worker", "_job", "_sync"))
                        or hook_name in scheduled_async_hooks
                    )
                    if is_relevant and cb_name:
                        hook_bindings.append(
                            {"kind": "hook", "hook": hook_name, "cb": cb_name, "file": rel_file, "line": line_no, "perm": ""}
                        )

                # 2. `add_shortcode`
                for m_sc in re.finditer(
                    r"add_shortcode\s*\(\s*['\"]([A-Za-z0-9_-]+)['\"]\s*,\s*"
                    r"(?:(?:array\s*\(|\[)\s*[^,]+,\s*['\"]([A-Za-z0-9_]+)['\"]\s*(?:\)|\])|['\"]([A-Za-z0-9_\\:]+)['\"])",
                    clean_text,
                ):
                    tag_name = m_sc.group(1)
                    cb_name = (m_sc.group(2) or m_sc.group(3) or "").split("::")[-1]
                    line_no = clean_text.count("\n", 0, m_sc.start()) + 1
                    if cb_name:
                        hook_bindings.append(
                            {"kind": "shortcode", "hook": f"[{tag_name}]", "cb": cb_name, "file": rel_file, "line": line_no, "perm": ""}
                        )

                # 3. Gutenberg SSR dynamic blocks: `register_block_type(..., ['render_callback' => ...])`
                for ln_no, args_str in _extract_balanced_call_args(clean_text, re.compile(r"\bregister_block_type\s*\(")):
                    blk_m = re.match(r"\s*['\"]([^'\"]+)['\"]", args_str)
                    rcb_m = re.search(
                        r"['\"]render_callback['\"]\s*=>\s*(?:(?:array\s*\(|\[)\s*[^,]+,\s*['\"]([A-Za-z0-9_]+)['\"]\s*(?:\)|\])|['\"]([A-Za-z0-9_\\:]+)['\"])",
                        args_str,
                    )
                    if rcb_m:
                        blk_name = blk_m.group(1) if blk_m else "dynamic/block"
                        cb_name = (rcb_m.group(1) or rcb_m.group(2) or "").split("::")[-1]
                        hook_bindings.append(
                            {"kind": "gutenberg_block", "hook": f"block:{blk_name}", "cb": cb_name, "file": rel_file, "line": ln_no, "perm": ""}
                        )

                # 4. `register_rest_route` (balanced parens handling nested single or multi-method endpoint arrays)
                cb_pattern = re.compile(
                    r"['\"]callback['\"]\s*=>\s*(?:(?:array\s*\(|\[)\s*[^,]+,\s*['\"]([A-Za-z0-9_]+)['\"]\s*(?:\)|\])|['\"]([A-Za-z0-9_\\:]+)['\"])"
                )
                perm_pattern = re.compile(
                    r"['\"]permission_callback['\"]\s*=>\s*(?:(?:array\s*\(|\[)\s*[^,]+,\s*['\"]([A-Za-z0-9_]+)['\"]\s*(?:\)|\])|['\"]([A-Za-z0-9_\\:]+)['\"])"
                )
                for ln_no, args_str in _extract_balanced_call_args(clean_text, re.compile(r"\bregister_rest_route\s*\(")):
                    head_m = re.match(r"\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]\s*,(.*)", args_str, flags=re.DOTALL)
                    if not head_m:
                        continue
                    ns_part, route_part, body_part = head_m.group(1), head_m.group(2), head_m.group(3)
                    full_rt = f"/wp-json/{ns_part.strip('/')}/{route_part.lstrip('/')}"
                    cb_matches = list(cb_pattern.finditer(body_part))
                    perm_matches = list(perm_pattern.finditer(body_part))
                    for m_idx, cb_m in enumerate(cb_matches):
                        cb_name = (cb_m.group(1) or cb_m.group(2) or "").split("::")[-1]
                        perm_m = perm_matches[m_idx] if m_idx < len(perm_matches) else (perm_matches[-1] if perm_matches else None)
                        perm_name = ((perm_m.group(1) or perm_m.group(2) or "").split("::")[-1]) if perm_m else ""
                        if cb_name:
                            hook_bindings.append(
                                {"kind": "rest", "hook": full_rt, "cb": cb_name, "file": rel_file, "line": ln_no, "perm": perm_name}
                            )

                current_ns = ""
                current_class: str | None = None
                class_brace_end = -1
                brace_level = 0
                idx = 0
                total_ln = len(clean_lines)

                while idx < total_ln:
                    ln_clean = clean_lines[idx]
                    ns_m = ns_re.match(ln_clean)
                    if ns_m:
                        current_ns = ns_m.group(1)

                    cls_m = class_header_re.match(ln_clean)
                    if cls_m:
                        short_cls = cls_m.group(1)
                        current_class = f"{current_ns}\\{short_cls}" if current_ns else short_cls
                        class_brace_end = brace_level

                    fn_m = func_header_re.match(ln_clean)
                    if fn_m:
                        fn_name = fn_m.group(1)
                        start_ln = idx + 1
                        doc_chunk = "\n".join(raw_lines[max(0, idx - 12) : idx])
                        doc_annots = [a.strip() for a in _DOC_ANNOTATION_RE.findall(doc_chunk)]

                        fn_depth = 0
                        opened = False
                        end_idx = idx
                        while end_idx < total_ln:
                            scrub = re.sub(r"'([^'\\]|\\.)*'|\"([^\"\\]|\\.)*\"", '""', clean_lines[end_idx])
                            for ch in scrub:
                                if ch == "{":
                                    fn_depth += 1
                                    opened = True
                                elif ch == "}":
                                    fn_depth -= 1
                            if opened and fn_depth <= 0:
                                break
                            if not opened and ";" in scrub:
                                break
                            end_idx += 1

                        end_ln = min(total_ln, end_idx + 1)
                        sym_id = f"{current_class}::{fn_name}" if current_class else (
                            f"{current_ns}\\{fn_name}" if current_ns else fn_name
                        )
                        short_method_map.setdefault(fn_name.lower(), []).append(sym_id)
                        numbered_code = "\n".join(
                            f"{ln_no:4d} | {raw_lines[ln_no - 1]}" for ln_no in range(start_ln, end_ln + 1)
                        )
                        raw_symbols[sym_id] = {
                            "symbol_id": sym_id,
                            "short_name": fn_name,
                            "class": current_class,
                            "file": rel_file,
                            "line_start": start_ln,
                            "line_end": end_ln,
                            "clean_body": "\n".join(clean_lines[start_ln - 1 : end_ln]),
                            "code": numbered_code,
                            "doc_annotations": doc_annots,
                        }
                        idx = end_ln
                        continue

                    scrub_top = re.sub(r"'([^'\\]|\\.)*'|\"([^\"\\]|\\.)*\"", '""', ln_clean)
                    brace_level += scrub_top.count("{") - scrub_top.count("}")
                    if current_class and brace_level <= class_brace_end and "}" in scrub_top:
                        current_class = None
                    idx += 1

            ep_meta_by_sym: dict[str, tuple[str, str, str, str]] = {}
            base_edges: list[PKGEdge] = []

            def _resolve_cb(short_cb: str, file_hint: str) -> str | None:
                cands = short_method_map.get(short_cb.lower(), [])
                if len(cands) == 1:
                    return cands[0]
                for c in cands:
                    if raw_symbols[c]["file"] == file_hint:
                        return c
                return cands[0] if cands else None

            for hb in hook_bindings:
                target_sym = _resolve_cb(str(hb["cb"]), str(hb["file"]))
                if not target_sym:
                    continue
                kind_str = str(hb["kind"])
                hook_str = str(hb["hook"])
                perm_str = str(hb["perm"])

                if kind_str == "rest":
                    auth = "unauthenticated" if perm_str in ("", "__return_true") else "authenticated"
                    ep_meta_by_sym[target_sym] = ("HTTP_REST", hook_str, auth, "comp_wp_external_hooks")
                    if perm_str and perm_str not in ("__return_true", "__return_false", "is_user_logged_in"):
                        perm_sym = _resolve_cb(perm_str, str(hb["file"]))
                        if perm_sym:
                            base_edges.append(
                                PKGEdge(target_sym, perm_sym, "DOMINATED_BY_MIDDLEWARE", str(hb["file"]), int(hb["line"]))
                            )
                    elif perm_str == "is_user_logged_in":
                        raw_symbols[target_sym].setdefault("extra_guards", []).append(
                            PKGGuardPredicate("is_user_logged_in()", "auth_presence", True, int(hb["line"]))
                        )
                elif kind_str in ("shortcode", "gutenberg_block"):
                    ep_meta_by_sym[target_sym] = ("WP_HOOK", hook_str, "contributor_or_public", "comp_wp_external_hooks")
                elif hook_str in scheduled_async_hooks or hook_str.endswith(("_cron", "_worker", "_job", "_sync")):
                    ep_meta_by_sym[target_sym] = ("RECONCILE_LOOP", hook_str, "internal_cron", "comp_wp_cron_workers")
                elif (
                    "nopriv_" in hook_str
                    or hook_str.startswith(("wc_ajax_", "woocommerce_api_"))
                    or hook_str in ("init", "wp_loaded", "template_redirect", "parse_request")
                ):
                    ep_meta_by_sym[target_sym] = ("WP_AJAX", hook_str, "unauthenticated", "comp_wp_external_hooks")
                else:
                    ep_meta_by_sym[target_sym] = ("WP_AJAX", hook_str, "authenticated", "comp_wp_external_hooks")

            # Pass 2: Extract State Accesses, Guards, & Intra-Plugin Call Graph
            pkg_symbols: dict[str, PKGSymbol] = {}
            for sym_id, meta in raw_symbols.items():
                body = str(meta["clean_body"])
                s_line = int(meta["line_start"])
                guards: list[PKGGuardPredicate] = list(meta.get("extra_guards") or [])
                accesses: list[PKGStateAccess] = []
                calls: list[str] = []

                for cap_m in _CAP_CHECK_RE.finditer(body):
                    fn, cap = cap_m.group(1), (cap_m.group(2) or "<dynamic>")
                    ln = s_line + body.count("\n", 0, cap_m.start())
                    line_txt = body.splitlines()[ln - s_line].strip()
                    enforced = not line_txt.startswith(fn)
                    guards.append(
                        PKGGuardPredicate(f"{fn}('{cap}')", "role_or_capability", enforced, ln, detail=cap)
                    )

                for nc_m in _NONCE_CHECK_RE.finditer(body):
                    fn, act = nc_m.group(1), (nc_m.group(2) or "<default>")
                    ln = s_line + body.count("\n", 0, nc_m.start())
                    line_txt = body.splitlines()[ln - s_line].strip()
                    enforced = True if fn != "wp_verify_nonce" else (not line_txt.startswith("wp_verify_nonce"))
                    guards.append(PKGGuardPredicate(f"{fn}('{act}')", "csrf_or_origin", enforced, ln))

                for own_m in _OWNERSHIP_CHECK_RE.finditer(body):
                    ln = s_line + body.count("\n", 0, own_m.start())
                    guards.append(
                        PKGGuardPredicate("caller_resource_owner_match", "tenant_or_owner_binding", True, ln)
                    )

                if "is_user_logged_in(" in body:
                    guards.append(PKGGuardPredicate("is_user_logged_in()", "auth_presence", True, s_line))

                for m_hlp in _WPDB_HELPER_METHOD_RE.finditer(body):
                    op_raw, has_pfx, raw_tbl = m_hlp.group(1).upper(), bool(m_hlp.group(2)), m_hlp.group(3)
                    tbl = f"wp_{raw_tbl}" if (has_pfx and not raw_tbl.startswith("wp_")) else raw_tbl
                    op = "INSERT" if op_raw in ("INSERT", "REPLACE") else op_raw
                    ln = s_line + body.count("\n", 0, m_hlp.start())
                    accesses.append(PKGStateAccess(tbl, "sql_table", op, ln))

                for m_prop in _WPDB_PROP_TABLE_RE.finditer(body):
                    op_raw, tbl = m_prop.group(1).upper(), f"wp_{m_prop.group(2)}"
                    op = "INSERT" if op_raw in ("INSERT", "REPLACE") else op_raw
                    ln = s_line + body.count("\n", 0, m_prop.start())
                    accesses.append(PKGStateAccess(tbl, "sql_table", op, ln))

                for m_sql in _SQL_DML_TABLE_RE.finditer(body):
                    verb = m_sql.group(1).upper().split()[0]
                    has_pfx, raw_tbl = bool(m_sql.group(2)), m_sql.group(3)
                    tbl = f"wp_{raw_tbl}" if (has_pfx and not raw_tbl.startswith("wp_")) else raw_tbl
                    op = "READ" if verb == "SELECT" else ("INSERT" if verb in ("INSERT", "REPLACE") else verb)
                    ln = s_line + body.count("\n", 0, m_sql.start())
                    accesses.append(PKGStateAccess(tbl, "sql_table", op, ln))

                for m_opt in _OPTION_CALL_RE.finditer(body):
                    fn = m_opt.group(1).lower()
                    key = m_opt.group(2) or f"<dynamic:${m_opt.group(3)}>"
                    op = "READ" if fn.startswith("get_") else ("DELETE" if fn.startswith("delete_") else "UPDATE")
                    ln = s_line + body.count("\n", 0, m_opt.start())
                    accesses.append(PKGStateAccess(f"wp_option:{key}", "kv_or_option", op, ln))

                for m_um in _USER_META_CALL_RE.finditer(body):
                    fn = m_um.group(1).lower()
                    key = m_um.group(2) or f"<dynamic:${m_um.group(3)}>"
                    op = "READ" if fn.startswith("get_") else ("DELETE" if "delete" in fn else "UPDATE")
                    ln = s_line + body.count("\n", 0, m_um.start())
                    accesses.append(PKGStateAccess(f"wp_usermeta:{key}", "kv_or_option", op, ln))

                for m_ur in _USER_ROLE_CALL_RE.finditer(body):
                    ln = s_line + body.count("\n", 0, m_ur.start())
                    accesses.append(PKGStateAccess("wp_users_and_roles", "sql_table", "UPDATE", ln))

                for m_pm in _POST_META_CALL_RE.finditer(body):
                    fn = m_pm.group(1).lower()
                    key = m_pm.group(2) or f"<dynamic:${m_pm.group(3)}>"
                    op = "READ" if fn.startswith("get_") else ("DELETE" if "delete" in fn else "UPDATE")
                    ln = s_line + body.count("\n", 0, m_pm.start())
                    accesses.append(PKGStateAccess(f"wp_postmeta:{key}", "kv_or_option", op, ln))

                for m_pw in _POST_MUTATION_CALL_RE.finditer(body):
                    fn = m_pw.group(1).lower()
                    op = "DELETE" if "delete" in fn else ("INSERT" if "insert" in fn else "UPDATE")
                    ln = s_line + body.count("\n", 0, m_pw.start())
                    accesses.append(PKGStateAccess("wp_posts_and_meta", "sql_table", op, ln))

                for m_fs in _FILE_OP_CALL_RE.finditer(body):
                    fn = m_fs.group(1).lower()
                    op = "DELETE" if "unlink" in fn or "delete" in fn else "UPDATE"
                    ln = s_line + body.count("\n", 0, m_fs.start())
                    accesses.append(PKGStateAccess("plugin_managed_files", "filesystem_store", op, ln))

                for m_async in _ASYNC_SCHEDULE_RE.finditer(body):
                    hook_q = m_async.group(1)
                    ln = s_line + body.count("\n", 0, m_async.start())
                    accesses.append(PKGStateAccess(f"async_hook:{hook_q}", "message_queue", "INSERT", ln))

                for call_m in re.finditer(r"(?:->|::|\b)([A-Za-z_][A-Za-z0-9_]*)\s*\(", body):
                    callee_short = call_m.group(1)
                    if callee_short.lower() == str(meta["short_name"]).lower():
                        continue
                    resolved_cal = _resolve_cb(callee_short, str(meta["file"]))
                    if resolved_cal and resolved_cal not in calls:
                        calls.append(resolved_cal)

                is_ep = sym_id in ep_meta_by_sym
                proto, route, auth, comp_id = ep_meta_by_sym.get(
                    sym_id, ("", "", "internal", "comp_wp_internal_domain")
                )
                if proto == "RECONCILE_LOOP" and route:
                    accesses.append(PKGStateAccess(f"async_hook:{route}", "message_queue", "READ", s_line))
                comp_files[comp_id].add(str(meta["file"]))
                sym_kind = "reconciler" if proto == "RECONCILE_LOOP" else ("method" if meta["class"] else "function")

                pkg_symbols[sym_id] = PKGSymbol(
                    symbol_id=sym_id,
                    component_id=comp_id,
                    language="php",
                    kind=sym_kind,
                    file=str(meta["file"]),
                    line_start=s_line,
                    line_end=int(meta["line_end"]),
                    is_entrypoint=(is_ep and proto != "RECONCILE_LOOP"),
                    entrypoint_protocol=proto,
                    entrypoint_route=route,
                    default_auth=auth,
                    guards=guards,
                    input_sources=[],
                    state_accesses=accesses,
                    calls=calls,
                    doc_annotations=meta["doc_annotations"],
                    code=str(meta["code"]),
                )

            final_components = [
                PKGComponent(c.component_id, c.kind, c.trust_level, sorted(comp_files[c.component_id]))
                for c in components
            ]
            entities, all_edges, eff_accesses = self.state_mapper.enrich_graph(
                components=final_components,
                symbols=pkg_symbols,
                base_edges=base_edges,
            )

            doc = PKGDocument(
                pkg_id=pkg_id,
                target_id=tid,
                provenance_hash=prov_hash,
                adapter_name=self.adapter_name,
                detected_stacks=["php", det.target_kind, *det.detected_surfaces],
                dependencies=det.composer_dependencies,
                components=final_components,
                symbols=pkg_symbols,
                state_entities=entities,
                edges=all_edges,
            )
            return doc, eff_accesses

    @staticmethod
    def synthesize_invariant_slices(
        pkg_store: PKGGraphStore,
        invariants: list[SecurityInvariant],
        *,
        plugin_slug: str,
        token_budget_per_slice: int = 4500,
    ) -> list[CompactSlice]:
        """Convert deviating PKG SecurityInvariants into blind, peer-contrasted CompactSlices for @analyst."""
        retriever = AdaptiveContextRetriever(pkg_store, blind_mode=True)
        seen_pairs: set[tuple[str, str]] = set()
        out_slices: list[CompactSlice] = []

        for inv in invariants:
            if not inv.deviating_symbols:
                continue
            for dev in inv.deviating_symbols:
                sym_id = str(dev.get("symbol_id") or "")
                key = (sym_id, inv.protected_entity_id)
                if not sym_id or key in seen_pairs:
                    continue
                seen_pairs.add(key)

                sym = pkg_store.get_symbol(sym_id)
                if sym is None:
                    continue

                ctx_bundle = retriever.retrieve_context(
                    focal_symbols=[sym_id],
                    entity_id=inv.protected_entity_id,
                    token_budget=token_budget_per_slice,
                )

                ep_kind = "rest_route" if sym.entrypoint_protocol == "HTTP_REST" else "wp_ajax"
                if sym.entrypoint_route.startswith("["):
                    ep_kind = "shortcode"
                elif sym.entrypoint_route.startswith("block:"):
                    ep_kind = "gutenberg_block"

                score = 92.0 if sym.default_auth == "unauthenticated" else 82.0
                if inv.category == "cross_component_trust":
                    score = min(98.0, score + 6.0)
                tier = "CRITICAL" if score >= 85.0 else "HIGH"

                code_blocks = [
                    {
                        "symbol": blk["symbol_id"],
                        "role": blk["relevance_role"],
                        "file": blk["file"],
                        "start_line": blk["line_start"],
                        "end_line": blk["line_end"],
                        "code": blk["code"],
                    }
                    for blk in ctx_bundle.included_blocks
                ]
                total_lines = sum(len(str(b["code"]).splitlines()) for b in code_blocks)

                raw_route = sym.entrypoint_route or sym.symbol_id
                action_clean = raw_route
                for pfx in ("wp_ajax_nopriv_", "wp_ajax_", "admin_post_nopriv_", "admin_post_", "wc_ajax_"):
                    if raw_route.startswith(pfx):
                        action_clean = raw_route[len(pfx) :]
                        break
                if raw_route.startswith("[") and raw_route.endswith("]"):
                    action_clean = raw_route[1:-1]

                digest = hashlib.sha256(f"{plugin_slug}|{sym_id}|{inv.invariant_id}".encode()).hexdigest()[:8]
                out_slices.append(
                    CompactSlice(
                        slice_id=f"SL-INV-{len(out_slices) + 1:03d}-{digest}",
                        plugin_slug=plugin_slug,
                        track="auth_priv_esc" if "filesystem" not in inv.protected_entity_id else "file_ops",
                        severity_tier=tier,
                        priority_score=score,
                        entrypoint={
                            "kind": ep_kind,
                            "hook_or_route": raw_route,
                            "action_name": action_clean,
                            "http_methods": ["GET", "POST"],
                            "default_auth": sym.default_auth,
                            "callback": sym.symbol_id,
                            "permission_callback": None,
                            "registered_file": sym.file,
                            "registered_line": sym.line_start,
                            "violated_pkg_invariant": inv.formal_statement,
                        },
                        call_chain=list(dev.get("call_chain") or [sym.symbol_id]),
                        reachable_sinks=[
                            {
                                "track": "auth_priv_esc",
                                "sink": f"mutate({inv.protected_entity_id})",
                                "line": sym.line_start,
                            }
                        ],
                        reachable_sources=[],
                        effective_guards={
                            "has_strong_capability": False,
                            "has_enforced_nonce": any(g.category == "csrf_or_origin" for g in sym.guards),
                            "invariant_id": inv.invariant_id,
                            "invariant_provenance": inv.provenance_tier,
                            "peer_support_ratio": inv.peer_support_ratio,
                        },
                        static_risk_flags=[
                            f"PKG_INVARIANT_DEVIATION:{inv.category.upper()}",
                            f"MISSING_PREDICATE:{inv.required_predicate}",
                        ],
                        code_blocks=code_blocks,
                        total_code_lines=total_lines,
                        expandable_callees=list(ctx_bundle.deferred_neighbors),
                    )
                )

        out_slices.sort(key=lambda s: (-s.priority_score, s.slice_id))
        return out_slices
