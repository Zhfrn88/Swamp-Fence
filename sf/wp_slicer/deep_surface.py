"""Deterministic cross-file PHP/JS surface correlation, risk ranking, and white-box excerpt extraction."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

_SKIP_DIRS = frozenset({".git", "node_modules", "__pycache__", ".svn", "vendor"})

_JS_ACTION_RE = re.compile(r"""(?<![A-Za-z0-9_$])['"]?action['"]?\s*[:=]\s*['"]([A-Za-z0-9_:-]{3,80})['"]""")
_JS_REST_RE = re.compile(r"""['"](/wp-json/[A-Za-z0-9_./{}-]{3,120})['"]""")
_JS_APIFETCH_RE = re.compile(r"""apiFetch\s*\(\s*\{[^}]*?path\s*:\s*['"]([^'"]{3,120})['"]""", re.DOTALL)
_JS_NONCE_KEY_RE = re.compile(r"""\b(security|_wpnonce|nonce|X-WP-Nonce|ajax_nonce)\b""")
_JS_AJAX_HINT_RE = re.compile(r"""admin-ajax\.php|ajaxurl|apiFetch|\$\.(?:ajax|post|get)\b|fetch\s*\(""", re.IGNORECASE)


def extract_js_surface_contracts(plugin_dir: Path, *, max_file_bytes: int = 350_000) -> list[dict[str, Any]]:
    """Scan plugin JavaScript/TypeScript files to recover exact AJAX action names, REST routes, and nonce keys."""
    root = Path(plugin_dir).resolve()
    if not root.is_dir():
        return []

    contracts: list[dict[str, Any]] = []
    for fp in sorted(root.rglob("*")):
        if not fp.is_file() or fp.suffix.lower() not in (".js", ".ts"):
            continue
        rel = fp.relative_to(root).as_posix()
        if any(part.lower() in _SKIP_DIRS for part in rel.split("/")[:-1]):
            continue
        try:
            if fp.stat().st_size > max_file_bytes:
                continue
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if not _JS_AJAX_HINT_RE.search(text) and "/wp-json/" not in text:
            continue

        actions = sorted({m.group(1) for m in _JS_ACTION_RE.finditer(text)})
        routes = sorted(
            {m.group(1) for m in _JS_REST_RE.finditer(text)}
            | {m.group(1) for m in _JS_APIFETCH_RE.finditer(text)}
        )
        nonce_keys = sorted({m.group(1) for m in _JS_NONCE_KEY_RE.finditer(text)})

        if actions or routes:
            contracts.append(
                {
                    "file": rel,
                    "ajax_actions": actions[:40],
                    "rest_routes": routes[:30],
                    "nonce_param_hints": nonce_keys[:15],
                }
            )
    return contracts


def correlate_hook_trust_boundaries(ast_inventory: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Correlate `do_action`/`apply_filters` producers with `add_action`/`add_filter` listeners and sinks."""
    if not isinstance(ast_inventory, dict):
        return []
    hook_graph = ast_inventory.get("hook_graph")
    symbols = ast_inventory.get("symbols") or {}
    if not isinstance(hook_graph, dict):
        return []

    correlations: list[dict[str, Any]] = []
    for hook_name, meta in sorted(hook_graph.items()):
        if not isinstance(meta, dict):
            continue
        emitters = list(meta.get("emitters") or [])
        listeners = list(meta.get("listeners") or [])
        if not emitters and not listeners:
            continue

        listener_sinks: list[dict[str, Any]] = []
        listener_caps: list[str] = []
        for ls in listeners:
            cb = str(ls.get("callback") or "")
            srec = symbols.get(cb) or {}
            for snk in srec.get("sinks") or []:
                listener_sinks.append({"callback": cb, "file": ls.get("file"), **snk})
            for gd in srec.get("guards") or []:
                if gd.get("kind") == "capability" and gd.get("enforced", True):
                    listener_caps.append(str(gd.get("capability") or "<dynamic>"))

        emitter_caps: list[str] = []
        for em in emitters:
            esym = str(em.get("emitter") or "")
            erec = symbols.get(esym) or {}
            for gd in erec.get("guards") or []:
                if gd.get("kind") == "capability" and gd.get("enforced", True):
                    emitter_caps.append(str(gd.get("capability") or "<dynamic>"))

        # Surface internal cross-file flows, especially when listeners mutate state or filters control access
        is_cross_file_sink = bool(emitters and listeners and listener_sinks)
        is_cap_filter = meta.get("kind") == "filter" and any(
            tok in hook_name.lower() for tok in ("cap", "perm", "auth", "role", "access", "allow", "can_")
        )
        if not is_cross_file_sink and not is_cap_filter and not (emitters and listener_sinks):
            continue

        correlations.append(
            {
                "hook": hook_name,
                "kind": meta.get("kind"),
                "boundary_pattern": "FILTER_CAPABILITY_CONTROL" if is_cap_filter else "CROSS_FILE_HOOK_CHAIN",
                "emitters": emitters[:8],
                "listeners": listeners[:12],
                "emitter_capabilities": sorted(set(emitter_caps)),
                "listener_capabilities": sorted(set(listener_caps)),
                "listener_sinks": listener_sinks[:12],
            }
        )

    correlations.sort(
        key=lambda c: (
            0 if c["boundary_pattern"] == "FILTER_CAPABILITY_CONTROL" else 1,
            -len(c["listener_sinks"]),
            c["hook"],
        )
    )
    return correlations[:80]


def rank_files_by_risk(
    files_inventory: list[dict[str, Any]],
    ast_inventory: dict[str, Any] | None,
    js_contracts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Score every PHP/JS file so deep autonomous research audits high-risk files first (never alphabetically)."""
    file_scores: dict[str, float] = {}
    file_reasons: dict[str, list[str]] = {}

    def _bump(rel_path: str, pts: float, reason: str) -> None:
        if not rel_path:
            return
        file_scores[rel_path] = file_scores.get(rel_path, 0.0) + pts
        reasons = file_reasons.setdefault(rel_path, [])
        if reason not in reasons and len(reasons) < 6:
            reasons.append(reason)

    if isinstance(ast_inventory, dict):
        for ep in ast_inventory.get("entrypoints") or []:
            rf = str(ep.get("registered_file") or "")
            if str(ep.get("default_auth") or "") == "unauthenticated":
                _bump(rf, 35.0, f"unauth_ep:{ep.get('hook_or_route')}")
            else:
                _bump(rf, 18.0, f"ep:{ep.get('hook_or_route')}")

        for sym in (ast_inventory.get("symbols") or {}).values():
            f = str(sym.get("file") or "")
            sinks = sym.get("sinks") or []
            sources = sym.get("sources") or []
            nonces = sym.get("nonce_generators") or []
            for snk in sinks:
                trk = str(snk.get("track") or "")
                if trk in ("code_exec", "deserialization", "sqli", "file_ops"):
                    _bump(f, 22.0 if not snk.get("is_prepared") else 4.0, f"sink:{trk}")
                elif trk in ("auth_priv_esc", "ssrf_or_redirect", "data_exposure", "xss_echo"):
                    _bump(f, 15.0, f"sink:{trk}")
                else:
                    _bump(f, 8.0, f"sink:{trk}")
            if sources:
                _bump(f, 6.0, "user_input")
            if nonces:
                _bump(f, 8.0, "nonce_mint")

    for jc in js_contracts:
        _bump(
            str(jc.get("file") or ""),
            20.0 + len(jc.get("ajax_actions") or []) * 2.0 + len(jc.get("rest_routes") or []) * 3.0,
            "js_endpoint_caller",
        )

    ranked: list[dict[str, Any]] = []
    for item in files_inventory:
        rel = str(item.get("file") or "")
        ext = str(item.get("ext") or "")
        if ext not in (".php", ".inc", ".phtml", ".js", ".ts"):
            continue
        low = rel.lower()
        base_pts = file_scores.get(rel, 1.0)
        if ext == ".php" and base_pts <= 1.0 and int(item.get("lines") or 0) > 20:
            if any(tok in low for tok in ("ajax", "rest", "api", "admin", "upload", "import", "export", "auth", "user", "addon", "cron")):
                base_pts += 12.0
                file_reasons.setdefault(rel, []).append("filename_surface_hint")
        ranked.append(
            {
                "file": rel,
                "ext": ext,
                "lines": int(item.get("lines") or 0),
                "risk_score": round(base_pts, 1),
                "reasons": file_reasons.get(rel, []),
            }
        )

    ranked.sort(key=lambda r: (-float(r["risk_score"]), -int(r["lines"]), str(r["file"])))
    return ranked


def extract_telemetry_blocking_excerpts(
    plugin_dir: Path,
    plugin_slug: str,
    telemetry_summary: dict[str, Any],
    *,
    radius_lines: int = 16,
    max_excerpts: int = 4,
) -> list[dict[str, Any]]:
    """Read exact plugin PHP lines around runtime capability/nonce checks and errors to guide next-round diagnosis."""
    root = Path(plugin_dir).resolve()
    if not root.is_dir() or not isinstance(telemetry_summary, dict):
        return []

    prefix = f"wp-content/plugins/{plugin_slug}/"
    targets: list[tuple[str, str, int]] = []

    def _collect_loc(label: str, where_raw: Any) -> None:
        where_s = str(where_raw or "").strip()
        if ":" not in where_s:
            return
        file_part, line_part = where_s.rsplit(":", 1)
        if not line_part.isdigit():
            return
        norm = file_part.replace("\\", "/")
        if prefix in norm:
            rel = norm.split(prefix, 1)[1]
        else:
            rel = norm.lstrip("./")
        targets.append((label, rel, int(line_part)))

    for cc in telemetry_summary.get("capability_checks") or []:
        if isinstance(cc, dict):
            _collect_loc(f"cap_check:{cc.get('cap')}(granted={cc.get('granted')})", cc.get("where"))
    for nc in telemetry_summary.get("nonce_checks") or []:
        if isinstance(nc, dict):
            _collect_loc(f"nonce_check:{nc.get('action')}(valid={nc.get('valid')})", nc.get("where"))
    for sq in telemetry_summary.get("plugin_sql_sample") or []:
        if isinstance(sq, dict):
            _collect_loc("plugin_sql", sq.get("where"))
    for mu in telemetry_summary.get("mutations") or []:
        if isinstance(mu, dict) and isinstance(mu.get("caller"), dict):
            c = mu["caller"]
            _collect_loc(f"mutation:{mu.get('kind')}", f"{c.get('file')}:{c.get('line')}")

    excerpts: list[dict[str, Any]] = []
    seen_spans: set[tuple[str, int]] = set()
    for label, rel, line_no in targets:
        if len(excerpts) >= max_excerpts:
            break
        bucket = (rel, line_no // max(1, radius_lines))
        if bucket in seen_spans:
            continue
        cand = (root / rel).resolve()
        try:
            cand.relative_to(root)
        except ValueError:
            continue
        if not cand.is_file():
            continue
        try:
            all_lines = cand.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        if not all_lines or line_no < 1:
            continue
        seen_spans.add(bucket)
        s = max(1, line_no - radius_lines)
        e = min(len(all_lines), line_no + radius_lines)
        snippet = "\n".join(f"{idx:4d}{' >' if idx == line_no else '  '} | {all_lines[idx - 1]}" for idx in range(s, e + 1))
        excerpts.append({"trigger": label, "file": rel, "line": line_no, "snippet": snippet})

    return excerpts
