"""White-box MU-plugin trace reader and authoritative WordPress state-diff engine."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..errors import TelemetryError


def _token_outside_string_literal(sql: str, token: str) -> bool:
    """Return True when `token` occurs in `sql` outside any single/double-quoted literal.

    A value substituted by `$wpdb->prepare()` always lands inside a quoted literal (or is cast for
    `%d`), so an occurrence *outside* quotes proves raw concatenation - which is what allows numeric,
    `ORDER BY`, and other quote-free injection payloads to be detected.
    """
    if not token:
        return False
    i = 0
    n = len(sql)
    quote = ""
    while i < n:
        ch = sql[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if sql.startswith(token, i):
            return True
        i += 1
    return False


@dataclass(frozen=True)
class RequestTrace:
    """Structured white-box execution trace emitted by `sf-telemetry.php`."""

    trace_id: str
    elapsed_ms: int
    http_method: str
    http_uri: str
    http_status: int
    actor_init: dict[str, Any]
    actor_shutdown: dict[str, Any]
    route: dict[str, Any]
    capability_checks: list[dict[str, Any]]
    nonce_checks: list[dict[str, Any]]
    sql_queries: list[dict[str, Any]]
    db_last_error: str
    mutations: list[dict[str, Any]]
    auth_events: list[dict[str, Any]]
    php_errors: list[dict[str, Any]]
    fatal_error: dict[str, Any] | None
    raw: dict[str, Any] = field(repr=False)
    outbound_http: list[dict[str, Any]] = field(default_factory=list)
    redirects: list[dict[str, Any]] = field(default_factory=list)
    emails: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RequestTrace:
        if not isinstance(data, dict) or not data.get("trace_id"):
            raise TelemetryError("Payload RequestTrace tidak valid atau tanpa trace_id.")
        http_blk = data.get("http") if isinstance(data.get("http"), dict) else {}
        return cls(
            trace_id=str(data["trace_id"]),
            elapsed_ms=int(data.get("elapsed_ms") or 0),
            http_method=str(http_blk.get("method") or "GET"),
            http_uri=str(http_blk.get("uri") or "/"),
            http_status=int(http_blk.get("status_code") or 200),
            actor_init=dict(data.get("actor_init") or {"id": 0, "login": "", "roles": []}),
            actor_shutdown=dict(data.get("actor_shutdown") or {"id": 0, "login": "", "roles": []}),
            route=dict(data.get("route") or {}),
            capability_checks=list(data.get("capability_checks") or []),
            nonce_checks=list(data.get("nonce_checks") or []),
            sql_queries=list(data.get("sql_queries") or []),
            db_last_error=str(data.get("db_last_error") or ""),
            mutations=list(data.get("mutations") or []),
            auth_events=list(data.get("auth_events") or []),
            php_errors=list(data.get("php_errors") or []),
            fatal_error=data.get("fatal_error") if isinstance(data.get("fatal_error"), dict) else None,
            raw=data,
            outbound_http=list(data.get("outbound_http") or []),
            redirects=list(data.get("redirects") or []),
            emails=list(data.get("emails") or []),
        )

    def plugin_capability_checks(self, plugin_slug: str | None = None) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for item in self.capability_checks:
            caller = item.get("caller")
            if not isinstance(caller, dict):
                continue
            if caller.get("origin") != "plugin":
                continue
            if plugin_slug and caller.get("slug") != plugin_slug:
                continue
            out.append(item)
        return out

    def any_valid_nonce(self, plugin_slug: str | None = None) -> bool:
        for item in self.nonce_checks:
            if not item.get("valid"):
                continue
            if plugin_slug:
                caller = item.get("caller")
                if isinstance(caller, dict) and caller.get("slug") not in (None, plugin_slug):
                    continue
            return True
        return False

    def had_failed_nonce_checks(self) -> bool:
        return any(not bool(item.get("valid")) for item in self.nonce_checks)

    def had_auth_elevation(self) -> tuple[bool, str]:
        """Detect unexpected user identity switch or set_auth_cookie invocation."""
        init_id = int(self.actor_init.get("id") or 0)
        end_id = int(self.actor_shutdown.get("id") or 0)

        if self.auth_events:
            target_ids = sorted({int(ev.get("user_id") or 0) for ev in self.auth_events})
            for uid in target_ids:
                if uid > 0 and uid != init_id:
                    return True, f"set_auth_cookie_for_uid:{uid}"

        if end_id > 0 and end_id != init_id:
            end_roles = ",".join(sorted(str(r) for r in (self.actor_shutdown.get("roles") or [])))
            return True, f"actor_switched:{init_id}->{end_id}({end_roles})"

        return False, ""

    def detect_sql_structure_anomaly(
        self,
        canary_tokens: list[str],
        *,
        plugin_slug: str | None = None,
        baseline_had_db_error: bool = False,
    ) -> tuple[bool, list[str]]:
        """Check plugin SQL queries for unescaped single/double quote canary breakout or new DB syntax errors."""
        signals: list[str] = []

        if self.db_last_error and not baseline_had_db_error:
            signals.append(f"mariadb_error:{self.db_last_error[:180]}")

        for q in self.sql_queries:
            caller = q.get("caller") if isinstance(q.get("caller"), dict) else {}
            if plugin_slug and caller.get("slug") != plugin_slug:
                continue
            sql_text = str(q.get("sql") or "")
            loc = f"{caller.get('file', '?')}:{caller.get('line', 0)}"

            for token in canary_tokens:
                if not token or token not in sql_text:
                    continue
                # If token embeds a quote delimiter (e.g. "1'SF_SQL_CANARY") and appears verbatim
                # without backslash escaping (\') or SQL doubled-quote escaping (''), input broke string context.
                if "'" in token:
                    escaped_bs = token.replace("'", "\\'")
                    escaped_dbl = token.replace("'", "''")
                    # Remove escaped occurrences first; if raw unescaped token still remains, it was concatenated raw
                    scrubbed = sql_text.replace(escaped_bs, "").replace(escaped_dbl, "")
                    if token in scrubbed:
                        signals.append(f"unescaped_single_quote_in_sql@{loc}")
                elif '"' in token:
                    escaped_bs = token.replace('"', '\\"')
                    escaped_dbl = token.replace('"', '""')
                    scrubbed = sql_text.replace(escaped_bs, "").replace(escaped_dbl, "")
                    if token in scrubbed:
                        signals.append(f"unescaped_double_quote_in_sql@{loc}")
                elif _token_outside_string_literal(sql_text, token):
                    # Quote-free payloads (numeric / ORDER BY / identifier context) cannot rely on quote
                    # breakout, so prove injection by the token landing outside a SQL string literal.
                    signals.append(f"canary_token_reached_raw_sql@{loc}")

        return (len(signals) > 0), signals

    def detect_redirect_or_ssrf(
        self,
        canary_urls: list[str],
        *,
        location_header: str = "",
    ) -> tuple[bool, list[str]]:
        """Detect unvalidated redirect targets or SSRF outbound HTTP invocations matching canary URLs."""
        signals: list[str] = []
        clean_canaries = [str(u).strip() for u in canary_urls if str(u).strip()]
        if not clean_canaries:
            return False, signals

        for redir in self.redirects:
            loc = str(redir.get("location") or "")
            for c in clean_canaries:
                if c in loc:
                    caller = redir.get("caller") or {}
                    where = f"{caller.get('file', '?')}:{caller.get('line', 0)}" if isinstance(caller, dict) else "?"
                    signals.append(f"wp_redirect_canary@{where}:{loc[:120]}")

        if location_header:
            for c in clean_canaries:
                if c in location_header:
                    signals.append(f"http_location_header_canary:{location_header[:120]}")

        for hreq in self.outbound_http:
            url = str(hreq.get("url") or "")
            for c in clean_canaries:
                if c in url:
                    caller = hreq.get("caller") or {}
                    where = f"{caller.get('file', '?')}:{caller.get('line', 0)}" if isinstance(caller, dict) else "?"
                    signals.append(f"outbound_ssrf_canary@{where}:{url[:120]}")

        return (len(signals) > 0), signals

    def compact_feedback_summary(self, *, plugin_slug: str = "") -> dict[str, Any]:
        """Compact, actionable white-box trace summary for iterative AI hypothesis refinement."""
        cap_summary = [
            {
                "cap": c.get("requested_cap"),
                "granted": bool(c.get("granted")),
                "where": (
                    f"{c['caller'].get('file')}:{c['caller'].get('line')}"
                    if isinstance(c.get("caller"), dict)
                    else "core"
                ),
            }
            for c in self.capability_checks[:20]
        ]
        nonce_summary = [
            {
                "source": n.get("source"),
                "action": n.get("action"),
                "present": bool(n.get("nonce_present")),
                "valid": bool(n.get("valid")),
                "where": (
                    f"{n['caller'].get('file')}:{n['caller'].get('line')}"
                    if isinstance(n.get("caller"), dict)
                    else "core"
                ),
            }
            for n in self.nonce_checks[:15]
        ]
        plugin_sql = [
            {
                "sql": str(q.get("sql") or "")[:240],
                "where": (
                    f"{q['caller'].get('file')}:{q['caller'].get('line')}"
                    if isinstance(q.get("caller"), dict)
                    else "?"
                ),
            }
            for q in self.sql_queries[:15]
            if not plugin_slug or (isinstance(q.get("caller"), dict) and q["caller"].get("slug") == plugin_slug)
        ]
        return {
            "trace_id": self.trace_id,
            "http_status": self.http_status,
            "route": self.route,
            "actor_init": self.actor_init,
            "actor_shutdown": self.actor_shutdown,
            "capability_checks": cap_summary,
            "nonce_checks": nonce_summary,
            "plugin_sql_count": len(plugin_sql),
            "plugin_sql_sample": plugin_sql[:6],
            "db_last_error": self.db_last_error[:300],
            "mutations": self.mutations[:20],
            "outbound_http": self.outbound_http[:10],
            "redirects": self.redirects[:10],
            "emails": self.emails[:10],
            "php_errors": self.php_errors[:8],
            "fatal_error": self.fatal_error,
        }


class TelemetryReader:
    """Reads atomic trace JSON files from the shared host-container runtime directory."""

    def __init__(self, traces_dir: Path, *, wait_timeout_sec: float = 2.0) -> None:
        self.traces_dir = Path(traces_dir)
        self.wait_timeout_sec = wait_timeout_sec

    def read_trace(self, trace_id: str) -> RequestTrace:
        trace_file = self.traces_dir / f"{trace_id}.json"
        deadline = time.monotonic() + self.wait_timeout_sec

        while not trace_file.is_file():
            if time.monotonic() >= deadline:
                raise TelemetryError(
                    f"File telemetri MU-plugin tidak ditemukan untuk trace_id={trace_id!r} di {trace_file}. "
                    "Pastikan SF_LAB_SECRET sinkron dan sf-telemetry.php terpasang di mu-plugins."
                )
            time.sleep(0.05)

        try:
            raw_text = trace_file.read_text(encoding="utf-8")
            payload = json.loads(raw_text)
        except (OSError, json.JSONDecodeError) as exc:
            raise TelemetryError(f"Gagal membaca trace JSON {trace_file}: {exc}") from exc

        return RequestTrace.from_dict(payload)


@dataclass(frozen=True)
class StateDiff:
    """Authoritative database & filesystem delta between pre-probe and post-probe snapshots."""

    users_added: list[dict[str, Any]]
    users_deleted: list[int]
    user_privilege_changes: list[dict[str, Any]]
    options_added: dict[str, str]
    options_modified: dict[str, dict[str, str]]
    options_deleted: list[str]
    watched_options_changed: dict[str, dict[str, Any]]
    posts_added: list[int]
    posts_modified: list[int]
    posts_deleted: list[int]
    uploads_added: list[str]
    uploads_modified: list[str]
    uploads_deleted: list[str]
    exec_files_added: list[str]
    exec_files_modified: list[str]
    exec_files_deleted: list[str]
    custom_tables_mutated: list[str] = field(default_factory=list)

    @property
    def has_any_mutation(self) -> bool:
        return any(
            (
                self.users_added,
                self.users_deleted,
                self.user_privilege_changes,
                self.options_added,
                self.options_modified,
                self.options_deleted,
                self.watched_options_changed,
                self.posts_added,
                self.posts_modified,
                self.posts_deleted,
                self.custom_tables_mutated,
                self.uploads_added,
                self.uploads_modified,
                self.uploads_deleted,
                self.exec_files_added,
                self.exec_files_modified,
                self.exec_files_deleted,
            )
        )

    @property
    def has_db_mutation(self) -> bool:
        return any(
            (
                self.users_added,
                self.users_deleted,
                self.user_privilege_changes,
                self.options_added,
                self.options_modified,
                self.options_deleted,
                self.watched_options_changed,
                self.posts_added,
                self.posts_modified,
                self.posts_deleted,
                self.custom_tables_mutated,
            )
        )

    @property
    def has_filesystem_mutation(self) -> bool:
        return any(
            (
                self.uploads_added,
                self.uploads_modified,
                self.uploads_deleted,
                self.exec_files_added,
                self.exec_files_modified,
                self.exec_files_deleted,
            )
        )

    def structural_signature(self) -> str:
        """Deterministic hash of mutated keys/entities (ignoring volatile IDs/timestamps) for replay matching."""
        canonical = {
            "users_added_roles": sorted(
                ",".join(u.get("roles", [])) for u in self.users_added
            ),
            "users_deleted_count": len(self.users_deleted),
            "priv_changed_logins": sorted(c.get("login", "") for c in self.user_privilege_changes),
            "options_added": sorted(self.options_added.keys()),
            "options_modified": sorted(self.options_modified.keys()),
            "options_deleted": sorted(self.options_deleted),
            "watched_changed": sorted(self.watched_options_changed.keys()),
            "posts_added_count": len(self.posts_added),
            "posts_modified_ids": sorted(self.posts_modified),
            "posts_deleted_ids": sorted(self.posts_deleted),
            "custom_tables_mutated": sorted(self.custom_tables_mutated),
            "uploads_added": sorted(self.uploads_added),
            "uploads_deleted": sorted(self.uploads_deleted),
            "exec_added": sorted(self.exec_files_added),
            "exec_modified": sorted(self.exec_files_modified),
            "exec_deleted": sorted(self.exec_files_deleted),
        }
        encoded = json.dumps(canonical, sort_keys=True).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "has_any_mutation": self.has_any_mutation,
            "structural_signature": self.structural_signature(),
            "users_added": self.users_added,
            "users_deleted": self.users_deleted,
            "user_privilege_changes": self.user_privilege_changes,
            "options_added": self.options_added,
            "options_modified": self.options_modified,
            "options_deleted": self.options_deleted,
            "watched_options_changed": self.watched_options_changed,
            "posts_added": self.posts_added,
            "posts_modified": self.posts_modified,
            "posts_deleted": self.posts_deleted,
            "custom_tables_mutated": self.custom_tables_mutated,
            "uploads_added": self.uploads_added,
            "uploads_modified": self.uploads_modified,
            "uploads_deleted": self.uploads_deleted,
            "exec_files_added": self.exec_files_added,
            "exec_files_modified": self.exec_files_modified,
            "exec_files_deleted": self.exec_files_deleted,
        }


def _diff_file_maps(
    before_map: dict[str, dict[str, Any]],
    after_map: dict[str, dict[str, Any]],
) -> tuple[list[str], list[str], list[str]]:
    b_keys = set(before_map.keys())
    a_keys = set(after_map.keys())
    added = sorted(a_keys - b_keys)
    deleted = sorted(b_keys - a_keys)
    modified = sorted(
        k for k in (b_keys & a_keys) if before_map[k].get("sha256") != after_map[k].get("sha256")
    )
    return added, modified, deleted


def compute_state_diff(before: dict[str, Any], after: dict[str, Any]) -> StateDiff:
    """Compute exact authoritative delta between two `capture_state.php` JSON snapshots."""
    # 1. Users diff
    b_users: dict[str, dict[str, Any]] = before.get("users") or {}
    a_users: dict[str, dict[str, Any]] = after.get("users") or {}

    users_added = [a_users[uid] for uid in sorted(set(a_users.keys()) - set(b_users.keys()), key=int)]
    users_deleted = [int(uid) for uid in sorted(set(b_users.keys()) - set(a_users.keys()), key=int)]

    priv_changes: list[dict[str, Any]] = []
    for uid in sorted(set(b_users.keys()) & set(a_users.keys()), key=int):
        bu = b_users[uid]
        au = a_users[uid]
        changed_fields: dict[str, Any] = {}
        for fld in ("roles", "privileged_caps", "email", "pass_hash_sha256"):
            if bu.get(fld) != au.get(fld):
                changed_fields[fld] = {"before": bu.get(fld), "after": au.get(fld)}
        if changed_fields:
            priv_changes.append(
                {
                    "user_id": int(uid),
                    "login": str(au.get("login") or bu.get("login") or ""),
                    "changes": changed_fields,
                }
            )

    # 2. Options diff
    b_opts = (before.get("options") or {}).get("digests") or {}
    a_opts = (after.get("options") or {}).get("digests") or {}
    b_watched = (before.get("options") or {}).get("watched") or {}
    a_watched = (after.get("options") or {}).get("watched") or {}

    options_added = {
        k: str(a_opts[k].get("preview") or "")
        for k in sorted(set(a_opts.keys()) - set(b_opts.keys()))
    }
    options_deleted = sorted(set(b_opts.keys()) - set(a_opts.keys()))
    options_modified: dict[str, dict[str, str]] = {}
    for k in sorted(set(b_opts.keys()) & set(a_opts.keys())):
        if b_opts[k].get("sha256") != a_opts[k].get("sha256"):
            options_modified[k] = {
                "before_preview": str(b_opts[k].get("preview") or ""),
                "after_preview": str(a_opts[k].get("preview") or ""),
            }

    watched_changed: dict[str, dict[str, Any]] = {}
    for wk in sorted(set(b_watched.keys()) | set(a_watched.keys())):
        if b_watched.get(wk) != a_watched.get(wk):
            watched_changed[wk] = {"before": b_watched.get(wk), "after": a_watched.get(wk)}

    # 3. Posts diff
    b_posts: dict[str, dict[str, Any]] = before.get("posts") or {}
    a_posts: dict[str, dict[str, Any]] = after.get("posts") or {}
    posts_added = [int(pid) for pid in sorted(set(a_posts.keys()) - set(b_posts.keys()), key=int)]
    posts_deleted = [int(pid) for pid in sorted(set(b_posts.keys()) - set(a_posts.keys()), key=int)]
    posts_modified: list[int] = []
    for pid in sorted(set(b_posts.keys()) & set(a_posts.keys()), key=int):
        bp = b_posts[pid]
        ap = a_posts[pid]
        if any(
            bp.get(f) != ap.get(f)
            for f in ("status", "title", "content_sha256", "meta_sha256", "author")
        ):
            posts_modified.append(int(pid))

    # 4. Filesystem diff
    b_uploads = (before.get("files") or {}).get("uploads") or {}
    a_uploads = (after.get("files") or {}).get("uploads") or {}
    up_add, up_mod, up_del = _diff_file_maps(b_uploads, a_uploads)

    b_exec = (before.get("files") or {}).get("wp_content_exec") or {}
    a_exec = (after.get("files") or {}).get("wp_content_exec") or {}
    ex_add, ex_mod, ex_del = _diff_file_maps(b_exec, a_exec)

    # 5. Custom plugin SQL tables diff
    b_ctbl: dict[str, dict[str, Any]] = before.get("custom_tables") or {}
    a_ctbl: dict[str, dict[str, Any]] = after.get("custom_tables") or {}
    custom_mutated: list[str] = []
    for tname in sorted(set(b_ctbl.keys()) | set(a_ctbl.keys())):
        if b_ctbl.get(tname, {}).get("sha256") != a_ctbl.get(tname, {}).get("sha256"):
            custom_mutated.append(tname)

    return StateDiff(
        users_added=users_added,
        users_deleted=users_deleted,
        user_privilege_changes=priv_changes,
        options_added=options_added,
        options_modified=options_modified,
        options_deleted=options_deleted,
        watched_options_changed=watched_changed,
        posts_added=posts_added,
        posts_modified=posts_modified,
        posts_deleted=posts_deleted,
        uploads_added=up_add,
        uploads_modified=up_mod,
        uploads_deleted=up_del,
        exec_files_added=ex_add,
        exec_files_modified=ex_mod,
        exec_files_deleted=ex_del,
        custom_tables_mutated=custom_mutated,
    )
