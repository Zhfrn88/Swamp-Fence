"""Loopback-locked HTTP client with multi-actor WordPress session & nonce management."""

from __future__ import annotations

import hashlib
import http.cookiejar
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from typing import Any

from ..errors import LabError, ScopeViolationError
from ..lab.config import LabConfig, assert_loopback_host

SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-sf-lab-secret",
        "x-wp-nonce",
    }
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never auto-follow redirects so 301/302/303 responses are observed and never cross scope."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Scrub authentication cookies, lab telemetry secrets, and tokens before disk storage."""
    clean: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in SENSITIVE_HEADER_NAMES:
            digest = hashlib.sha256(v.encode("utf-8", errors="ignore")).hexdigest()[:12]
            clean[k] = f"[REDACTED sha256:{digest}]"
        else:
            clean[k] = v
    return clean


def _encode_multipart(
    fields: dict[str, str],
    files: dict[str, tuple[str, bytes, str]],
) -> tuple[str, bytes]:
    """Build standard multipart/form-data body using pure Python stdlib."""
    boundary = f"----SwampFenceBoundary{uuid.uuid4().hex}"
    chunks: list[bytes] = []

    for name, val in fields.items():
        chunks.append(f"--{boundary}\r\n".encode("utf-8"))
        chunks.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode("utf-8"))
        chunks.append(f"{val}\r\n".encode("utf-8"))

    for field_name, (filename, content, mime_type) in files.items():
        safe_name = filename.replace('"', "_")
        chunks.append(f"--{boundary}\r\n".encode("utf-8"))
        chunks.append(
            f'Content-Disposition: form-data; name="{field_name}"; filename="{safe_name}"\r\n'.encode("utf-8")
        )
        chunks.append(f"Content-Type: {mime_type}\r\n\r\n".encode("utf-8"))
        chunks.append(content)
        chunks.append(b"\r\n")

    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    return f"multipart/form-data; boundary={boundary}", b"".join(chunks)


@dataclass(frozen=True)
class HttpProbeResponse:
    """Immutable, redacted record of a local HTTP verification request & response."""

    trace_id: str | None
    actor: str
    method: str
    url: str
    status_code: int
    elapsed_ms: int
    request_headers_redacted: dict[str, str]
    response_headers_redacted: dict[str, str]
    body_text: str
    body_sha256: str
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "actor": self.actor,
            "method": self.method,
            "url": self.url,
            "status_code": self.status_code,
            "elapsed_ms": self.elapsed_ms,
            "request_headers_redacted": dict(self.request_headers_redacted),
            "response_headers_redacted": dict(self.response_headers_redacted),
            "body_sha256": self.body_sha256,
            "body_preview": self.body_text[:4000],
            "truncated": self.truncated,
        }


@dataclass
class GuardedLocalClient:
    """Zero-bypass HTTP client strictly confined to the local Docker WordPress loopback port."""

    config: LabConfig = field(default_factory=LabConfig)
    timeout_sec: float = 20.0
    max_response_bytes: int = 1_048_576  # 1 MiB cap

    def __post_init__(self) -> None:
        self._cookie_jars: dict[str, http.cookiejar.CookieJar] = {}
        self._authenticated_roles: set[str] = set()

    def invalidate_sessions(self) -> None:
        """Clear cached cookies after a database snapshot reset."""
        self._cookie_jars.clear()
        self._authenticated_roles.clear()

    def _validate_target_url(self, path_or_url: str) -> str:
        """Enforce strict loopback host + exact configured WordPress lab port."""
        if path_or_url.startswith("/"):
            full_url = f"{self.config.base_url}{path_or_url}"
        elif path_or_url.startswith(("http://", "https://")):
            full_url = path_or_url
        else:
            full_url = f"{self.config.base_url}/{path_or_url.lstrip('/')}"

        parsed = urllib.parse.urlsplit(full_url)
        if parsed.scheme != "http":
            raise ScopeViolationError(
                f"Swamp Fence hanya mengizinkan skema http loopback lokal, ditolak: {full_url!r}"
            )
        if not parsed.hostname:
            raise ScopeViolationError(f"URL tanpa hostname ditolak: {full_url!r}")

        assert_loopback_host(parsed.hostname)

        effective_port = parsed.port or 80
        if effective_port != self.config.wp_port:
            raise ScopeViolationError(
                f"Port {effective_port} di luar port lab yang diizinkan ({self.config.wp_port}): {full_url!r}"
            )
        return full_url

    def _get_opener(self, actor: str) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
        if actor == "unauthenticated":
            # Fresh ephemeral jar per call so unauthenticated requests never leak prior cookies
            ephemeral_jar = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(ephemeral_jar),
                _NoRedirectHandler(),
            )
            return opener, ephemeral_jar

        jar = self._cookie_jars.get(actor)
        if jar is None:
            jar = http.cookiejar.CookieJar()
            self._cookie_jars[actor] = jar
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(jar),
            _NoRedirectHandler(),
        )
        return opener, jar

    def ensure_authenticated(self, actor: str) -> None:
        """Log in a standardized lab role via /wp-login.php and verify session cookie issuance."""
        if actor == "unauthenticated":
            return
        if actor in self._authenticated_roles:
            return

        actors_doc = self.config.load_actors()
        profile = actors_doc.get("actors", {}).get(actor)
        if not isinstance(profile, dict) or not profile.get("login") or not profile.get("password"):
            raise LabError(f"Kredensial lab untuk aktor {actor!r} tidak tersedia di actors.json.")

        opener, jar = self._get_opener(actor)
        login_url = self._validate_target_url("/wp-login.php")

        # WordPress checks testcookie presence on login submission
        jar.set_cookie(
            http.cookiejar.Cookie(
                version=0,
                name="wordpress_test_cookie",
                value="WP%20Cookie%20check",
                port=None,
                port_specified=False,
                domain=self.config.wp_host,
                domain_specified=False,
                domain_initial_dot=False,
                path="/",
                path_specified=True,
                secure=False,
                expires=None,
                discard=True,
                comment=None,
                comment_url=None,
                rest={},
            )
        )

        form_bytes = urllib.parse.urlencode(
            {
                "log": str(profile["login"]),
                "pwd": str(profile["password"]),
                "wp-submit": "Log In",
                "redirect_to": f"{self.config.base_url}/wp-admin/",
                "testcookie": "1",
            }
        ).encode("utf-8")

        req = urllib.request.Request(
            login_url,
            data=form_bytes,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "SwampFence-LocalOracle/0.1",
            },
        )
        try:
            with opener.open(req, timeout=self.timeout_sec) as resp:
                resp.read(4096)
        except urllib.error.HTTPError as exc:
            # 302 Redirect on successful login lands here because _NoRedirectHandler blocks auto-follow
            if exc.code not in (200, 301, 302, 303):
                raise LabError(f"Login gagal untuk aktor {actor!r} (HTTP {exc.code})") from exc
        except urllib.error.URLError as exc:
            raise LabError(f"Tidak dapat menghubungi WordPress lab di {login_url}: {exc}") from exc

        logged_in = any(c.name.startswith("wordpress_logged_in_") for c in jar)
        if not logged_in:
            raise LabError(
                f"WordPress tidak menerbitkan cookie wordpress_logged_in_* untuk aktor {actor!r}. "
                "Pastikan database sinkron dengan actors.json."
            )
        self._authenticated_roles.add(actor)

    def send_probe(
        self,
        *,
        actor: str = "unauthenticated",
        method: str = "GET",
        path: str = "/",
        query: dict[str, Any] | None = None,
        form: dict[str, Any] | None = None,
        json_body: Any | None = None,
        multipart_files: dict[str, tuple[str, bytes, str]] | None = None,
        headers: dict[str, str] | None = None,
        traced: bool = True,
        trace_id: str | None = None,
    ) -> HttpProbeResponse:
        """Send a scope-guarded local HTTP request with optional white-box MU-plugin tracing."""
        self.ensure_authenticated(actor)
        url = self._validate_target_url(path)

        if query:
            flat_q = {str(k): str(v) for k, v in query.items() if v is not None}
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{urllib.parse.urlencode(flat_q)}"

        method_up = method.upper().strip()
        req_headers: dict[str, str] = {
            "User-Agent": "SwampFence-LocalOracle/0.1",
            "Accept": "*/*",
        }
        if headers:
            for hk, hv in headers.items():
                req_headers[str(hk)] = str(hv)

        active_trace_id: str | None = None
        if traced:
            active_trace_id = trace_id or f"sf_{uuid.uuid4().hex[:20]}"
            if not re.match(r"^[A-Za-z0-9_-]{6,64}$", active_trace_id):
                raise ValueError(f"Format trace_id tidak valid: {active_trace_id!r}")
            req_headers["X-SF-Trace-Id"] = active_trace_id
            req_headers["X-SF-Lab-Secret"] = self.config.load_lab_secret()

        body_bytes: bytes | None = None
        if multipart_files:
            str_fields = {str(k): str(v) for k, v in (form or {}).items() if v is not None}
            ctype, body_bytes = _encode_multipart(str_fields, multipart_files)
            req_headers["Content-Type"] = ctype
        elif json_body is not None:
            body_bytes = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif form is not None:
            str_fields = {str(k): str(v) for k, v in form.items() if v is not None}
            body_bytes = urllib.parse.urlencode(str_fields).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

        opener, jar = self._get_opener(actor)
        req = urllib.request.Request(url, data=body_bytes, method=method_up, headers=req_headers)

        start_ns = time.perf_counter_ns()
        status_code = 0
        resp_headers_raw: dict[str, str] = {}
        raw_data = b""

        try:
            with opener.open(req, timeout=self.timeout_sec) as resp:
                status_code = int(resp.getcode() or 200)
                resp_headers_raw = {k: v for k, v in resp.headers.items()}
                raw_data = resp.read(self.max_response_bytes + 1)
        except urllib.error.HTTPError as exc:
            status_code = int(exc.code)
            resp_headers_raw = {k: v for k, v in exc.headers.items()} if exc.headers else {}
            raw_data = exc.read(self.max_response_bytes + 1) if exc.fp else b""
        except urllib.error.URLError as exc:
            raise LabError(f"Request lokal gagal ke {url}: {exc}") from exc

        elapsed_ms = int((time.perf_counter_ns() - start_ns) / 1_000_000)
        truncated = len(raw_data) > self.max_response_bytes
        if truncated:
            raw_data = raw_data[: self.max_response_bytes]

        # Include cookie indicator in recorded headers before redaction so evidence proves auth context
        sent_headers = dict(req.header_items())
        if any(True for _ in jar) and "Cookie" not in sent_headers and actor != "unauthenticated":
            sent_headers["Cookie"] = f"actor_session={actor}"

        body_sha256 = hashlib.sha256(raw_data).hexdigest()
        body_text = raw_data.decode("utf-8", errors="replace")

        return HttpProbeResponse(
            trace_id=active_trace_id,
            actor=actor,
            method=method_up,
            url=url,
            status_code=status_code,
            elapsed_ms=elapsed_ms,
            request_headers_redacted=redact_headers(sent_headers),
            response_headers_redacted=redact_headers(resp_headers_raw),
            body_text=body_text,
            body_sha256=body_sha256,
            truncated=truncated,
        )

    def harvest_actor_nonce(
        self,
        *,
        actor: str,
        page_path: str,
        extract_regex: str,
    ) -> str | None:
        """Fetch a page accessible to `actor` (untraced) and extract a legitimately exposed nonce."""
        resp = self.send_probe(actor=actor, method="GET", path=page_path, traced=False)
        if resp.status_code >= 400:
            return None
        match = re.search(extract_regex, resp.body_text)
        if not match:
            return None
        return match.group(1) if match.lastindex and match.lastindex >= 1 else match.group(0)
