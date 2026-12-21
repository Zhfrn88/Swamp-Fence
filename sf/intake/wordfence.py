"""Wordfence Intelligence v2 advisory SQLite index and PHP-compatible version comparator."""

from __future__ import annotations

import gzip
import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from ..errors import ScopeViolationError, SwampFenceError

ALLOWED_WORDFENCE_HOSTS = frozenset({"www.wordfence.com", "wordfence.com"})
# Wordfence Intelligence v2 was retired March 9, 2026 (HTTP 410 Gone); v3 requires Bearer API key.
WORDFENCE_SCANNER_FEED_URL = "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/scanner"
WORDFENCE_PRODUCTION_FEED_URL = "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production"

# PHP version_compare special token weights (release without suffix ranks at 0)
_SPECIAL_VERSION_WEIGHTS: dict[str, int] = {
    "dev": -6,
    "alpha": -5,
    "a": -5,
    "beta": -4,
    "b": -4,
    "rc": -3,
    "#": -2,
    "pl": 1,
    "p": 1,
}


def _tokenize_php_version(ver: str) -> list[str]:
    cleaned = re.sub(r"[_\-+]+", ".", (ver or "").strip())
    # Split transitions between digits and letters just like PHP canonicalize_version()
    cleaned = re.sub(r"([0-9]+)([A-Za-z#]+)", r"\1.\2", cleaned)
    cleaned = re.sub(r"([A-Za-z#]+)([0-9]+)", r"\1.\2", cleaned)
    return [tok for tok in cleaned.split(".") if tok != ""]


def _compare_php_tokens(t1: str, t2: str) -> int:
    t1_num = t1.isdigit()
    t2_num = t2.isdigit()
    if t1_num and t2_num:
        n1, n2 = int(t1), int(t2)
        return -1 if n1 < n2 else (1 if n1 > n2 else 0)

    if not t1_num and not t2_num:
        w1 = _SPECIAL_VERSION_WEIGHTS.get(t1.lower(), -7)
        w2 = _SPECIAL_VERSION_WEIGHTS.get(t2.lower(), -7)
        if w1 != w2:
            return -1 if w1 < w2 else 1
        return -1 if t1 < t2 else (1 if t1 > t2 else 0)

    # Number vs special string: in PHP version_compare, numeric segment > dev/alpha/beta/RC/#, but < pl/p
    if t1_num:
        w2 = _SPECIAL_VERSION_WEIGHTS.get(t2.lower(), -7)
        return 1 if 0 > w2 else -1
    w1 = _SPECIAL_VERSION_WEIGHTS.get(t1.lower(), -7)
    return -1 if w1 < 0 else 1


def php_version_compare(v1: str, v2: str) -> int:
    """Compare two WordPress/PHP version strings following PHP `version_compare()` semantics (-1, 0, 1)."""
    toks1 = _tokenize_php_version(v1)
    toks2 = _tokenize_php_version(v2)
    max_len = max(len(toks1), len(toks2))

    for idx in range(max_len):
        has1 = idx < len(toks1)
        has2 = idx < len(toks2)
        if has1 and has2:
            cmp_res = _compare_php_tokens(toks1[idx], toks2[idx])
            if cmp_res != 0:
                return cmp_res
        elif has1:
            rem = toks1[idx]
            if rem.isdigit():
                if int(rem) != 0:
                    return 1
            else:
                w = _SPECIAL_VERSION_WEIGHTS.get(rem.lower(), -7)
                return -1 if w < 0 else 1
        else:
            rem = toks2[idx]
            if rem.isdigit():
                if int(rem) != 0:
                    return -1
            else:
                w = _SPECIAL_VERSION_WEIGHTS.get(rem.lower(), -7)
                return 1 if w < 0 else -1

    return 0


def is_version_in_range(
    version: str,
    *,
    from_version: str = "*",
    from_inclusive: bool = True,
    to_version: str = "*",
    to_inclusive: bool = True,
) -> bool:
    """Evaluate Wordfence `affected_versions` interval bounds against `version`."""
    ver = (version or "").strip()
    if not ver:
        return False

    f_ver = (from_version or "*").strip()
    t_ver = (to_version or "*").strip()

    if f_ver and f_ver != "*":
        cmp_low = php_version_compare(ver, f_ver)
        if from_inclusive and cmp_low < 0:
            return False
        if not from_inclusive and cmp_low <= 0:
            return False

    if t_ver and t_ver != "*":
        cmp_high = php_version_compare(ver, t_ver)
        if to_inclusive and cmp_high > 0:
            return False
        if not to_inclusive and cmp_high >= 0:
            return False

    return True


@dataclass(frozen=True)
class KnownAdvisory:
    """Indexed public Wordfence vulnerability record used to prevent duplicate bounty submissions."""

    advisory_id: str
    slug: str
    software_type: str
    title: str
    cve: str | None
    cwe_id: int | None
    cwe_name: str
    cvss_score: float
    cvss_rating: str
    cvss_vector: str
    affected_ranges: list[dict[str, Any]]
    patched_versions: list[str]
    published: str
    references: list[str]

    def affects_version(self, version: str | None) -> bool:
        if not version:
            return True
        if not self.affected_ranges:
            return True
        return any(
            is_version_in_range(
                version,
                from_version=str(rng.get("from_version") or "*"),
                from_inclusive=bool(rng.get("from_inclusive", True)),
                to_version=str(rng.get("to_version") or "*"),
                to_inclusive=bool(rng.get("to_inclusive", True)),
            )
            for rng in self.affected_ranges
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "slug": self.slug,
            "software_type": self.software_type,
            "title": self.title,
            "cve": self.cve,
            "cwe_id": self.cwe_id,
            "cwe_name": self.cwe_name,
            "cvss_score": self.cvss_score,
            "cvss_rating": self.cvss_rating,
            "cvss_vector": self.cvss_vector,
            "affected_ranges": self.affected_ranges,
            "patched_versions": self.patched_versions,
            "published": self.published,
            "references": self.references,
        }


class WordfenceAdvisoryIndex:
    """Local SQLite deduplication store indexed by plugin slug (<2ms lookups)."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS advisories (
                    advisory_id TEXT NOT NULL,
                    slug TEXT NOT NULL,
                    software_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    cve TEXT,
                    cwe_id INTEGER,
                    cwe_name TEXT NOT NULL,
                    cvss_score REAL NOT NULL,
                    cvss_rating TEXT NOT NULL,
                    cvss_vector TEXT NOT NULL,
                    affected_ranges_json TEXT NOT NULL,
                    patched_versions_json TEXT NOT NULL,
                    published TEXT NOT NULL,
                    references_json TEXT NOT NULL,
                    PRIMARY KEY (advisory_id, slug)
                );
                CREATE INDEX IF NOT EXISTS idx_advisories_slug ON advisories(slug);
                CREATE INDEX IF NOT EXISTS idx_advisories_cve ON advisories(cve);
                """
            )

    @staticmethod
    def _normalize_feed_records(payload: Any) -> list[dict[str, Any]]:
        if isinstance(payload, dict):
            # Official Wordfence v2 feed is { "<uuid>": { ...record... }, ... }
            if "records" in payload and isinstance(payload["records"], list):
                return [r for r in payload["records"] if isinstance(r, dict)]
            return [v for v in payload.values() if isinstance(v, dict)]
        if isinstance(payload, list):
            return [r for r in payload if isinstance(r, dict)]
        raise SwampFenceError("Format feed Wordfence tidak dikenali (bukan JSON object atau array).")

    def ingest_payload(self, payload: Any, *, source_label: str = "local") -> dict[str, Any]:
        """Parse Wordfence Intelligence v2 payload and replace/upsert indexed SQLite rows atomically."""
        records = self._normalize_feed_records(payload)
        rows_to_insert: list[tuple[Any, ...]] = []

        for rec in records:
            adv_id = str(rec.get("id") or rec.get("cve") or "").strip()
            if not adv_id:
                continue
            title = str(rec.get("title") or "")
            cve_raw = rec.get("cve")
            cve = str(cve_raw).strip() if isinstance(cve_raw, str) and cve_raw.strip() else None

            cwe_blk = rec.get("cwe") if isinstance(rec.get("cwe"), dict) else {}
            cwe_id = int(cwe_blk["id"]) if str(cwe_blk.get("id") or "").isdigit() else None
            cwe_name = str(cwe_blk.get("name") or "")

            cvss_blk = rec.get("cvss") if isinstance(rec.get("cvss"), dict) else {}
            try:
                cvss_score = float(cvss_blk.get("score") or 0.0)
            except (TypeError, ValueError):
                cvss_score = 0.0
            cvss_rating = str(cvss_blk.get("rating") or "")
            cvss_vector = str(cvss_blk.get("vector") or "")

            published = str(rec.get("published") or "")
            refs = [str(r) for r in (rec.get("references") or []) if isinstance(r, str)]

            software_list = rec.get("software")
            if not isinstance(software_list, list):
                continue

            for sw in software_list:
                if not isinstance(sw, dict):
                    continue
                slug = str(sw.get("slug") or "").strip().lower()
                if not slug:
                    continue
                sw_type = str(sw.get("type") or "plugin").lower()

                aff_raw = sw.get("affected_versions")
                ranges: list[dict[str, Any]] = []
                if isinstance(aff_raw, dict):
                    for label, interval in aff_raw.items():
                        if isinstance(interval, dict):
                            ranges.append(
                                {
                                    "label": str(label),
                                    "from_version": str(interval.get("from_version") or "*"),
                                    "from_inclusive": bool(interval.get("from_inclusive", True)),
                                    "to_version": str(interval.get("to_version") or "*"),
                                    "to_inclusive": bool(interval.get("to_inclusive", True)),
                                }
                            )
                elif isinstance(aff_raw, list):
                    for interval in aff_raw:
                        if isinstance(interval, dict):
                            ranges.append(interval)

                patched_vers = [str(v) for v in (sw.get("patched_versions") or []) if isinstance(v, str)]

                rows_to_insert.append(
                    (
                        adv_id,
                        slug,
                        sw_type,
                        title,
                        cve,
                        cwe_id,
                        cwe_name,
                        cvss_score,
                        cvss_rating,
                        cvss_vector,
                        json.dumps(ranges, ensure_ascii=False),
                        json.dumps(patched_vers, ensure_ascii=False),
                        published,
                        json.dumps(refs, ensure_ascii=False),
                    )
                )

        with self._connect() as conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO advisories (
                    advisory_id, slug, software_type, title, cve, cwe_id, cwe_name,
                    cvss_score, cvss_rating, cvss_vector, affected_ranges_json,
                    patched_versions_json, published, references_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows_to_insert,
            )
            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('last_sync_epoch', ?), ('last_source', ?)",
                (str(int(time.time())), source_label),
            )

        return {
            "ok": True,
            "source": source_label,
            "raw_records_seen": len(records),
            "software_advisory_rows_upserted": len(rows_to_insert),
            "db_path": str(self.db_path),
        }

    def ingest_json_file(self, json_path: Path) -> dict[str, Any]:
        p = Path(json_path).resolve()
        if not p.is_file():
            raise SwampFenceError(f"File JSON Wordfence tidak ditemukan: {p}")
        raw_bytes = p.read_bytes()
        if p.suffix.lower() == ".gz":
            raw_bytes = gzip.decompress(raw_bytes)
        payload = json.loads(raw_bytes.decode("utf-8"))
        return self.ingest_payload(payload, source_label=str(p))

    def resolve_api_key(self, explicit_key: str | None = None) -> str:
        """Resolve a Wordfence Intelligence v3 Bearer API key from arg, env, or gitignored cache file."""
        if explicit_key and explicit_key.strip():
            return explicit_key.strip()
        for env_name in ("WORDFENCE_API_KEY", "SF_WORDFENCE_API_KEY"):
            val = os.environ.get(env_name, "").strip()
            if val:
                return val
        key_file = self.db_path.parent / ".wordfence_api_key"
        if key_file.is_file():
            saved = key_file.read_text(encoding="utf-8", errors="replace").strip()
            if saved:
                return saved
        return ""

    def save_api_key(self, api_key: str) -> Path:
        """Persist a Wordfence Intelligence v3 API key locally inside gitignored cache/."""
        clean = (api_key or "").strip()
        if not clean:
            raise SwampFenceError("Wordfence API key tidak boleh kosong.")
        key_file = self.db_path.parent / ".wordfence_api_key"
        tmp = key_file.with_suffix(".tmp")
        tmp.write_text(clean + "\n", encoding="utf-8")
        os.replace(tmp, key_file)
        return key_file

    def sync_from_wordfence_api(
        self,
        *,
        feed_url: str = WORDFENCE_SCANNER_FEED_URL,
        api_key: str | None = None,
        timeout_sec: float = 120.0,
        min_refresh_interval_sec: int = 3600,
        force: bool = False,
    ) -> dict[str, Any]:
        """Download and index the Wordfence Intelligence v3 feed (Bearer auth) with rate-limit caching."""
        parsed = urllib.parse.urlsplit(feed_url)
        if parsed.scheme != "https" or (parsed.hostname or "").lower() not in ALLOWED_WORDFENCE_HOSTS:
            raise ScopeViolationError(f"Feed URL di luar host resmi Wordfence: {feed_url!r}")

        if not force:
            stats = self.stats()
            last_epoch = int(stats.get("last_sync_epoch") or 0)
            if last_epoch and (time.time() - last_epoch) < min_refresh_interval_sec and stats["total_rows"] > 0:
                return {
                    "ok": True,
                    "cached": True,
                    "total_rows": stats["total_rows"],
                    "last_sync_epoch": last_epoch,
                }

        token = self.resolve_api_key(api_key)
        headers = {
            "User-Agent": "SwampFence-ResearchDeduplicator/0.1",
            "Accept": "application/json",
            "Accept-Encoding": "gzip",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"

        req = urllib.request.Request(feed_url, method="GET", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                encoding = (resp.headers.get("Content-Encoding") or "").lower()
                raw = resp.read(200 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise SwampFenceError(
                    "Wordfence Intelligence v3 mewajibkan API Key gratis (HTTP 401/403). "
                    "Buat key di https://www.wordfence.com (tab Integrations) lalu jalankan: "
                    "`python -m sf.cli intake wf-sync --api-key <KEY>` (atau set env WORDFENCE_API_KEY)."
                ) from exc
            raise SwampFenceError(f"Gagal mengunduh feed Wordfence Intelligence (HTTP {exc.code}): {exc}") from exc
        except urllib.error.URLError as exc:
            raise SwampFenceError(f"Gagal mengunduh feed Wordfence Intelligence: {exc}") from exc

        if encoding == "gzip" or raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)

        payload = json.loads(raw.decode("utf-8"))
        return self.ingest_payload(payload, source_label=feed_url)

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM advisories").fetchone()[0])
            distinct_slugs = int(conn.execute("SELECT COUNT(DISTINCT slug) FROM advisories").fetchone()[0])
            meta_rows = conn.execute("SELECT key, value FROM meta").fetchall()
            meta = {str(r["key"]): str(r["value"]) for r in meta_rows}
        return {
            "db_path": str(self.db_path),
            "total_rows": total,
            "distinct_slugs": distinct_slugs,
            "last_sync_epoch": int(meta["last_sync_epoch"]) if meta.get("last_sync_epoch", "").isdigit() else 0,
            "last_source": meta.get("last_source", ""),
        }

    def lookup_plugin(
        self,
        slug: str,
        *,
        version: str | None = None,
        software_type: str = "plugin",
    ) -> list[KnownAdvisory]:
        """Return known advisories for `slug`, optionally filtered to those affecting `version`."""
        clean_slug = (slug or "").strip().lower()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM advisories
                WHERE slug = ? AND software_type = ?
                ORDER BY cvss_score DESC, published DESC
                """,
                (clean_slug, software_type.lower()),
            ).fetchall()

        results: list[KnownAdvisory] = []
        for r in rows:
            adv = KnownAdvisory(
                advisory_id=str(r["advisory_id"]),
                slug=str(r["slug"]),
                software_type=str(r["software_type"]),
                title=str(r["title"]),
                cve=str(r["cve"]) if r["cve"] is not None else None,
                cwe_id=int(r["cwe_id"]) if r["cwe_id"] is not None else None,
                cwe_name=str(r["cwe_name"]),
                cvss_score=float(r["cvss_score"]),
                cvss_rating=str(r["cvss_rating"]),
                cvss_vector=str(r["cvss_vector"]),
                affected_ranges=json.loads(str(r["affected_ranges_json"])),
                patched_versions=json.loads(str(r["patched_versions_json"])),
                published=str(r["published"]),
                references=json.loads(str(r["references_json"])),
            )
            if version is None or adv.affects_version(version):
                results.append(adv)
        return results
