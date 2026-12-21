"""WordPress.org Plugin API client and zip-slip/zip-bomb protected archive extractor."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..errors import ScopeViolationError, SwampFenceError

ALLOWED_WPORG_HOSTS = frozenset({"api.wordpress.org", "downloads.wordpress.org"})
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,120}$")


class IntakeError(SwampFenceError):
    """Raised when plugin metadata fetch, download, or archive extraction fails."""


def validate_plugin_slug(slug: str) -> str:
    clean = (slug or "").strip().lower()
    if not _SLUG_RE.match(clean):
        raise IntakeError(f"Plugin slug tidak valid: {slug!r}")
    return clean


def _assert_wporg_https_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in ALLOWED_WPORG_HOSTS:
        raise ScopeViolationError(
            f"Intake client hanya mengizinkan HTTPS ke {sorted(ALLOWED_WPORG_HOSTS)}, ditolak: {url!r}"
        )
    return url


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_files: int = 25_000,
    max_total_uncompressed_bytes: int = 350 * 1024 * 1024,  # 350 MiB cap
    max_compression_ratio: float = 120.0,
) -> Path:
    """Extract a plugin .zip archive with strict anti-zip-slip, anti-symlink, and anti-zip-bomb guards."""
    src_zip = Path(zip_path).resolve()
    if not src_zip.is_file():
        raise IntakeError(f"File arsip plugin tidak ditemukan: {src_zip}")

    target_root = Path(dest_dir).resolve()
    target_root.mkdir(parents=True, exist_ok=True)

    try:
        with zipfile.ZipFile(src_zip, "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_files:
                raise IntakeError(
                    f"Arsip {src_zip.name} melebihi batas jumlah file ({len(infos)} > {max_files})."
                )

            total_uncompressed = 0
            for info in infos:
                raw_name = info.filename.replace("\\", "/")
                if not raw_name or raw_name.startswith("/") or ":" in raw_name.split("/")[0]:
                    raise IntakeError(f"Path absolut/drive terlarang di dalam zip: {info.filename!r}")

                parts = [p for p in raw_name.split("/") if p not in ("", ".")]
                if any(p == ".." for p in parts):
                    raise IntakeError(f"Zip-slip path traversal terdeteksi: {info.filename!r}")

                # Reject POSIX symlinks inside zip (external_attr upper 16 bits S_IFLNK)
                unix_mode = (info.external_attr >> 16) & 0xFFFF
                if unix_mode and stat.S_ISLNK(unix_mode):
                    raise IntakeError(f"Symlink terlarang di dalam zip plugin: {info.filename!r}")

                total_uncompressed += int(info.file_size)
                if total_uncompressed > max_total_uncompressed_bytes:
                    raise IntakeError(
                        f"Ukuran ekstraksi melebihi batas aman ({max_total_uncompressed_bytes} bytes)."
                    )

                if info.compress_size > 0 and info.file_size > 1024 * 1024:
                    ratio = info.file_size / info.compress_size
                    if ratio > max_compression_ratio:
                        raise IntakeError(
                            f"Rasio kompresi mencurigakan ({ratio:.1f}x) pada {info.filename!r}."
                        )

            for info in infos:
                raw_name = info.filename.replace("\\", "/")
                parts = [p for p in raw_name.split("/") if p not in ("", ".")]
                if not parts:
                    continue
                out_path = (target_root / Path(*parts)).resolve()
                # Double-verify confinement using Path.relative_to
                try:
                    out_path.relative_to(target_root)
                except ValueError as exc:
                    raise IntakeError(f"Zip-slip confinement gagal untuk {info.filename!r}") from exc

                if raw_name.endswith("/") or info.is_dir():
                    out_path.mkdir(parents=True, exist_ok=True)
                else:
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info, "r") as src_fp, out_path.open("wb") as dst_fp:
                        shutil.copyfileobj(src_fp, dst_fp, length=65536)
    except zipfile.BadZipFile as exc:
        raise IntakeError(f"File zip rusak ({src_zip}): {exc}") from exc

    # If the zip extracted into a single top-level plugin folder (standard WordPress.org layout), return it
    children = [p for p in target_root.iterdir() if not p.name.startswith(".")]
    if len(children) == 1 and children[0].is_dir():
        return children[0]
    return target_root


@dataclass(frozen=True)
class PluginMetadata:
    """Normalized metadata for a WordPress.org plugin target."""

    slug: str
    name: str
    version: str
    active_installs: int
    last_updated: str
    requires_wp: str
    tested_wp: str
    requires_php: str
    download_link: str
    versions_available: dict[str, str]

    @classmethod
    def from_wporg_json(cls, data: dict[str, Any]) -> PluginMetadata:
        slug = str(data.get("slug") or "").strip().lower()
        if not slug:
            raise IntakeError("Respons WordPress.org tidak memiliki field 'slug'.")
        versions_raw = data.get("versions")
        versions_map: dict[str, str] = {}
        if isinstance(versions_raw, dict):
            for ver, link in versions_raw.items():
                if isinstance(ver, str) and isinstance(link, str) and ver != "trunk":
                    versions_map[ver] = link

        return cls(
            slug=slug,
            name=str(data.get("name") or slug),
            version=str(data.get("version") or "0.0.0"),
            active_installs=int(data.get("active_installs") or 0),
            last_updated=str(data.get("last_updated") or ""),
            requires_wp=str(data.get("requires") or ""),
            tested_wp=str(data.get("tested") or ""),
            requires_php=str(data.get("requires_php") or ""),
            download_link=str(data.get("download_link") or ""),
            versions_available=versions_map,
        )

    def previous_release_version(self) -> str | None:
        """Identify the immediate prior tagged version from WordPress.org `versions` map for patch-diffing."""
        from .wordfence import php_version_compare

        if not self.versions_available:
            return None
        candidates = [
            v for v in self.versions_available.keys()
            if php_version_compare(v, self.version) < 0
            and not any(pre in v.lower() for pre in ("alpha", "beta", "rc", "dev"))
        ]
        if not candidates:
            return None
        from functools import cmp_to_key

        candidates.sort(key=cmp_to_key(php_version_compare))
        return candidates[-1]

    def to_dict(self) -> dict[str, Any]:
        return {
            "slug": self.slug,
            "name": self.name,
            "version": self.version,
            "active_installs": self.active_installs,
            "last_updated": self.last_updated,
            "requires_wp": self.requires_wp,
            "tested_wp": self.tested_wp,
            "requires_php": self.requires_php,
            "download_link": self.download_link,
            "previous_version": self.previous_release_version(),
        }


def _parse_wporg_date(raw: str) -> datetime | None:
    """Parse WordPress.org `last_updated` timestamps like '2026-11-28 3:14pm GMT'."""
    if not raw:
        return None
    cleaned = re.sub(r"\s+GMT$", "", raw.strip(), flags=re.IGNORECASE)
    for fmt in ("%Y-%m-%d %I:%M%p", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


class WordPressOrgClient:
    """HTTPS-only client for the official WordPress.org Plugin Information v1.2 API."""

    API_BASE = "https://api.wordpress.org/plugins/info/1.2/"

    def __init__(self, *, timeout_sec: float = 25.0) -> None:
        self.timeout_sec = timeout_sec

    def _get_json(self, params: dict[str, str]) -> dict[str, Any]:
        url = f"{self.API_BASE}?{urllib.parse.urlencode(params)}"
        _assert_wporg_https_url(url)
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "User-Agent": "SwampFence-ResearchIntake/0.1",
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                raw = resp.read(15 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            raise IntakeError(f"WordPress.org API HTTP {exc.code} untuk {url}") from exc
        except urllib.error.URLError as exc:
            raise IntakeError(f"Gagal menghubungi WordPress.org API: {exc}") from exc

        try:
            payload = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise IntakeError(f"Respons JSON WordPress.org tidak valid: {exc}") from exc

        if not isinstance(payload, dict) or payload.get("error"):
            raise IntakeError(f"WordPress.org API error: {payload}")
        return payload

    def fetch_plugin_info(self, slug: str) -> PluginMetadata:
        clean_slug = validate_plugin_slug(slug)
        params = {
            "action": "plugin_information",
            "request[slug]": clean_slug,
            "request[fields][active_installs]": "1",
            "request[fields][versions]": "1",
            "request[fields][requires]": "1",
            "request[fields][requires_php]": "1",
            "request[fields][tested]": "1",
            "request[fields][last_updated]": "1",
            "request[fields][sections]": "0",
            "request[fields][banners]": "0",
            "request[fields][screenshots]": "0",
            "request[fields][ contributors]": "0",
        }
        return PluginMetadata.from_wporg_json(self._get_json(params))

    def search_candidates(
        self,
        *,
        browse: str = "updated",
        search: str = "",
        min_installs: int = 1_000,
        max_installs: int | None = None,
        updated_within_days: int | None = 180,
        page: int = 1,
        per_page: int = 50,
        limit: int | None = None,
        max_pages: int = 5,
    ) -> list[PluginMetadata]:
        """Query WordPress.org plugins sorted by recent updates/popularity and paginate until `limit` matches."""
        now_utc = datetime.now(timezone.utc)
        out: list[PluginMetadata] = []
        seen_slugs: set[str] = set()
        pages_to_scan = max(1, int(max_pages)) if limit is not None else 1
        effective_per_page = 100 if limit is not None else min(100, max(1, int(per_page)))

        for cur_page in range(max(1, int(page)), max(1, int(page)) + pages_to_scan):
            params: dict[str, str] = {
                "action": "query_plugins",
                "request[page]": str(cur_page),
                "request[per_page]": str(effective_per_page),
                "request[fields][active_installs]": "1",
                "request[fields][versions]": "0",
                "request[fields][last_updated]": "1",
                "request[fields][short_description]": "0",
                "request[fields][sections]": "0",
                "request[fields][icons]": "0",
            }
            search_clean = (search or "").strip()
            if search_clean:
                params["request[search]"] = search_clean
            else:
                params["request[browse]"] = browse

            payload = self._get_json(params)
            raw_list = payload.get("plugins")
            if not isinstance(raw_list, list) or not raw_list:
                break

            for item in raw_list:
                if not isinstance(item, dict) or not item.get("slug"):
                    continue
                meta = PluginMetadata.from_wporg_json(item)
                if meta.slug in seen_slugs:
                    continue
                seen_slugs.add(meta.slug)
                if meta.active_installs < min_installs:
                    continue
                if max_installs is not None and meta.active_installs > max_installs:
                    continue
                if updated_within_days is not None:
                    dt = _parse_wporg_date(meta.last_updated)
                    if dt is not None and (now_utc - dt).days > updated_within_days:
                        continue
                out.append(meta)
                if limit is not None and len(out) >= limit:
                    return out

            info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
            total_pages = int(info.get("pages") or 0)
            if total_pages and cur_page >= total_pages:
                break

        return out

    def download_plugin_zip(
        self,
        slug: str,
        *,
        version: str | None = None,
        dest_dir: Path,
        download_url: str | None = None,
    ) -> tuple[Path, str]:
        """Download an official plugin .zip from downloads.wordpress.org atomically and return (path, sha256)."""
        clean_slug = validate_plugin_slug(slug)
        if download_url:
            dl_url = download_url
            ver_tag = version or "latest"
            if not re.match(r"^[A-Za-z0-9._-]{1,40}$", ver_tag):
                ver_tag = "latest"
            filename = f"{clean_slug}.{ver_tag}.zip"
        elif version:
            if not re.match(r"^[A-Za-z0-9._-]{1,40}$", version):
                raise IntakeError(f"Format versi tidak valid: {version!r}")
            dl_url = f"https://downloads.wordpress.org/plugin/{clean_slug}.{version}.zip"
            filename = f"{clean_slug}.{version}.zip"
        else:
            meta = self.fetch_plugin_info(clean_slug)
            dl_url = meta.download_link or f"https://downloads.wordpress.org/plugin/{clean_slug}.latest-stable.zip"
            filename = f"{clean_slug}.{meta.version}.zip"

        _assert_wporg_https_url(dl_url)
        out_dir = Path(dest_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        final_path = out_dir / filename

        if final_path.is_file() and final_path.stat().st_size > 0:
            existing_sha = hashlib.sha256(final_path.read_bytes()).hexdigest()
            return final_path, existing_sha

        req = urllib.request.Request(
            dl_url,
            method="GET",
            headers={"User-Agent": "SwampFence-ResearchIntake/0.1"},
        )
        hasher = hashlib.sha256()
        tmp_path = final_path.with_suffix(".zip.tmp")

        try:
            with urllib.request.urlopen(req, timeout=max(self.timeout_sec, 60.0)) as resp, tmp_path.open("wb") as fp:
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > 150 * 1024 * 1024:
                        raise IntakeError(f"Download zip melebihi batas 150 MiB: {dl_url}")
                    hasher.update(chunk)
                    fp.write(chunk)
            os.replace(tmp_path, final_path)
        except Exception as exc:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            if isinstance(exc, SwampFenceError):
                raise
            raise IntakeError(f"Gagal mengunduh {dl_url}: {exc}") from exc

        return final_path, hasher.hexdigest()


_PLUGIN_HEADER_VER_RE = re.compile(r"^\s*(?:\*\s*)?Version:\s*([A-Za-z0-9._-]+)", re.IGNORECASE | re.MULTILINE)


def detect_plugin_version_from_source(source_dir: Path) -> str | None:
    """Inspect top-level PHP headers in a staged WordPress plugin directory to recover its exact Version string."""
    root = Path(source_dir)
    if not root.is_dir():
        return None
    php_candidates = sorted(
        (p for p in root.iterdir() if p.is_file() and p.suffix.lower() == ".php"),
        key=lambda p: (0 if p.stem == root.name else 1, p.name),
    )
    for php_file in php_candidates[:12]:
        try:
            head = php_file.read_text(encoding="utf-8", errors="replace")[:8192]
        except OSError:
            continue
        if "Plugin Name:" not in head and "plugin name:" not in head.lower():
            continue
        m = _PLUGIN_HEADER_VER_RE.search(head)
        if m:
            return m.group(1).strip()

    readme = root / "readme.txt"
    if readme.is_file():
        try:
            rtext = readme.read_text(encoding="utf-8", errors="replace")[:4096]
            m = re.search(r"^\s*Stable tag:\s*([A-Za-z0-9._-]+)", rtext, re.IGNORECASE | re.MULTILINE)
            if m and m.group(1).lower() != "trunk":
                return m.group(1).strip()
        except OSError:
            pass
    return None


def classify_bounty_viability(
    active_installs: int | None,
    *,
    known_advisories_count: int = 0,
    is_closed: bool = False,
) -> dict[str, Any]:
    """Summarize Wordfence Bug Bounty tier & duplicate competition saturation (strictly without leaking CVEs)."""
    if is_closed:
        return {
            "scope_tier": "OUT_OF_SCOPE_CLOSED",
            "eligible": False,
            "recommendation": "SKIP_CLOSED_PLUGIN",
        }
    if active_installs is None:
        return {
            "scope_tier": "UNKNOWN_INSTALLS",
            "eligible": True,
            "recommendation": "VERIFY_WPORG_INSTALLS_BEFORE_SUBMIT",
        }
    if active_installs < 25:
        tier = "OUT_OF_SCOPE_BELOW_25"
        eligible = False
    elif active_installs < 500:
        tier = "HIGH_THREAT_ONLY_25_TO_499"
        eligible = True
    elif active_installs < 50_000:
        tier = "COMMON_DANGEROUS_SWEET_SPOT_500_TO_49K"
        eligible = True
    else:
        tier = "POPULAR_ALL_IN_SCOPE_50K_PLUS"
        eligible = True

    if not eligible:
        rec = "SKIP_BELOW_THRESHOLD"
    elif known_advisories_count >= 15:
        rec = "HIGH_COMPETITION_OVER_AUDITED"
    elif 1_000 <= active_installs <= 50_000 and known_advisories_count <= 5:
        rec = "PRIME_SWEET_SPOT"
    else:
        rec = "ELIGIBLE"
    return {
        "scope_tier": tier,
        "eligible": eligible,
        "active_installs": active_installs,
        "known_advisories_count": known_advisories_count,
        "recommendation": rec,
    }


def save_target_meta(
    engagement_dir: Path,
    *,
    plugin_slug: str,
    plugin_version: str,
    active_installs: int | None = None,
    is_closed: bool = False,
) -> Path:
    """Persist WordPress.org/local target scope metadata (never advisories) inside the engagement directory."""
    meta_path = Path(engagement_dir).resolve() / "target_meta.json"
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "plugin_slug": plugin_slug,
        "plugin_version": plugin_version,
        "active_installs": active_installs,
        "is_closed": bool(is_closed),
    }
    tmp = meta_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, meta_path)
    return meta_path


def load_target_meta(engagement_dir: Path) -> dict[str, Any]:
    """Read persisted `target_meta.json` if available, returning empty dict otherwise."""
    meta_path = Path(engagement_dir).resolve() / "target_meta.json"
    if not meta_path.is_file():
        return {}
    try:
        raw = json.loads(meta_path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}
