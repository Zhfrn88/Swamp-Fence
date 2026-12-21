"""Configuration and secret bootstrap for the local Docker WordPress lab."""

from __future__ import annotations

import ipaddress
import json
import os
import secrets
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..errors import LabError, ScopeViolationError

PLACEHOLDER_MARKERS = {
    "",
    "REPLACE_VIA_INIT_GENERATOR",
    "sf_uninitialized_secret",
    "sf_ephemeral_dev_only",
    "sf_ephemeral_root_dev_only",
}


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def parse_dotenv(path: Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE .env file without external dependencies."""
    if not path.is_file():
        return {}
    result: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key:
            result[key] = val
    return result


def assert_loopback_host(hostname: str) -> str:
    """Verify hostname resolves strictly to a loopback IP (127.0.0.0/8 or ::1)."""
    clean = (hostname or "").strip().lower()
    if clean not in ("127.0.0.1", "localhost", "::1"):
        raise ScopeViolationError(
            f"Swamp Fence lab client hanya mengizinkan loopback host (127.0.0.1/localhost), ditolak: {hostname!r}"
        )
    try:
        ip_obj = ipaddress.ip_address(clean)
        if not ip_obj.is_loopback:
            raise ScopeViolationError(f"IP bukan loopback: {clean}")
        return clean
    except ValueError:
        # Resolve 'localhost' and verify every returned address is strictly loopback
        try:
            infos = socket.getaddrinfo(clean, None)
        except socket.gaierror as exc:
            raise ScopeViolationError(f"Gagal me-resolve loopback host {clean!r}: {exc}") from exc
        if not infos:
            raise ScopeViolationError(f"Tidak ada alamat untuk host {clean!r}")
        for info in infos:
            addr = info[4][0]
            # Strip IPv6 scope zone if present
            addr_clean = addr.split("%", 1)[0]
            if not ipaddress.ip_address(addr_clean).is_loopback:
                raise ScopeViolationError(
                    f"DNS rebinding / non-loopback terdeteksi untuk {clean!r} -> {addr_clean!r}"
                )
        return clean


@dataclass
class LabConfig:
    """Canonical configuration for the isolated local Docker WordPress lab."""

    repo_root: Path = field(default_factory=_default_repo_root)
    wp_host: str = "127.0.0.1"
    wp_port: int = 8088
    wp_service: str = "wp"
    db_service: str = "db"
    command_timeout_sec: int = 180

    def __post_init__(self) -> None:
        self.repo_root = Path(self.repo_root).resolve()
        assert_loopback_host(self.wp_host)
        if not (1 <= int(self.wp_port) <= 65535):
            raise ValueError(f"Port tidak valid: {self.wp_port}")
        # Sync port from lab/.env if already present
        existing = parse_dotenv(self.env_file)
        if "SF_WP_PORT" in existing and existing["SF_WP_PORT"].isdigit():
            self.wp_port = int(existing["SF_WP_PORT"])

    @property
    def lab_dir(self) -> Path:
        """Lab stack directory. `SF_LAB_DIR` (repo-relative) selects an additional stack, e.g. `lab-addons`."""
        override = os.environ.get("SF_LAB_DIR", "").strip()
        if override:
            return (self.repo_root / override).resolve()
        return self.repo_root / "lab"

    @property
    def compose_file(self) -> Path:
        return self.lab_dir / "docker-compose.yml"

    @property
    def env_file(self) -> Path:
        return self.lab_dir / ".env"

    @property
    def runtime_dir(self) -> Path:
        return self.lab_dir / "runtime"

    @property
    def traces_dir(self) -> Path:
        return self.runtime_dir / "traces"

    @property
    def staging_dir(self) -> Path:
        return self.lab_dir / "plugins-staging"

    @property
    def mu_plugin_file(self) -> Path:
        return self.lab_dir / "mu-plugins" / "sf-telemetry.php"

    @property
    def actors_file(self) -> Path:
        return self.runtime_dir / "actors.json"

    @property
    def base_url(self) -> str:
        assert_loopback_host(self.wp_host)
        return f"http://{self.wp_host}:{self.wp_port}"

    def ensure_directories(self) -> None:
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self.traces_dir.mkdir(parents=True, exist_ok=True)
        self.staging_dir.mkdir(parents=True, exist_ok=True)

    def ensure_env_file(self) -> dict[str, str]:
        """Ensure lab/.env exists with high-entropy random secrets (never committed)."""
        self.ensure_directories()
        env_map = parse_dotenv(self.env_file)

        changed = False
        if not env_map.get("SF_WP_PORT"):
            env_map["SF_WP_PORT"] = str(self.wp_port)
            changed = True
        else:
            self.wp_port = int(env_map["SF_WP_PORT"])

        if not env_map.get("SF_DB_NAME"):
            env_map["SF_DB_NAME"] = "swampfence_wp"
            changed = True
        if not env_map.get("SF_DB_USER"):
            env_map["SF_DB_USER"] = "sf_wp"
            changed = True

        for secret_key in ("SF_DB_PASSWORD", "SF_DB_ROOT_PASSWORD", "SF_LAB_SECRET"):
            if env_map.get(secret_key, "") in PLACEHOLDER_MARKERS:
                env_map[secret_key] = secrets.token_hex(20)
                changed = True

        if changed or not self.env_file.is_file():
            lines = [
                "# Auto-generated local Swamp Fence lab credentials (gitignored)",
                f"SF_WP_PORT={env_map['SF_WP_PORT']}",
                f"SF_DB_NAME={env_map['SF_DB_NAME']}",
                f"SF_DB_USER={env_map['SF_DB_USER']}",
                f"SF_DB_PASSWORD={env_map['SF_DB_PASSWORD']}",
                f"SF_DB_ROOT_PASSWORD={env_map['SF_DB_ROOT_PASSWORD']}",
                f"SF_LAB_SECRET={env_map['SF_LAB_SECRET']}",
                "",
            ]
            tmp_path = self.env_file.with_suffix(".env.tmp")
            tmp_path.write_text("\n".join(lines), encoding="utf-8")
            os.replace(tmp_path, self.env_file)

        return env_map

    def load_lab_secret(self) -> str:
        env_map = parse_dotenv(self.env_file)
        secret = env_map.get("SF_LAB_SECRET", "")
        if secret in PLACEHOLDER_MARKERS or len(secret) < 16:
            raise LabError(
                "SF_LAB_SECRET belum diinisialisasi di lab/.env. Jalankan `python -m sf.cli lab init` terlebih dahulu."
            )
        return secret

    def load_actors(self) -> dict[str, Any]:
        if not self.actors_file.is_file():
            raise LabError(
                f"File aktor lab tidak ditemukan di {self.actors_file}. Pastikan lab sudah di-bootstrap."
            )
        try:
            data = json.loads(self.actors_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise LabError(f"actors.json rusak: {exc}") from exc

        actors = data.get("actors")
        required = {"unauthenticated", "subscriber", "contributor", "author", "editor", "administrator"}
        if not isinstance(actors, dict) or not required.issubset(actors.keys()):
            raise LabError(f"actors.json tidak lengkap; butuh role {sorted(required)}")
        return data
