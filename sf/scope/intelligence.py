"""Target provenance hashing, authorized execution boundaries, and container resource enforcement."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..errors import ScopeViolationError
from ..lab.config import assert_loopback_host

ALLOWED_EXPERIMENT_CLASSES = frozenset(
    {
        "differential_authorization",
        "stateful_lifecycle",
        "cross_component_flow",
        "barrier_concurrency",
    }
)


def compute_source_provenance_hash(source_path: Path) -> tuple[str, str | None]:
    """Compute deterministic SHA-256 provenance of an archive/directory plus Git HEAD SHA if available."""
    resolved = Path(source_path).resolve()
    if not resolved.exists():
        raise ScopeViolationError(f"Target source di luar jangkauan atau tidak ditemukan: {resolved}")

    if resolved.is_file():
        digest = hashlib.sha256(resolved.read_bytes()).hexdigest()
        return f"sha256:{digest}", None

    git_commit: str | None = None
    if (resolved / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(resolved),
                capture_output=True,
                text=True,
                timeout=5,
                shell=False,
            )
            if proc.returncode == 0 and len(proc.stdout.strip()) == 40:
                git_commit = proc.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            git_commit = None

    hasher = hashlib.sha256()
    skip_dirs = {".git", "node_modules", "__pycache__", ".pytest_cache", "vendor"}
    for item in sorted(resolved.rglob("*")):
        if not item.is_file():
            continue
        rel = item.relative_to(resolved).as_posix()
        if any(seg in skip_dirs for seg in rel.split("/")):
            continue
        if item.stat().st_size > 10 * 1024 * 1024:
            continue
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(hashlib.sha256(item.read_bytes()).digest())
    return f"tree-sha256:{hasher.hexdigest()}", git_commit


@dataclass(frozen=True)
class ContainerIsolationPolicy:
    """Enforced Docker resource, privilege, and network isolation rules for lab experiments."""

    allow_external_network: bool = False
    require_no_new_privileges: bool = True
    drop_all_linux_capabilities_for_workers: bool = True
    max_memory_mb: int = 768
    max_cpus: float = 1.5
    max_pids: int = 160
    max_concurrency: int = 6

    def validate(self) -> None:
        if self.allow_external_network:
            raise ScopeViolationError(
                "Swamp Fence melarang allow_external_network=True pada lingkungan validasi laboratorium."
            )
        if not self.require_no_new_privileges:
            raise ScopeViolationError("Container laboratorium wajib mengaktifkan no-new-privileges:true.")
        if not (64 <= self.max_memory_mb <= 4096):
            raise ScopeViolationError(f"max_memory_mb di luar batas aman (64..4096): {self.max_memory_mb}")
        if not (0.1 <= self.max_cpus <= 8.0):
            raise ScopeViolationError(f"max_cpus di luar batas aman (0.1..8.0): {self.max_cpus}")
        if not (16 <= self.max_pids <= 1024):
            raise ScopeViolationError(f"max_pids di luar batas aman (16..1024): {self.max_pids}")
        if not (1 <= self.max_concurrency <= 8):
            raise ScopeViolationError(f"max_concurrency di luar batas aman (1..8): {self.max_concurrency}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "allow_external_network": self.allow_external_network,
            "require_no_new_privileges": self.require_no_new_privileges,
            "drop_all_linux_capabilities_for_workers": self.drop_all_linux_capabilities_for_workers,
            "max_memory_mb": self.max_memory_mb,
            "max_cpus": self.max_cpus,
            "max_pids": self.max_pids,
            "max_concurrency": self.max_concurrency,
        }


@dataclass(frozen=True)
class ScopeManifest:
    """Authoritative scope contract binding target identity, commit/hash pin, stack, and permissions."""

    target_id: str
    product_name: str
    version: str
    source_path: str
    provenance_hash: str
    git_commit: str | None
    detected_stacks: list[str]
    primary_adapter: str
    authorized_loopback_hosts: list[str] = field(default_factory=lambda: ["127.0.0.1"])
    authorized_ports: list[int] = field(default_factory=lambda: [8088])
    allowed_experiment_classes: list[str] = field(
        default_factory=lambda: sorted(ALLOWED_EXPERIMENT_CLASSES)
    )
    isolation_policy: ContainerIsolationPolicy = field(default_factory=ContainerIsolationPolicy)

    def __post_init__(self) -> None:
        if not self.target_id or not self.provenance_hash:
            raise ScopeViolationError("ScopeManifest wajib memiliki target_id dan provenance_hash.")
        for host in self.authorized_loopback_hosts:
            assert_loopback_host(host)
        for p in self.authorized_ports:
            if not (1 <= int(p) <= 65535):
                raise ScopeViolationError(f"Authorized port tidak valid: {p}")
        unknown_exp = set(self.allowed_experiment_classes) - ALLOWED_EXPERIMENT_CLASSES
        if unknown_exp:
            raise ScopeViolationError(f"Kelas eksperimen tidak diizinkan: {sorted(unknown_exp)}")
        self.isolation_policy.validate()

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "product_name": self.product_name,
            "version": self.version,
            "source_path": self.source_path,
            "provenance_hash": self.provenance_hash,
            "git_commit": self.git_commit,
            "detected_stacks": list(self.detected_stacks),
            "primary_adapter": self.primary_adapter,
            "authorized_loopback_hosts": list(self.authorized_loopback_hosts),
            "authorized_ports": list(self.authorized_ports),
            "allowed_experiment_classes": list(self.allowed_experiment_classes),
            "isolation_policy": self.isolation_policy.to_dict(),
        }

    def save(self, path: Path) -> Path:
        out = Path(path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, out)
        return out


class ScopeIntelligence:
    """Builds and enforces ScopeManifests throughout static analysis, discovery, and lab validation."""

    @staticmethod
    def build_for_target(
        source_path: Path,
        *,
        target_id: str | None = None,
        version: str = "local",
        detected_stacks: list[str] | None = None,
        primary_adapter: str = "auto",
        authorized_ports: list[int] | None = None,
    ) -> ScopeManifest:
        resolved = Path(source_path).resolve()
        prov_hash, git_sha = compute_source_provenance_hash(resolved)
        tid = (target_id or resolved.stem.split(".")[0]).strip().lower()
        return ScopeManifest(
            target_id=tid,
            product_name=tid,
            version=version,
            source_path=str(resolved),
            provenance_hash=prov_hash,
            git_commit=git_sha,
            detected_stacks=list(detected_stacks or []),
            primary_adapter=primary_adapter,
            authorized_ports=list(authorized_ports or [8088]),
        )

    @staticmethod
    def assert_target_unmodified(manifest: ScopeManifest) -> None:
        """Re-verify cryptographic source provenance to guarantee code under test matches PKG provenance."""
        current_hash, _ = compute_source_provenance_hash(Path(manifest.source_path))
        if current_hash != manifest.provenance_hash:
            raise ScopeViolationError(
                f"Provenance mismatch untuk {manifest.target_id!r}: "
                f"expected {manifest.provenance_hash}, found {current_hash}."
            )

    @staticmethod
    def assert_experiment_permitted(
        manifest: ScopeManifest,
        *,
        methodology: str,
        concurrency: int = 1,
        target_host: str = "127.0.0.1",
        target_port: int = 8088,
    ) -> None:
        manifest.isolation_policy.validate()
        assert_loopback_host(target_host)
        if target_host not in manifest.authorized_loopback_hosts:
            raise ScopeViolationError(f"Host {target_host!r} di luar authorized_loopback_hosts.")
        if int(target_port) not in manifest.authorized_ports:
            raise ScopeViolationError(
                f"Port {target_port} tidak ada dalam authorized_ports {manifest.authorized_ports}."
            )
        if methodology not in manifest.allowed_experiment_classes:
            raise ScopeViolationError(
                f"Metodologi eksperimen {methodology!r} tidak diizinkan oleh ScopeManifest."
            )
        if int(concurrency) > manifest.isolation_policy.max_concurrency:
            raise ScopeViolationError(
                f"Concurrency {concurrency} melebihi batas ScopeManifest ({manifest.isolation_policy.max_concurrency})."
            )
