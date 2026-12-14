"""Deterministic Docker WordPress lab controller (zero shell interpolation)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Any

from ..errors import InvariantViolationError, LabError, ResetFailedError
from .config import LabConfig

_VALID_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ALLOWED_CONTAINER_SCRIPTS = frozenset({"bootstrap_wp.sh", "snapshot_lab.sh", "reset_lab.sh"})


class DockerLabManager:
    """Manages the isolated WordPress + MariaDB Docker stack, snapshots, plugins, and state dumps."""

    def __init__(self, config: LabConfig | None = None) -> None:
        self.config = config or LabConfig()

    def _run_cmd(
        self,
        argv: list[str],
        *,
        timeout: int | None = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        effective_timeout = timeout or self.config.command_timeout_sec
        try:
            proc = subprocess.run(
                argv,
                cwd=str(self.config.lab_dir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=effective_timeout,
                shell=False,
            )
        except FileNotFoundError as exc:
            raise LabError(f"Executable tidak ditemukan ({argv[0]}): {exc}") from exc
        except subprocess.TimeoutExpired as exc:
            raise LabError(f"Command timeout setelah {effective_timeout}s: {' '.join(argv)}") from exc

        if check and proc.returncode != 0:
            stderr = (proc.stderr or "").strip()
            stdout = (proc.stdout or "").strip()
            detail = stderr or stdout or f"exit code {proc.returncode}"
            raise LabError(f"Command gagal ({' '.join(argv[:5])}): {detail}")
        return proc

    def _compose_argv(self, *args: str) -> list[str]:
        cmd = ["docker", "compose", "-f", str(self.config.compose_file)]
        if self.config.env_file.is_file():
            cmd.extend(["--env-file", str(self.config.env_file)])
        cmd.extend(args)
        return cmd

    def exec_container_script(
        self,
        script_name: str,
        *script_args: str,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        """Execute a whitelisted script inside sf-lab-wp immune to Windows CRLF endings."""
        if script_name not in _ALLOWED_CONTAINER_SCRIPTS:
            raise LabError(f"Container script tidak diizinkan: {script_name!r}")

        argv = self._compose_argv(
            "exec",
            "-T",
            self.config.wp_service,
            "bash",
            "-c",
            'tr -d "\\r" < "/sf-scripts/$1" | bash -s -- "${@:2}"',
            "_",
            script_name,
            *script_args,
        )
        proc = self._run_cmd(argv, timeout=timeout, check=True)
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        if not lines:
            raise LabError(f"Script {script_name} tidak mengembalikan output JSON.")
        try:
            payload = json.loads(lines[-1])
        except json.JSONDecodeError as exc:
            raise LabError(f"Output JSON tidak valid dari {script_name}: {lines[-1]!r}") from exc

        if not isinstance(payload, dict) or not payload.get("ok"):
            raise LabError(f"Script {script_name} melaporkan kegagalan: {payload}")
        return payload

    def wp_cli(self, *wp_args: str, timeout: int = 60) -> str:
        """Run WP-CLI deterministically inside the running WordPress container."""
        argv = self._compose_argv(
            "exec",
            "-T",
            self.config.wp_service,
            "wp",
            "--path=/var/www/html",
            "--allow-root",
            *wp_args,
        )
        proc = self._run_cmd(argv, timeout=timeout, check=True)
        return proc.stdout.strip()

    def doctor(self) -> dict[str, Any]:
        """Verify host Docker readiness, compose syntax, MU-plugin presence, and lab status."""
        report: dict[str, Any] = {
            "compose_file_exists": self.config.compose_file.is_file(),
            "mu_plugin_exists": self.config.mu_plugin_file.is_file(),
            "env_initialized": False,
            "actors_bootstrapped": self.config.actors_file.is_file(),
            "docker_cli_available": False,
            "docker_daemon_running": False,
            "compose_config_valid": False,
            "containers_running": False,
            "base_url": self.config.base_url,
        }

        try:
            self.config.load_lab_secret()
            report["env_initialized"] = True
        except LabError:
            report["env_initialized"] = False

        docker_proc = self._run_cmd(["docker", "--version"], timeout=15, check=False)
        report["docker_cli_available"] = docker_proc.returncode == 0
        if not report["docker_cli_available"]:
            return report

        cfg_proc = self._run_cmd(self._compose_argv("config", "--quiet"), timeout=25, check=False)
        report["compose_config_valid"] = cfg_proc.returncode == 0

        info_proc = self._run_cmd(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=15, check=False)
        report["docker_daemon_running"] = info_proc.returncode == 0
        if not report["docker_daemon_running"]:
            return report

        ps_proc = self._run_cmd(
            self._compose_argv("ps", "--status", "running", "--services"),
            timeout=15,
            check=False,
        )
        if ps_proc.returncode == 0:
            running_services = {ln.strip() for ln in ps_proc.stdout.splitlines() if ln.strip()}
            report["containers_running"] = {self.config.wp_service, self.config.db_service}.issubset(
                running_services
            )

        return report

    def verify_container_isolation(self, *, probe_image: str = "alpine:3.20") -> dict[str, Any]:
        """P0-A Readiness Gate: run an isolated container verifying network block, resource limits, & no-new-privileges."""
        doc = self.doctor()
        if not doc.get("docker_daemon_running"):
            raise LabError(
                "Docker Engine belum berjalan (docker_daemon_running=False). Pastikan Docker Desktop aktif."
            )
        if not doc.get("compose_config_valid"):
            raise LabError("Konfigurasi lab/docker-compose.yml tidak valid.")

        # Execute a sandboxed probe container with --network none, memory/CPU/PID caps, cap-drop=ALL, & no-new-privileges
        probe_script = (
            "set -e; "
            "if ping -c 1 -W 1 1.1.1.1 >/dev/null 2>&1; then echo NET_LEAK; exit 9; fi; "
            "NNP=$(grep '^NoNewPrivs:' /proc/self/status | awk '{print $2}'); "
            "CAPEFF=$(grep '^CapEff:' /proc/self/status | awk '{print $2}'); "
            "printf '{\"isolated\":true,\"network_blocked\":true,\"no_new_privs\":\"%s\",\"cap_eff\":\"%s\"}\\n' \"$NNP\" \"$CAPEFF\""
        )
        argv = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--cpus",
            "0.50",
            "--memory",
            "128m",
            "--pids-limit",
            "64",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            probe_image,
            "sh",
            "-c",
            probe_script,
        ]
        proc = self._run_cmd(argv, timeout=120, check=True)
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        parsed = json.loads(lines[-1]) if lines else {}
        if not parsed.get("isolated") or not parsed.get("network_blocked"):
            raise LabError(f"Verifikasi isolasi container gagal: {parsed}")
        if str(parsed.get("no_new_privs")) != "1":
            raise LabError(f"Kernel tidak menegakkan NoNewPrivs=1: {parsed}")
        if str(parsed.get("cap_eff")) != "0000000000000000":
            raise LabError(f"Capabilities tidak dikosongkan penuh (CapEff != 0): {parsed}")
        return {
            "ok": True,
            "docker_daemon_running": True,
            "compose_config_valid": True,
            "probe_image": probe_image,
            "kernel_enforcement": parsed,
        }

    def init_lab(self, *, build: bool = True) -> dict[str, Any]:
        """Provision .env secrets, start WordPress + MariaDB containers, and bootstrap golden baseline."""
        self.config.ensure_env_file()
        if not self.config.mu_plugin_file.is_file():
            raise LabError(f"MU-plugin wajib tidak ditemukan: {self.config.mu_plugin_file}")

        up_args = ["up", "-d", "--wait"]
        if build:
            up_args.insert(2, "--build")

        self._run_cmd(self._compose_argv(*up_args), timeout=600, check=True)
        boot_res = self.exec_container_script("bootstrap_wp.sh", timeout=180)

        # Verify actors file and authoritative state exporter work immediately
        actors_meta = self.config.load_actors()
        state = self.capture_state()

        return {
            "ok": True,
            "base_url": self.config.base_url,
            "bootstrap": boot_res,
            "actor_roles": sorted(actors_meta["actors"].keys()),
            "baseline_user_count": len(state.get("users", {})),
            "baseline_option_count": len(state.get("options", {}).get("digests", {})),
        }

    def stop_lab(self, *, remove_volumes: bool = False) -> None:
        args = ["down"]
        if remove_volumes:
            args.append("-v")
        self._run_cmd(self._compose_argv(*args), timeout=120, check=True)

    def snapshot(self, name: str = "active") -> dict[str, Any]:
        """Capture a named database + uploads + wp-content inventory snapshot."""
        if not _VALID_IDENTIFIER_RE.match(name):
            raise LabError(f"Nama snapshot tidak valid: {name!r}")
        return self.exec_container_script("snapshot_lab.sh", name, timeout=60)

    def reset(self, name: str = "active", *, clear_traces: bool = False) -> dict[str, Any]:
        """Restore database + filesystem state to a named snapshot in ~1 second."""
        if not _VALID_IDENTIFIER_RE.match(name):
            raise ResetFailedError(f"Nama snapshot tidak valid: {name!r}")
        mode = "clear" if clear_traces else "keep"
        try:
            return self.exec_container_script("reset_lab.sh", name, mode, timeout=60)
        except LabError as exc:
            raise ResetFailedError(f"Gagal me-reset lab ke snapshot {name!r}: {exc}") from exc

    def capture_state(self) -> dict[str, Any]:
        """Export deterministic DB + filesystem state snapshot via capture_state.php."""
        raw = self.wp_cli("eval-file", "/sf-scripts/capture_state.php", timeout=60)
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        if not lines:
            raise LabError("capture_state.php mengembalikan output kosong.")
        try:
            data = json.loads(lines[-1])
        except json.JSONDecodeError as exc:
            raise LabError(f"Gagal mem-parse JSON dari capture_state.php: {exc}") from exc
        if not isinstance(data, dict) or "users" not in data or "options" not in data:
            raise LabError("Struktur state snapshot dari capture_state.php tidak lengkap.")
        return data

    def _stage_plugin_archive(self, source: Path, slug_hint: str | None = None) -> tuple[str, Path]:
        """Copy a .zip or package a local plugin folder into lab/plugins-staging/<slug>.zip."""
        self.config.ensure_directories()
        src = Path(source).resolve()
        if not src.exists():
            raise LabError(f"Source plugin tidak ditemukan: {src}")

        if src.is_file():
            if src.suffix.lower() != ".zip":
                raise LabError(f"File plugin harus berformat .zip: {src}")
            slug = slug_hint or re.sub(r"\.[0-9].*$", "", src.stem)
            slug = re.sub(r"[^A-Za-z0-9_-]", "-", slug).strip("-") or "target-plugin"
            staged = self.config.staging_dir / f"{slug}.zip"
            if src != staged:
                shutil.copy2(src, staged)
            return slug, staged

        if src.is_dir():
            slug = slug_hint or re.sub(r"[^A-Za-z0-9_-]", "-", src.name).strip("-")
            if not slug or not _VALID_IDENTIFIER_RE.match(slug):
                raise LabError(f"Slug plugin tidak valid: {slug!r}")
            staged = self.config.staging_dir / f"{slug}.zip"
            with zipfile.ZipFile(staged, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for item in sorted(src.rglob("*")):
                    if item.is_file():
                        rel = item.relative_to(src).as_posix()
                        zf.write(item, arcname=f"{slug}/{rel}")
            return slug, staged

        raise LabError(f"Tipe path plugin tidak didukung: {src}")

    def install_plugin(
        self,
        source: Path | str,
        *,
        slug: str | None = None,
        activate: bool = True,
        snapshot_as_active: bool = True,
        reset_core_first: bool = True,
    ) -> dict[str, Any]:
        """Reset to clean core_baseline, install target plugin into lab, and save `active` snapshot."""
        if reset_core_first:
            self.reset("core_baseline", clear_traces=True)

        resolved_slug, staged_zip = self._stage_plugin_archive(Path(source), slug_hint=slug)
        container_zip = f"/sf-staging/{staged_zip.name}"

        install_args = ["plugin", "install", container_zip, "--force"]
        if activate:
            install_args.append("--activate")
        self.wp_cli(*install_args, timeout=120)

        # Ensure www-data owns installed plugin files for realistic runtime permissions
        self._run_cmd(
            self._compose_argv(
                "exec",
                "-T",
                self.config.wp_service,
                "chown",
                "-R",
                "www-data:www-data",
                "/var/www/html/wp-content/plugins",
            ),
            timeout=30,
            check=True,
        )

        snap_info = self.snapshot("active") if snapshot_as_active else None
        plugin_list_raw = self.wp_cli("plugin", "list", "--format=json", timeout=30)
        plugins = json.loads(plugin_list_raw) if plugin_list_raw else []

        # Record immutable cryptographic tree SHA-256 of the installed vanilla plugin (Zero-Modification Proof)
        archive_sha256 = hashlib.sha256(staged_zip.read_bytes()).hexdigest()
        tree_sha256 = self.compute_installed_plugin_tree_sha256(resolved_slug)
        integrity_doc = {
            "slug": resolved_slug,
            "original_archive_sha256": archive_sha256,
            "baseline_plugin_tree_sha256": tree_sha256,
        }
        integrity_file = self.config.runtime_dir / f"plugin_integrity_{resolved_slug}.json"
        tmp_if = integrity_file.with_suffix(".json.tmp")
        tmp_if.write_text(json.dumps(integrity_doc, indent=2), encoding="utf-8")
        os.replace(tmp_if, integrity_file)

        return {
            "ok": True,
            "slug": resolved_slug,
            "staged_zip": str(staged_zip),
            "original_archive_sha256": archive_sha256,
            "baseline_plugin_tree_sha256": tree_sha256,
            "activated": activate,
            "active_snapshot": snap_info,
            "installed_plugins": plugins,
        }

    def compute_installed_plugin_tree_sha256(self, slug: str) -> str:
        """Compute canonical SHA-256 tree digest of `/var/www/html/wp-content/plugins/<slug>` inside container."""
        if not _VALID_IDENTIFIER_RE.match(slug):
            raise LabError(f"Slug plugin tidak valid: {slug!r}")
        script = (
            'set -e; PDIR="/var/www/html/wp-content/plugins/$1"; '
            'if [ ! -d "$PDIR" ]; then echo MISSING; exit 2; fi; '
            'cd "$PDIR" && find . -type f | LC_ALL=C sort | xargs -r sha256sum | sha256sum | awk \'{print $1}\''
        )
        proc = self._run_cmd(
            self._compose_argv("exec", "-T", self.config.wp_service, "bash", "-c", script, "_", slug),
            timeout=30,
            check=True,
        )
        digest = proc.stdout.strip().splitlines()[-1].strip()
        if len(digest) != 64:
            raise LabError(f"Digest SHA-256 tree plugin {slug!r} tidak valid: {digest!r}")
        return digest

    def assert_plugin_unmodified(self, slug: str) -> dict[str, Any]:
        """Verify 0 bytes of the installed WordPress plugin code have been modified since vanilla installation."""
        integrity_file = self.config.runtime_dir / f"plugin_integrity_{slug}.json"
        if not integrity_file.is_file():
            raise InvariantViolationError(
                f"Baseline integritas kode asli plugin {slug!r} tidak ditemukan di {integrity_file}."
            )
        baseline_doc = json.loads(integrity_file.read_text(encoding="utf-8"))
        expected_sha = str(baseline_doc.get("baseline_plugin_tree_sha256") or "")
        live_sha = self.compute_installed_plugin_tree_sha256(slug)
        if live_sha != expected_sha:
            raise InvariantViolationError(
                f"PELANGGARAN KODE ASLI PLUGIN: isi direktori plugin {slug!r} berubah! "
                f"(expected={expected_sha}, actual={live_sha}). Bukti ditolak!"
            )
        return {
            "plugin_unmodified_verified": True,
            "slug": slug,
            "original_archive_sha256": str(baseline_doc.get("original_archive_sha256") or ""),
            "plugin_tree_sha256": live_sha,
        }
