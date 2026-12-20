"""Deterministic Docker WordPress lab controller (zero shell interpolation)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

from ..errors import InvariantViolationError, LabError, ResetFailedError
from .config import LabConfig

_VALID_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_PLUGIN_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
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

    @staticmethod
    def _parse_json_array_output(raw: str) -> list[dict[str, Any]]:
        """Parse WP-CLI JSON even when a warning or notice precedes the payload."""
        text = (raw or "").lstrip("\ufeff \t\r\n")
        if not text:
            return []
        try:
            parsed = json.loads(text)
            return [item for item in parsed if isinstance(item, dict)] if isinstance(parsed, list) else []
        except json.JSONDecodeError:
            # WP-CLI extensions occasionally print a warning before JSON. Find
            # the first array and decode only that value rather than silently
            # converting a failed list operation into an empty install result.
            start = text.find("[")
            if start < 0:
                return []
            try:
                parsed, _ = json.JSONDecoder().raw_decode(text[start:])
            except json.JSONDecodeError:
                return []
            return [item for item in parsed if isinstance(item, dict)] if isinstance(parsed, list) else []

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

    @staticmethod
    def _locate_docker_desktop_exe() -> str | None:
        """Locate the Docker Desktop executable on Windows or macOS hosts without hardcoding one user path."""
        env_override = os.environ.get("DOCKER_DESKTOP_BIN", "").strip()
        if env_override and Path(env_override).is_file():
            return env_override

        if sys.platform == "win32":
            candidates = [
                Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Docker" / "Docker" / "Docker Desktop.exe",
                Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
                / "Docker"
                / "Docker"
                / "Docker Desktop.exe",
                Path(os.environ.get("LocalAppData", "")) / "Docker" / "Docker Desktop.exe",
            ]
            for cand in candidates:
                if str(cand) and cand.is_file():
                    return str(cand)
            which_exe = shutil.which("Docker Desktop.exe")
            if which_exe and Path(which_exe).is_file():
                return which_exe
            return None

        if sys.platform == "darwin":
            mac_app = Path("/Applications/Docker.app")
            if mac_app.exists():
                return str(mac_app)

        return None

    def wp_image_exists(self, image_tag: str = "swamp-fence/wp-lab:0.1.0") -> bool:
        """Return True if the Swamp Fence WordPress Docker image already exists locally."""
        proc = self._run_cmd(["docker", "image", "inspect", image_tag], timeout=15, check=False)
        return proc.returncode == 0

    def _launch_docker_backend(self) -> bool:
        """Start Docker Desktop or the host Docker service detached if stopped; return True if launched."""
        if sys.platform == "win32":
            desktop_exe = self._locate_docker_desktop_exe()
            if not desktop_exe:
                raise LabError(
                    "Docker Engine belum berjalan dan Docker Desktop.exe tidak ditemukan. "
                    "Nyalakan Docker Desktop secara manual atau set DOCKER_DESKTOP_BIN."
                )
            flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
                subprocess, "CREATE_NEW_PROCESS_GROUP", 0
            )
            try:
                subprocess.Popen(
                    [desktop_exe],
                    cwd=str(Path(desktop_exe).parent),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=flags,
                    close_fds=True,
                    shell=False,
                )
                return True
            except OSError as exc:
                raise LabError(f"Gagal menjalankan Docker Desktop ({desktop_exe}): {exc}") from exc

        if sys.platform == "darwin":
            desktop_app = self._locate_docker_desktop_exe()
            if not desktop_app:
                raise LabError("Docker Engine belum berjalan dan /Applications/Docker.app tidak ditemukan.")
            try:
                subprocess.Popen(
                    ["open", "-a", desktop_app],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    close_fds=True,
                    shell=False,
                )
                return True
            except OSError as exc:
                raise LabError(f"Gagal menjalankan Docker Desktop.app: {exc}") from exc

        for cmd in (["systemctl", "--user", "start", "docker-desktop"], ["systemctl", "start", "docker"]):
            if shutil.which(cmd[0]):
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False, shell=False)
                if res.returncode == 0:
                    return True
        return False

    def ensure_docker_running(
        self,
        *,
        timeout_sec: int = 180,
        poll_interval_sec: float = 2.0,
        launch_if_stopped: bool = True,
    ) -> dict[str, Any]:
        """Ensure Docker Engine is responding; launch Docker Desktop automatically if stopped and wait."""
        doc = self.doctor()
        if not doc.get("docker_cli_available"):
            raise LabError("Docker CLI tidak ditemukan di PATH. Pasang Docker Desktop terlebih dahulu.")
        if not doc.get("compose_config_valid"):
            raise LabError("Konfigurasi lab/docker-compose.yml tidak valid.")
        if doc.get("docker_daemon_running"):
            info_proc = self._run_cmd(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=15, check=False)
            return {
                "ok": True,
                "already_running": True,
                "started_desktop": False,
                "waited_sec": 0.0,
                "server_version": info_proc.stdout.strip(),
            }

        started_desktop = self._launch_docker_backend() if launch_if_stopped else False

        deadline = time.monotonic() + max(5, int(timeout_sec))
        start_ts = time.monotonic()
        last_err = ""
        while time.monotonic() < deadline:
            try:
                info_proc = self._run_cmd(
                    ["docker", "info", "--format", "{{.ServerVersion}}"],
                    timeout=20,
                    check=False,
                )
                if info_proc.returncode == 0:
                    return {
                        "ok": True,
                        "already_running": False,
                        "started_desktop": started_desktop,
                        "waited_sec": round(time.monotonic() - start_ts, 2),
                        "server_version": info_proc.stdout.strip(),
                    }
                last_err = (info_proc.stderr or info_proc.stdout or "").strip()[:240]
            except LabError as exc:
                # Slow `docker info` timeouts while Docker Desktop finishes WSL2 startup are expected; keep polling
                last_err = str(exc)[:240]
            time.sleep(max(0.5, float(poll_interval_sec)))

        raise LabError(
            f"Docker daemon belum siap setelah menunggu {timeout_sec}s "
            f"(started_desktop={started_desktop}, detail={last_err!r})."
        )

    def ensure_lab_ready(
        self,
        *,
        rebuild: bool = False,
        verify_isolation: bool = False,
        docker_timeout_sec: int = 180,
    ) -> dict[str, Any]:
        """Bring Docker Engine and the isolated WordPress + MariaDB lab cleanly to ready state."""
        docker_res = self.ensure_docker_running(timeout_sec=docker_timeout_sec)
        doc = self.doctor()

        already_up = (
            bool(doc.get("containers_running"))
            and bool(doc.get("env_initialized"))
            and bool(doc.get("actors_bootstrapped"))
            and not rebuild
        )
        lab_res: dict[str, Any] = {}
        if already_up:
            try:
                self.config.load_actors()
                self.wp_cli("option", "get", "siteurl", timeout=20)
                lab_res = {
                    "ok": True,
                    "already_running": True,
                    "base_url": self.config.base_url,
                }
            except LabError:
                already_up = False

        if not already_up:
            # Skip full Dockerfile rebuild if image already exists unless rebuild=True
            need_build = bool(rebuild or not self.wp_image_exists())
            lab_res = self.init_lab(build=need_build)

        iso_res: dict[str, Any] | None = None
        if verify_isolation:
            iso_res = self.verify_container_isolation()

        return {
            "ok": True,
            "docker": docker_res,
            "lab_init": lab_res,
            "isolation": iso_res,
        }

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

    @staticmethod
    def _inspect_archive_layout(zip_path: Path, default_slug: str) -> tuple[str, str]:
        """Inspect a staged .zip to determine `(top_level_dir_name, 'themes'|'plugins')` without extracting."""
        dir_name = default_slug
        is_theme = False
        has_plugin_header = False
        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                top_dirs: set[str] = set()
                for info in zf.infolist():
                    norm = info.filename.replace("\\", "/").strip("/")
                    if not norm:
                        continue
                    top_seg = norm.split("/", 1)[0]
                    top_dirs.add(top_seg)
                    low = norm.lower()
                    if low.endswith("/style.css") or low == "style.css":
                        try:
                            head = zf.read(info)[:4096].decode("utf-8", errors="replace")
                            if re.search(r"Theme Name\s*:\s*\S+", head, re.IGNORECASE):
                                is_theme = True
                        except Exception:
                            pass
                    elif low.endswith(".php") and norm.count("/") <= 1:
                        try:
                            head = zf.read(info)[:4096].decode("utf-8", errors="replace")
                            if re.search(r"Plugin Name\s*:\s*\S+", head, re.IGNORECASE):
                                has_plugin_header = True
                        except Exception:
                            pass
                if len(top_dirs) == 1:
                    only = next(iter(top_dirs))
                    if _VALID_IDENTIFIER_RE.match(only):
                        dir_name = only
        except zipfile.BadZipFile:
            pass
        kind = "themes" if (is_theme and not has_plugin_header) else "plugins"
        return dir_name, kind

    @staticmethod
    def _inspect_archive_required_plugins(zip_path: Path) -> list[str]:
        """Read WordPress ``Requires Plugins`` headers from the archive's root PHP files.

        WordPress plugin dependencies are declared as comma-separated slugs in the
        main plugin header. Treat malformed declarations as a runtime error instead
        of silently auditing a partially-loaded target.
        """
        required: list[str] = []
        header_re = re.compile(r"^\s*\*?\s*Requires Plugins\s*:\s*(.*?)\s*$", re.IGNORECASE)
        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                for info in zf.infolist():
                    norm = info.filename.replace("\\", "/").strip("/")
                    if not norm or not norm.lower().endswith(".php") or norm.count("/") > 1:
                        continue
                    try:
                        head = zf.read(info)[:8192].decode("utf-8", errors="replace")
                    except Exception:
                        continue
                    for line in head.splitlines():
                        match = header_re.match(line)
                        if not match:
                            continue
                        raw_value = match.group(1).split("*/", 1)[0].strip(" *\t\r\n")
                        for raw_slug in raw_value.split(","):
                            dep = raw_slug.strip().lower()
                            if not dep:
                                continue
                            if "/" in dep:
                                dep = dep.split("/", 1)[0]
                            if not _PLUGIN_SLUG_RE.fullmatch(dep):
                                raise LabError(
                                    f"Deklarasi Requires Plugins tidak valid di {norm!r}: {raw_slug.strip()!r}"
                                )
                            if dep not in required:
                                required.append(dep)
        except zipfile.BadZipFile as exc:
            raise LabError(f"Arsip plugin rusak sehingga dependency tidak bisa diverifikasi: {zip_path}") from exc
        return required

    @staticmethod
    def _dependency_runtime_status(
        required_plugins: list[str],
        plugin_rows: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], bool]:
        """Return dependency statuses and whether every declared dependency is loaded."""
        statuses: list[dict[str, Any]] = []
        loaded_statuses = {"active", "active-network", "must-use"}
        for dep in required_plugins:
            dep_norm = dep.strip().lower()
            row = next(
                (
                    candidate
                    for candidate in plugin_rows
                    if str(candidate.get("name") or "").strip().lower() == dep_norm
                    or str(candidate.get("name") or "").strip().lower().split("/", 1)[0] == dep_norm
                ),
                None,
            )
            status = str(row.get("status") or "missing").strip().lower() if row else "missing"
            statuses.append({"slug": dep_norm, "status": status, "runtime_loaded": status in loaded_statuses})
        return statuses, all(item["runtime_loaded"] for item in statuses)

    def _list_runtime_plugins(self, *, skip_target: str | None = None) -> list[dict[str, Any]]:
        """List plugins while recovering from target-induced warnings or bootstrap fatals."""
        args = ["plugin", "list", "--format=json"]
        try:
            raw = self.wp_cli(*args, timeout=30)
        except LabError:
            raw = ""
        rows = self._parse_json_array_output(raw)
        if rows:
            return rows

        skip_arg = f"--skip-plugins={skip_target}" if skip_target else "--skip-plugins"
        try:
            fallback_raw = self.wp_cli(skip_arg, *args, timeout=30)
        except LabError:
            return []
        return self._parse_json_array_output(fallback_raw)

    def install_plugin(
        self,
        source: Path | str,
        *,
        slug: str | None = None,
        activate: bool = True,
        snapshot_as_active: bool = True,
        reset_core_first: bool = True,
    ) -> dict[str, Any]:
        """Reset to clean core_baseline, install target plugin/theme into lab, and save `active` snapshot."""
        runtime_readiness = self.ensure_lab_ready()
        if reset_core_first:
            self.reset("core_baseline", clear_traces=True)

        resolved_slug, staged_zip = self._stage_plugin_archive(Path(source), slug_hint=slug)
        installed_dir_name, wp_content_subdir = self._inspect_archive_layout(staged_zip, resolved_slug)
        required_plugins = (
            self._inspect_archive_required_plugins(staged_zip) if wp_content_subdir == "plugins" else []
        )
        if required_plugins:
            preflight_rows = self._list_runtime_plugins()
            preflight_statuses, preflight_ok = self._dependency_runtime_status(required_plugins, preflight_rows)
            if not preflight_ok:
                raise LabError(
                    f"Target {resolved_slug!r} mendeklarasikan dependency plugin yang belum aktif. "
                    f"Runtime diblokir sebelum audit: {preflight_statuses}"
                )
        container_zip = f"/sf-staging/{staged_zip.name}"

        wp_subcmd = "theme" if wp_content_subdir == "themes" else "plugin"
        install_args = [wp_subcmd, "install", container_zip, "--force"]
        if activate:
            install_args.append("--activate")
        self.wp_cli(*install_args, timeout=120)

        # Ensure www-data owns installed plugin/theme files for realistic runtime permissions
        self._run_cmd(
            self._compose_argv(
                "exec",
                "-T",
                self.config.wp_service,
                "chown",
                "-R",
                "www-data:www-data",
                f"/var/www/html/wp-content/{wp_content_subdir}",
            ),
            timeout=30,
            check=True,
        )

        if wp_subcmd == "plugin":
            plugins = self._list_runtime_plugins(skip_target=installed_dir_name)
        else:
            list_raw = self.wp_cli(wp_subcmd, "list", "--format=json", timeout=30)
            plugins = self._parse_json_array_output(list_raw)
            if not plugins:
                fallback_raw = self.wp_cli("--skip-plugins", wp_subcmd, "list", "--format=json", timeout=30)
                plugins = self._parse_json_array_output(fallback_raw)

        target_rows = [
            row for row in plugins
            if str(row.get("name") or "").strip() == installed_dir_name
        ]
        if not target_rows:
            raise LabError(
                f"Target {wp_content_subdir}/{installed_dir_name!r} tidak muncul di `wp {wp_subcmd} list`. "
                "Lab tidak dipercaya untuk oracle karena instalasi target tidak terverifikasi."
            )
        if activate and str(target_rows[0].get("status") or "").lower() != "active":
            raise LabError(
                f"Target {wp_content_subdir}/{installed_dir_name!r} terpasang tetapi tidak aktif "
                f"(status={target_rows[0].get('status')!r})."
            )
        dependency_statuses, dependency_runtime_verified = self._dependency_runtime_status(required_plugins, plugins)
        if required_plugins and not dependency_runtime_verified:
            raise LabError(
                f"Target {resolved_slug!r} terpasang tetapi dependency runtime tidak lengkap. "
                f"Audit diblokir: {dependency_statuses}"
            )

        snap_info = self.snapshot("active") if snapshot_as_active else None

        # Record immutable cryptographic tree SHA-256 of the installed vanilla target (Zero-Modification Proof)
        archive_sha256 = hashlib.sha256(staged_zip.read_bytes()).hexdigest()
        tree_sha256 = self.compute_installed_plugin_tree_sha256(
            installed_dir_name,
            wp_content_subdir=wp_content_subdir,
        )
        integrity_doc = {
            "slug": resolved_slug,
            "installed_dir_name": installed_dir_name,
            "wp_content_subdir": wp_content_subdir,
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
            "installed_dir_name": installed_dir_name,
            "wp_content_subdir": wp_content_subdir,
            "staged_zip": str(staged_zip),
            "original_archive_sha256": archive_sha256,
            "baseline_plugin_tree_sha256": tree_sha256,
            "activated": activate,
            "active_snapshot": snap_info,
            "runtime_readiness": runtime_readiness,
            "installed_plugins": plugins,
            "target_runtime_verified": True,
            "target_status": str(target_rows[0].get("status") or ""),
            "required_plugins": required_plugins,
            "dependency_statuses": dependency_statuses,
            "dependency_runtime_verified": dependency_runtime_verified,
        }

    def compute_installed_plugin_tree_sha256(
        self,
        dir_name: str,
        *,
        wp_content_subdir: str = "plugins",
    ) -> str:
        """Compute canonical SHA-256 tree digest of `/var/www/html/wp-content/<plugins|themes>/<dir_name>` inside container."""
        if not _VALID_IDENTIFIER_RE.match(dir_name):
            raise LabError(f"Nama direktori target tidak valid: {dir_name!r}")
        if wp_content_subdir not in ("plugins", "themes"):
            raise LabError(f"Subdir wp-content tidak valid: {wp_content_subdir!r}")
        script = (
            'set -e; PDIR="/var/www/html/wp-content/$1/$2"; '
            'if [ ! -d "$PDIR" ]; then echo MISSING; exit 2; fi; '
            'cd "$PDIR" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum | sha256sum | awk \'{print $1}\''
        )
        proc = self._run_cmd(
            self._compose_argv(
                "exec",
                "-T",
                self.config.wp_service,
                "bash",
                "-c",
                script,
                "_",
                wp_content_subdir,
                dir_name,
            ),
            timeout=30,
            check=True,
        )
        digest = proc.stdout.strip().splitlines()[-1].strip()
        if len(digest) != 64:
            raise LabError(f"Digest SHA-256 tree target {dir_name!r} tidak valid: {digest!r}")
        return digest

    def assert_plugin_unmodified(self, slug: str) -> dict[str, Any]:
        """Verify 0 bytes of the installed WordPress plugin/theme code have been modified since vanilla installation."""
        integrity_file = self.config.runtime_dir / f"plugin_integrity_{slug}.json"
        if not integrity_file.is_file():
            raise InvariantViolationError(
                f"Baseline integritas kode asli target {slug!r} tidak ditemukan di {integrity_file}."
            )
        baseline_doc = json.loads(integrity_file.read_text(encoding="utf-8"))
        expected_sha = str(baseline_doc.get("baseline_plugin_tree_sha256") or "")
        dir_name = str(baseline_doc.get("installed_dir_name") or slug)
        subdir = str(baseline_doc.get("wp_content_subdir") or "plugins")
        live_sha = self.compute_installed_plugin_tree_sha256(dir_name, wp_content_subdir=subdir)
        if live_sha != expected_sha:
            raise InvariantViolationError(
                f"PELANGGARAN KODE ASLI TARGET: isi direktori {subdir}/{dir_name!r} berubah! "
                f"(expected={expected_sha}, actual={live_sha}). Bukti ditolak!"
            )
        return {
            "plugin_unmodified_verified": True,
            "slug": slug,
            "installed_dir_name": dir_name,
            "wp_content_subdir": subdir,
            "original_archive_sha256": str(baseline_doc.get("original_archive_sha256") or ""),
            "plugin_tree_sha256": live_sha,
        }
