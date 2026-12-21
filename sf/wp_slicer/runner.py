"""Executes `ast_slicer.php` against a local plugin directory or .zip via Docker lab or host PHP."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from ..errors import LabError, SwampFenceError
from ..intake.patch_diff import PatchDiffAnalyzer, PatchDiffReport
from ..intake.wordfence import KnownAdvisory
from ..intake.wp_org import safe_extract_zip
from ..lab.config import LabConfig
from .analyzer import StaticSliceAnalyzer
from .models import SliceReport


class SlicerExecutionError(SwampFenceError):
    """Raised when PHP AST parsing execution fails."""


class PhpAstRunner:
    """Runs `lab/scripts/ast_slicer.php` inside `sf-lab-wp` (or host PHP if configured) with zero mocks."""

    def __init__(self, config: LabConfig | None = None) -> None:
        self.config = config or LabConfig()

    def _prepare_target_directory(self, source: Path, slug_hint: str | None = None) -> tuple[str, Path, Path]:
        """Stage target plugin inside `lab/runtime/slicer-work/<slug>` so container bind-mount sees it."""
        self.config.ensure_directories()
        src = Path(source).resolve()
        if not src.exists():
            raise SlicerExecutionError(f"Path plugin untuk AST slicing tidak ditemukan: {src}")

        if src.is_file():
            raw_slug = slug_hint or re.sub(r"\.[0-9].*$", "", src.stem)
        else:
            raw_slug = slug_hint or src.name

        slug = re.sub(r"[^a-zA-Z0-9_-]", "-", raw_slug).strip("-").lower() or "target-plugin"
        work_base = self.config.runtime_dir / "slicer-work" / slug
        if work_base.exists():
            shutil.rmtree(work_base)
        work_base.mkdir(parents=True, exist_ok=True)

        if src.is_file():
            extracted_root = safe_extract_zip(src, work_base)
        else:
            extracted_root = work_base / slug
            shutil.copytree(
                src,
                extracted_root,
                ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__"),
            )

        return slug, work_base, extracted_root

    def extract_ast_inventory(
        self,
        plugin_source: Path,
        *,
        slug: str | None = None,
        include_vendor: bool = False,
        timeout_sec: int = 180,
    ) -> tuple[str, dict[str, Any]]:
        """Run `ast_slicer.php` and return `(resolved_slug, ast_inventory_dict)`."""
        script_host = self.config.lab_dir / "scripts" / "ast_slicer.php"
        if not script_host.is_file():
            raise SlicerExecutionError(f"Worker AST tidak ditemukan: {script_host}")

        resolved_slug, work_base, staged_root = self._prepare_target_directory(plugin_source, slug_hint=slug)
        extra_flags = ["--include-vendor"] if include_vendor else []

        try:
            # 1. If SF_HOST_PHP_BIN is explicitly provided (or host PHP + vendor autoload exists), support direct run
            host_php = os.environ.get("SF_HOST_PHP_BIN", "").strip()
            if host_php:
                proc = subprocess.run(
                    [host_php, str(script_host), str(staged_root), *extra_flags],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                    shell=False,
                )
                if proc.returncode != 0:
                    raise SlicerExecutionError(f"Host PHP AST worker gagal: {proc.stderr or proc.stdout}")
                return resolved_slug, json.loads(proc.stdout)

            # 2. Default production path: run inside `sf-lab-wp` (or ephemeral `swamp-fence/wp-lab:0.1.0` container)
            rel_inside_runtime = staged_root.relative_to(self.config.runtime_dir).as_posix()
            container_plugin_path = f"/var/www/html/wp-content/sf-runtime/{rel_inside_runtime}"

            compose_base = ["docker", "compose", "-f", str(self.config.compose_file)]
            if self.config.env_file.is_file():
                compose_base.extend(["--env-file", str(self.config.env_file)])

            ps_proc = subprocess.run(
                [*compose_base, "ps", "--status", "running", "--services"],
                cwd=str(self.config.lab_dir),
                capture_output=True,
                text=True,
                timeout=15,
                shell=False,
            )
            wp_running = ps_proc.returncode == 0 and self.config.wp_service in {
                ln.strip() for ln in ps_proc.stdout.splitlines() if ln.strip()
            }

            if wp_running:
                argv = [
                    *compose_base,
                    "exec",
                    "-T",
                    self.config.wp_service,
                    "php",
                    "/sf-scripts/ast_slicer.php",
                    container_plugin_path,
                    *extra_flags,
                ]
            else:
                # Ephemeral offline container run (requires image built via `sf lab init`, zero running DB needed)
                argv = [
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "-v",
                    f"{self.config.lab_dir / 'scripts'}:/sf-scripts:ro",
                    "-v",
                    f"{self.config.runtime_dir}:/var/www/html/wp-content/sf-runtime:ro",
                    "swamp-fence/wp-lab:0.1.0",
                    "php",
                    "/sf-scripts/ast_slicer.php",
                    container_plugin_path,
                    *extra_flags,
                ]

            proc = subprocess.run(
                argv,
                cwd=str(self.config.lab_dir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                shell=False,
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or "").strip()
                raise SlicerExecutionError(
                    f"Eksekusi PHP AST worker di Docker gagal (pastikan Docker aktif & image sudah di-build): {detail}"
                )

            try:
                ast_doc = json.loads(proc.stdout)
            except json.JSONDecodeError as exc:
                raise SlicerExecutionError(f"Output JSON dari ast_slicer.php tidak valid: {exc}") from exc

            if not isinstance(ast_doc, dict) or not ast_doc.get("ok"):
                raise SlicerExecutionError(f"ast_slicer.php gagal: {ast_doc}")
            return resolved_slug, ast_doc
        finally:
            shutil.rmtree(work_base, ignore_errors=True)

    def slice_plugin(
        self,
        plugin_source: Path,
        *,
        slug: str | None = None,
        out_dir: Path | None = None,
        patch_base_source: Path | None = None,
        known_advisories: list[KnownAdvisory] | None = None,
        analyzer: StaticSliceAnalyzer | None = None,
    ) -> tuple[SliceReport, dict[str, str] | None]:
        """End-to-end deterministic slice pipeline: AST parse -> optional patch-diff -> call-graph slice -> save."""
        resolved_slug, ast_inv = self.extract_ast_inventory(plugin_source, slug=slug)

        patch_report: PatchDiffReport | None = None
        if patch_base_source is not None:
            patch_report = PatchDiffAnalyzer().analyze(Path(patch_base_source), Path(plugin_source))

        engine = analyzer or StaticSliceAnalyzer()
        report = engine.analyze_inventory(
            ast_inv,
            plugin_slug=resolved_slug,
            patch_diff=patch_report,
            known_advisories=known_advisories,
        )

        saved_paths: dict[str, str] | None = None
        if out_dir is not None:
            out_path = Path(out_dir)
            saved_paths = report.save(out_path, ast_inv.get("symbols") or {})
            atlas = {
                "plugin_slug": resolved_slug,
                "php_files_scanned": ast_inv.get("php_files_scanned"),
                "entrypoints": ast_inv.get("entrypoints") or [],
                "pruned_entrypoints": report.pruned_entrypoints,
                "symbols_meta": {
                    sid: {
                        "kind": rec.get("kind"),
                        "class": rec.get("class"),
                        "file": rec.get("file"),
                        "start_line": rec.get("start_line"),
                        "end_line": rec.get("end_line"),
                        "sources": rec.get("sources") or [],
                        "guards": rec.get("guards") or [],
                        "sinks": rec.get("sinks") or [],
                        "calls": rec.get("calls") or [],
                        "flags": rec.get("flags") or [],
                        "nonce_generators": rec.get("nonce_generators") or [],
                    }
                    for sid, rec in (ast_inv.get("symbols") or {}).items()
                },
            }
            atlas_file = out_path / "ast_surface_meta.json"
            atlas_file.write_text(json.dumps(atlas, indent=2, ensure_ascii=False), encoding="utf-8")
            saved_paths["ast_surface_meta_path"] = str(atlas_file)

        return report, saved_paths
