"""Empirical WordPress Plugin & Theme ecosystem detector for Wordfence Bug Bounty targets."""

from __future__ import annotations

import json
import re
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from ..errors import ScopeViolationError
from ..intake.wp_org import safe_extract_zip

_SKIP_DIRS = frozenset({".git", "node_modules", "vendor", "__pycache__", ".pytest_cache", "tests"})


@contextmanager
def _materialize_wp_target(source_path: Path) -> Iterator[Path]:
    resolved = Path(source_path).resolve()
    if resolved.is_dir():
        yield resolved
        return
    with tempfile.TemporaryDirectory(prefix="sf_wp_detect_") as tmp:
        yield safe_extract_zip(resolved, Path(tmp))


@dataclass(frozen=True)
class WordPressStackReport:
    """Measured WordPress component profile (Plugin vs Theme, WooCommerce, Gutenberg, REST, AJAX, Custom Tables)."""

    root_path: str
    target_kind: str  # wordpress_plugin | wordpress_theme | non_wordpress
    php_file_count: int
    js_file_count: int
    detected_surfaces: list[str]
    composer_dependencies: dict[str, str]
    is_wordfence_compatible: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_path": self.root_path,
            "target_kind": self.target_kind,
            "php_file_count": self.php_file_count,
            "js_file_count": self.js_file_count,
            "detected_surfaces": list(self.detected_surfaces),
            "composer_dependencies": dict(self.composer_dependencies),
            "is_wordfence_compatible": self.is_wordfence_compatible,
        }


class WordPressEcosystemDetector:
    """Verifies a target archive/folder is a genuine WordPress Plugin or Theme and maps its attack surfaces."""

    def detect(self, target_path: Path) -> WordPressStackReport:
        with _materialize_wp_target(Path(target_path)) as root:
            php_cnt = 0
            js_cnt = 0
            has_plugin_header = False
            has_theme_style = (root / "style.css").is_file() and (root / "functions.php").is_file()
            surfaces: set[str] = set()
            deps: dict[str, str] = {}

            if (root / "composer.json").is_file():
                try:
                    comp = json.loads((root / "composer.json").read_text(encoding="utf-8", errors="replace"))
                    for k, v in (comp.get("require") or {}).items():
                        deps[str(k)] = str(v)
                except (OSError, json.JSONDecodeError):
                    pass

            for item in root.rglob("*"):
                if not item.is_file():
                    continue
                if any(p in _SKIP_DIRS for p in item.relative_to(root).parts):
                    continue

                ext = item.suffix.lower()
                if ext in (".js", ".jsx", ".ts", ".tsx"):
                    js_cnt += 1
                elif ext in (".php", ".inc", ".phtml"):
                    php_cnt += 1
                    if item.stat().st_size > 1_500_000:
                        continue
                    txt = item.read_text(encoding="utf-8", errors="replace")
                    if not has_plugin_header and re.search(r"Plugin Name\s*:\s*\S+", txt[:4096], re.IGNORECASE):
                        has_plugin_header = True
                    if "register_rest_route" in txt:
                        surfaces.add("WP_REST_API")
                    if "wp_ajax_nopriv_" in txt:
                        surfaces.add("WP_AJAX_NOPRIV")
                    if "wp_ajax_" in txt:
                        surfaces.add("WP_AJAX_AUTH")
                    if "wc_ajax_" in txt or "woocommerce_api_" in txt:
                        surfaces.add("WOOCOMMERCE_ENDPOINTS")
                    if "admin_post_" in txt:
                        surfaces.add("WP_ADMIN_POST")
                    if "add_shortcode" in txt:
                        surfaces.add("WP_SHORTCODE")
                    if "register_block_type" in txt and "render_callback" in txt:
                        surfaces.add("GUTENBERG_SSR_BLOCK")
                    if "elementor/widgets" in txt:
                        surfaces.add("ELEMENTOR_WIDGET")
                    if "$wpdb" in txt:
                        surfaces.add("WPDB_SQL_AND_TABLES")
                    if "as_enqueue_async_action" in txt or "wp_schedule_single_event" in txt or "wp_schedule_event" in txt:
                        surfaces.add("WP_CRON_OR_ACTION_SCHEDULER")

            if has_plugin_header or (php_cnt > 0 and surfaces):
                kind = "wordpress_plugin"
                compatible = True
            elif has_theme_style and php_cnt > 0:
                kind = "wordpress_theme"
                compatible = True
            else:
                kind = "non_wordpress"
                compatible = False

            return WordPressStackReport(
                root_path=str(Path(target_path).resolve()),
                target_kind=kind,
                php_file_count=php_cnt,
                js_file_count=js_cnt,
                detected_surfaces=sorted(surfaces),
                composer_dependencies=deps,
                is_wordfence_compatible=compatible,
            )

    def assert_wordfence_target(self, target_path: Path) -> WordPressStackReport:
        rep = self.detect(target_path)
        if not rep.is_wordfence_compatible:
            raise ScopeViolationError(
                f"Target {target_path} bukan WordPress Plugin atau Theme yang valid untuk Wordfence Bug Bounty."
            )
        return rep
