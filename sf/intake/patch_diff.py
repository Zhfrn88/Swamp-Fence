"""Patch-diff security guard delta analyzer for incomplete-patch & variant 0-day hunting."""

from __future__ import annotations

import difflib
import re
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from .wp_org import safe_extract_zip

_SECURITY_GUARD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("capability_check", re.compile(r"\b(?:current_user_can|user_can|is_super_admin|current_user_can_for_blog)\s*\(")),
    ("nonce_check", re.compile(r"\b(?:wp_verify_nonce|check_ajax_referer|check_admin_referer)\s*\(")),
    ("sql_prepare", re.compile(r"(?:->\s*prepare|\besc_sql)\s*\(")),
    ("integer_cast", re.compile(r"\b(?:absint|intval)\s*\(|\(\s*int\s*\)")),
    ("wp_sanitizer", re.compile(r"\bsanitize_[a-z0-9_]+\s*\(")),
    ("output_escape", re.compile(r"\b(?:esc_html|esc_attr|esc_url|esc_js|esc_textarea|wp_kses(?:_post)?)\s*\(")),
    ("path_or_mime_guard", re.compile(r"\b(?:realpath|wp_check_filetype(?:_and_ext)?| sanitize_file_name)\s*\(")),
    ("rest_permission_cb", re.compile(r"['\"]permission_callback['\"]\s*=>")),
)

_PHP_FUNC_DECL_RE = re.compile(
    r"^\s*(?:(?:public|protected|private|static|final|abstract)\s+)*function\s+&?\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(",
)


def _scan_guard_counts(lines: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for line in lines:
        stripped = line.strip()
        if stripped.startswith(("//", "#", "*", "/*")):
            continue
        for category, pattern in _SECURITY_GUARD_PATTERNS:
            matches = len(pattern.findall(line))
            if matches:
                counts[category] = counts.get(category, 0) + matches
    return counts


def _extract_php_functions_rough(source_text: str) -> dict[str, list[str]]:
    """Lightweight brace-balanced function splitter for fast line-level diff attribution."""
    lines = source_text.splitlines()
    functions: dict[str, list[str]] = {}
    idx = 0
    total = len(lines)

    while idx < total:
        m = _PHP_FUNC_DECL_RE.match(lines[idx])
        if not m:
            idx += 1
            continue

        fn_name = m.group(1)
        body_lines: list[str] = []
        brace_depth = 0
        opened = False

        while idx < total:
            ln = lines[idx]
            body_lines.append(ln)
            # Strip simple string literals before counting braces to avoid off-by-one on '{' in strings
            scrubbed = re.sub(r"'([^'\\]|\\.)*'|\"([^\"\\]|\\.)*\"", '""', ln)
            for ch in scrubbed:
                if ch == "{":
                    brace_depth += 1
                    opened = True
                elif ch == "}":
                    brace_depth -= 1
            idx += 1
            if opened and brace_depth <= 0:
                break
            if not opened and ";" in scrubbed:
                # Abstract / interface method declaration
                break

        functions[fn_name] = body_lines
    return functions


@contextmanager
def _materialize_plugin_root(path_or_zip: Path) -> Iterator[Path]:
    src = Path(path_or_zip).resolve()
    if src.is_dir():
        yield src
        return
    with tempfile.TemporaryDirectory(prefix="sf_patchdiff_") as tmp:
        extracted = safe_extract_zip(src, Path(tmp))
        yield extracted


def _collect_php_files(root: Path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for item in sorted(root.rglob("*.php")):
        if not item.is_file():
            continue
        rel = item.relative_to(root).as_posix()
        parts = rel.split("/")
        if any(seg in (".git", "node_modules", "tests") for seg in parts):
            continue
        if item.stat().st_size > 2 * 1024 * 1024:
            continue
        out[rel] = item
    return out


@dataclass(frozen=True)
class FunctionGuardDelta:
    """Records a specific PHP function/method that gained security guards in a newer release."""

    rel_file: str
    function_name: str
    added_guards: dict[str, int]
    unpatched_siblings_in_file: list[str]
    diff_excerpt: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rel_file": self.rel_file,
            "function_name": self.function_name,
            "added_guards": dict(self.added_guards),
            "unpatched_siblings_in_file": list(self.unpatched_siblings_in_file),
            "diff_excerpt": self.diff_excerpt,
        }


@dataclass(frozen=True)
class PatchDiffReport:
    """Summary of security patches and candidate sibling variants between two plugin releases."""

    old_label: str
    new_label: str
    php_files_added: list[str]
    php_files_modified: list[str]
    security_patched_functions: list[FunctionGuardDelta]
    variant_boost_files: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_label": self.old_label,
            "new_label": self.new_label,
            "php_files_added": list(self.php_files_added),
            "php_files_modified": list(self.php_files_modified),
            "security_patched_functions": [f.to_dict() for f in self.security_patched_functions],
            "variant_boost_files": dict(self.variant_boost_files),
        }


class PatchDiffAnalyzer:
    """Compares old vs new plugin releases to highlight incomplete fixes and unpatched sibling handlers."""

    def analyze(self, old_source: Path, new_source: Path) -> PatchDiffReport:
        with _materialize_plugin_root(old_source) as old_root, _materialize_plugin_root(new_source) as new_root:
            old_files = _collect_php_files(old_root)
            new_files = _collect_php_files(new_root)

            old_keys = set(old_files.keys())
            new_keys = set(new_files.keys())

            added_files = sorted(new_keys - old_keys)
            common_files = sorted(old_keys & new_keys)

            modified_files: list[str] = []
            patched_functions: list[FunctionGuardDelta] = []
            security_patched_dirs: dict[str, list[str]] = {}
            variant_boost_files: dict[str, str] = {}

            # Newly added PHP files are prime targets for fresh functionality flaws
            for af in added_files:
                variant_boost_files[af] = "newly_added_php_file_in_release"

            for rel in common_files:
                old_text = old_files[rel].read_text(encoding="utf-8", errors="replace")
                new_text = new_files[rel].read_text(encoding="utf-8", errors="replace")
                if old_text == new_text:
                    continue

                modified_files.append(rel)
                old_funcs = _extract_php_functions_rough(old_text)
                new_funcs = _extract_php_functions_rough(new_text)

                patched_in_this_file: list[str] = []
                unchanged_in_this_file: list[str] = [
                    fn for fn in sorted(new_funcs.keys())
                    if fn in old_funcs and old_funcs[fn] == new_funcs[fn] and fn != "__construct"
                ]

                file_guard_summaries: list[tuple[str, dict[str, int], str]] = []
                for fn_name, new_body in new_funcs.items():
                    old_body = old_funcs.get(fn_name, [])
                    if old_body == new_body:
                        continue
                    old_counts = _scan_guard_counts(old_body)
                    new_counts = _scan_guard_counts(new_body)

                    gained: dict[str, int] = {}
                    for cat, n_cnt in new_counts.items():
                        delta = n_cnt - old_counts.get(cat, 0)
                        if delta > 0:
                            gained[cat] = delta

                    if gained:
                        patched_in_this_file.append(fn_name)
                        udiff = list(
                            difflib.unified_diff(
                                old_body,
                                new_body,
                                fromfile=f"a/{rel}:{fn_name}",
                                tofile=f"b/{rel}:{fn_name}",
                                lineterm="",
                                n=2,
                            )
                        )
                        excerpt = "\n".join(udiff[:35])
                        file_guard_summaries.append((fn_name, gained, excerpt))

                if file_guard_summaries:
                    parent_dir = str(Path(rel).parent.as_posix())
                    for fn_name, gained, excerpt in file_guard_summaries:
                        guard_desc = ",".join(f"+{v} {k}" for k, v in sorted(gained.items()))
                        security_patched_dirs.setdefault(parent_dir, []).append(f"{rel}::{fn_name} ({guard_desc})")
                        patched_functions.append(
                            FunctionGuardDelta(
                                rel_file=rel,
                                function_name=fn_name,
                                added_guards=gained,
                                unpatched_siblings_in_file=unchanged_in_this_file[:20],
                                diff_excerpt=excerpt,
                            )
                        )
                    if unchanged_in_this_file:
                        summary = "; ".join(
                            f"{fn} added {','.join(g.keys())}" for fn, g, _ in file_guard_summaries
                        )
                        variant_boost_files[rel] = f"sibling_methods_in_security_patched_file ({summary})"

            # Boost untouched sibling PHP files residing in the same directory as a security-patched file
            for rel in common_files:
                if rel in variant_boost_files or rel in modified_files:
                    continue
                parent_dir = str(Path(rel).parent.as_posix())
                if parent_dir in security_patched_dirs:
                    peers = ", ".join(security_patched_dirs[parent_dir][:3])
                    variant_boost_files[rel] = f"untouched_file_in_security_patched_dir (patched peers: {peers})"

            return PatchDiffReport(
                old_label=Path(old_source).name,
                new_label=Path(new_source).name,
                php_files_added=added_files,
                php_files_modified=modified_files,
                security_patched_functions=patched_functions,
                variant_boost_files=variant_boost_files,
            )
