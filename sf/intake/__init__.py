"""Stage 1 Target Intake: WordPress.org metadata/downloader, Wordfence deduplication, and patch-diff variant hunter."""

from __future__ import annotations

from .patch_diff import FunctionGuardDelta, PatchDiffAnalyzer, PatchDiffReport
from .wordfence import KnownAdvisory, WordfenceAdvisoryIndex, is_version_in_range, php_version_compare
from .wp_org import PluginMetadata, WordPressOrgClient, safe_extract_zip

__all__ = [
    "FunctionGuardDelta",
    "KnownAdvisory",
    "PatchDiffAnalyzer",
    "PatchDiffReport",
    "PluginMetadata",
    "WordPressOrgClient",
    "WordfenceAdvisoryIndex",
    "is_version_in_range",
    "php_version_compare",
    "safe_extract_zip",
]
