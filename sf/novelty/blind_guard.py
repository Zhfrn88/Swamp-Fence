"""Zero-leakage firewall isolating Blind Discovery & Falsification from CVE/Advisory knowledge."""

from __future__ import annotations

import json
import re
from typing import Any

from ..errors import SwampFenceError


class BlindModeViolationError(SwampFenceError):
    """Raised if any CVE, advisory feed, or patch-hint data contaminates Blind Discovery."""


_CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_ADVISORY_URL_RE = re.compile(
    r"(?:wordfence\.com/threat-intel|nvd\.nist\.gov/vuln|wpscan\.com/vulnerability|patchstack\.com/database)",
    re.IGNORECASE,
)

_FORBIDDEN_BLIND_KEYS = frozenset(
    {
        "known_advisory_overlap",
        "known_advisories",
        "advisory_id",
        "cve_id",
        "patched_versions",
        "affected_ranges",
        "prior_patch_context",
        "duplicate_advisories",
        "ground_truth",
    }
)

_FORBIDDEN_AGENT_TOOLS = frozenset(
    {
        "search_web",
        "wf_check",
        "wf-check",
        "wordfence_lookup",
        "nvd_lookup",
        "cve_search",
    }
)


class BlindLeakageGuard:
    """Inspects prompts, slices, PKG bundles, and tool lists to guarantee strict Blind Discovery."""

    @classmethod
    def _redact_inline_doc_refs(cls, code: str) -> str:
        """Mask author changelog CVE/advisory strings inside PHP code blocks so blind guards never abort on target source comments."""
        scrubbed = _CVE_ID_RE.sub("DOC_REF_REDACTED", code)
        return _ADVISORY_URL_RE.sub("doc-ref-redacted.invalid", scrubbed)

    @classmethod
    def scrub_slice_dict_for_blind_mode(cls, slice_dict: dict[str, Any]) -> dict[str, Any]:
        """Return a clean copy of a slice/context payload with any advisory or patch-diff fields removed."""
        cleaned: dict[str, Any] = {}
        for k, v in slice_dict.items():
            if k in _FORBIDDEN_BLIND_KEYS:
                continue
            if k == "static_risk_flags" and isinstance(v, list):
                cleaned[k] = [flg for flg in v if flg != "VARIANT_PATCH_SIBLING"]
                continue
            if k in ("code_blocks", "included_blocks") and isinstance(v, list):
                sanitized_blocks: list[Any] = []
                for blk in v:
                    if isinstance(blk, dict) and isinstance(blk.get("code"), str):
                        b_copy = dict(blk)
                        b_copy["code"] = cls._redact_inline_doc_refs(b_copy["code"])
                        sanitized_blocks.append(b_copy)
                    else:
                        sanitized_blocks.append(blk)
                cleaned[k] = sanitized_blocks
                continue
            cleaned[k] = v
        return cleaned

    @classmethod
    def _walk_forbidden_keys(cls, obj: Any, path: str = "$") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                k_str = str(k)
                if k_str in _FORBIDDEN_BLIND_KEYS and v not in (None, [], {}, ""):
                    raise BlindModeViolationError(
                        f"Kebocoran Blind Discovery terdeteksi pada field terlarang {path}.{k_str}!"
                    )
                cls._walk_forbidden_keys(v, f"{path}.{k_str}")
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                cls._walk_forbidden_keys(item, f"{path}[{idx}]")

    @classmethod
    def assert_blind_payload(
        cls,
        payload: str | dict[str, Any],
        *,
        allowed_tools: list[str] | None = None,
    ) -> None:
        """Verify zero CVE IDs, advisory URLs, forbidden dict keys, or external lookup tools exist."""
        if allowed_tools:
            leaked_tools = sorted(set(allowed_tools) & _FORBIDDEN_AGENT_TOOLS)
            if leaked_tools:
                raise BlindModeViolationError(
                    f"Agen Blind Discovery tidak boleh memiliki akses tool advisory/web: {leaked_tools}"
                )

        if isinstance(payload, dict):
            cls._walk_forbidden_keys(payload)
            serialized = json.dumps(payload, ensure_ascii=False)
        else:
            serialized = str(payload)
            try:
                maybe_obj = json.loads(serialized)
                if isinstance(maybe_obj, (dict, list)):
                    cls._walk_forbidden_keys(maybe_obj)
            except json.JSONDecodeError:
                pass

        cve_match = _CVE_ID_RE.search(serialized)
        if cve_match:
            raise BlindModeViolationError(
                f"Kebocoran referensi CVE ({cve_match.group(0)}) terdeteksi di dalam konteks Blind Discovery!"
            )

        url_match = _ADVISORY_URL_RE.search(serialized)
        if url_match:
            raise BlindModeViolationError(
                f"Kebocoran URL database kerentanan ({url_match.group(0)}) terdeteksi di dalam konteks Blind Discovery!"
            )
