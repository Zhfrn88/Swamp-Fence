"""Post-Freeze Novelty & Root-Cause Assessor (strictly gated on `evidence_frozen == True`)."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..errors import InvariantViolationError
from ..intake.patch_diff import PatchDiffReport
from ..intake.wordfence import KnownAdvisory, WordfenceAdvisoryIndex

# Wordfence advisory CWE families compatible with each supported invariant class.
INVARIANT_TO_CWES: dict[str, set[int]] = {
    "unauthorized_state_mutation": {284, 285, 862, 863, 269},
    "authentication_bypass": {287, 288, 306},
    "unauthorized_data_exposure": {200, 639, 862, 863},
    "sql_structure_anomaly": {89},
    "arbitrary_file_operation": {22, 73, 434, 98},
    "csrf_state_mutation": {352},
    "unescaped_output_reflection": {79},
}


def _contains_identifier(title_low: str, token: str) -> bool:
    """Match an identifier token on word boundaries so 'save' never matches 'save_post' or 'saved'."""
    tok = token.strip().lower()
    if not tok:
        return False
    pattern = r"(?<![a-z0-9_])" + re.escape(tok) + r"(?![a-z0-9_])"
    return re.search(pattern, title_low) is not None


def advisory_matches_entrypoint(
    advisory: KnownAdvisory,
    entrypoint: dict[str, Any],
    violated_invariant: str | None = None,
) -> bool:
    """Deterministic duplicate check: endpoint identifier in advisory title AND compatible CWE family."""
    title_low = (advisory.title or "").lower()
    action_tok = str(entrypoint.get("action_name") or "").strip().lower()
    reg_file = Path(str(entrypoint.get("registered_file") or "")).name.lower()

    endpoint_mentioned = (
        (len(action_tok) >= 4 and _contains_identifier(title_low, action_tok))
        or (len(reg_file) >= 6 and _contains_identifier(title_low, reg_file))
    )
    if not endpoint_mentioned:
        return False

    target_cwes = INVARIANT_TO_CWES.get(str(violated_invariant or ""), set())
    if advisory.cwe_id and target_cwes:
        return advisory.cwe_id in target_cwes
    return True


@dataclass(frozen=True)
class NoveltyAssessmentResult:
    """Separates technical validity, root-cause novelty, disclosure, vendor confirmation, and eligibility."""

    novelty_id: str
    hypothesis_id: str
    frozen_manifest_sha256: str
    technical_validity: str
    root_cause_novelty: str
    severity_rating: str
    public_disclosure_status: str
    vendor_confirmation_status: str
    program_eligibility: str
    related_advisories: list[dict[str, Any]]
    patch_history_notes: list[str]
    zero_day_claim_guard: str
    assessed_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "novelty_id": self.novelty_id,
            "hypothesis_id": self.hypothesis_id,
            "frozen_manifest_sha256": self.frozen_manifest_sha256,
            "orthogonal_statuses": {
                "technical_validity": self.technical_validity,
                "root_cause_novelty": self.root_cause_novelty,
                "severity_rating": self.severity_rating,
                "public_disclosure_status": self.public_disclosure_status,
                "vendor_confirmation_status": self.vendor_confirmation_status,
                "program_eligibility": self.program_eligibility,
            },
            "related_advisories": list(self.related_advisories),
            "patch_history_notes": list(self.patch_history_notes),
            "zero_day_claim_guard": self.zero_day_claim_guard,
            "assessed_at_utc": self.assessed_at_utc,
        }


class PostFreezeNoveltyAssessor:
    """Performs external advisory & patch-history enrichment ONLY after evidence is cryptographically frozen."""

    def __init__(self, wordfence_index: WordfenceAdvisoryIndex | None = None) -> None:
        self.wordfence_index = wordfence_index

    @staticmethod
    def _verify_evidence_frozen(hypothesis_doc: dict[str, Any]) -> tuple[str, str]:
        oracle = hypothesis_doc.get("oracle") or {}
        manifest_sha = str(oracle.get("manifest_sha256") or "")
        ev_dir_str = str(oracle.get("evidence_dir") or "")

        if len(manifest_sha) != 64 or not ev_dir_str:
            raise InvariantViolationError(
                "PostFreezeNoveltyAssessor menolak eksekusi: bukti eksperimen belum dibekukan (manifest_sha256 kosong)."
            )

        manifest_file = Path(ev_dir_str) / "manifest.json"
        if not manifest_file.is_file():
            raise InvariantViolationError(
                f"PostFreezeNoveltyAssessor menolak eksekusi: file manifest.json tidak ada di {manifest_file}."
            )

        disk_sha = hashlib.sha256(manifest_file.read_bytes()).hexdigest()
        if disk_sha != manifest_sha:
            raise InvariantViolationError(
                f"PostFreezeNoveltyAssessor menolak eksekusi: hash manifest.json tidak cocok ({disk_sha} != {manifest_sha})."
            )

        validity = "VERIFIED_VIOLATION" if oracle.get("passed") else "NOT_VIOLATED_OR_FALSIFIED"
        return manifest_sha, validity

    def assess(
        self,
        hypothesis_doc: dict[str, Any],
        *,
        severity_rating: str = "Unrated",
        patch_diff: PatchDiffReport | None = None,
        active_installs: int | None = None,
        min_program_installs: int = 1_000,
    ) -> NoveltyAssessmentResult:
        """Enrich a frozen hypothesis without ever mutating its underlying discovery or oracle evidence."""
        manifest_sha, tech_validity = self._verify_evidence_frozen(hypothesis_doc)
        hyp_id = str(hypothesis_doc["hypothesis_id"])
        slug = str(hypothesis_doc.get("plugin_slug") or "").lower()
        ver = str(hypothesis_doc.get("plugin_version") or "")
        ep = hypothesis_doc.get("entrypoint") or {}
        violated_invariant = str(hypothesis_doc.get("violated_invariant") or "")

        exact_advisory_hits: list[dict[str, Any]] = []
        component_advisory_hits: list[dict[str, Any]] = []

        if self.wordfence_index is not None and slug:
            ver_query = None if ver in ("", "local", "precomputed") else ver
            advisories = self.wordfence_index.lookup_plugin(slug, version=ver_query)
            for adv in advisories:
                rec = {
                    "advisory_id": adv.advisory_id,
                    "cve": adv.cve,
                    "title": adv.title,
                    "cwe_id": adv.cwe_id,
                    "cvss_score": adv.cvss_score,
                }
                if advisory_matches_entrypoint(adv, ep, violated_invariant):
                    exact_advisory_hits.append(rec)
                else:
                    component_advisory_hits.append(rec)

        patch_notes: list[str] = []
        is_sibling_variant = False
        if patch_diff is not None:
            full_reg = str(ep.get("registered_file") or "").replace("\\", "/")
            if full_reg in patch_diff.variant_boost_files:
                is_sibling_variant = True
                patch_notes.append(f"{full_reg}: {patch_diff.variant_boost_files[full_reg]}")

        if exact_advisory_hits:
            public_status = "PUBLIC_ADVISORY_EXISTS"
            novelty_cls = "KNOWN_ROOT_CAUSE_DUPLICATE"
        elif is_sibling_variant:
            public_status = "NO_PUBLIC_RECORD_FOR_THIS_ENDPOINT"
            novelty_cls = "INCOMPLETE_PATCH_SIBLING_VARIANT"
        elif component_advisory_hits:
            public_status = "NO_PUBLIC_RECORD_FOR_THIS_ENDPOINT"
            novelty_cls = "NOVEL_IMPLEMENTATION_FLAW"
        else:
            public_status = "NO_PUBLIC_RECORD_FOUND"
            mech = str(hypothesis_doc.get("discovery_mechanism") or "")
            novelty_cls = (
                "NOVEL_ARCHITECTURAL_FLAW"
                if "cross_component" in mech or "lifecycle" in mech
                else "NOVEL_IMPLEMENTATION_FLAW"
            )

        if exact_advisory_hits:
            eligibility = "INELIGIBLE_KNOWN_DUPLICATE"
        elif active_installs is not None and active_installs < min_program_installs:
            eligibility = "BELOW_TIER_THRESHOLD"
        elif active_installs is not None:
            eligibility = "ELIGIBLE_IN_SCOPE"
        else:
            eligibility = "REQUIRES_SCOPE_TIER_CHECK"

        return NoveltyAssessmentResult(
            novelty_id=f"NOV-{hyp_id}",
            hypothesis_id=hyp_id,
            frozen_manifest_sha256=manifest_sha,
            technical_validity=tech_validity,
            root_cause_novelty=novelty_cls,
            severity_rating=severity_rating,
            public_disclosure_status=public_status,
            vendor_confirmation_status="NOT_SUBMITTED_UNCONFIRMED",
            program_eligibility=eligibility,
            related_advisories=(exact_advisory_hits + component_advisory_hits)[:10],
            patch_history_notes=patch_notes,
            zero_day_claim_guard=(
                "Absence from public CVE/Wordfence databases does NOT prove vendor ignorance; "
                "zero-day status remains unconfirmed until independent vendor triage verification."
            ),
            assessed_at_utc=datetime.now(timezone.utc).isoformat(),
        )
