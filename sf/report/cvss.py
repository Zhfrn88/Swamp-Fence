"""Exact FIRST.org CVSS v3.1 Base Score calculator and deterministic WordPress vector derivation."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

from ..scope.wordfence_eligibility import CRITICAL_SITE_TAKEOVER_OPTIONS, extract_mutated_options

_AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC_WEIGHTS = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI_WEIGHTS = {"N": 0.85, "R": 0.62}
_CIA_WEIGHTS = {"NONE": 0.0, "N": 0.0, "L": 0.22, "H": 0.56}


def cvss31_roundup(val: float) -> float:
    """Official FIRST.org CVSS v3.1 Appendix A integer-scaled Roundup avoiding IEEE-754 float drift."""
    int_input = round(val * 100_000)
    if (int_input % 10_000) == 0:
        return int_input / 100_000.0
    return (math.floor(int_input / 10_000) + 1) / 10.0


def cvss31_severity_rating(score: float) -> str:
    if score <= 0.0:
        return "None"
    if score <= 3.9:
        return "Low"
    if score <= 6.9:
        return "Medium"
    if score <= 8.9:
        return "High"
    return "Critical"


@dataclass(frozen=True)
class CVSS31Result:
    """Immutable CVSS v3.1 vector, numerical score, qualitative rating, and sub-scores."""

    vector: str
    base_score: float
    rating: str
    impact_subscore: float
    exploitability_subscore: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "vector": self.vector,
            "base_score": self.base_score,
            "rating": self.rating,
            "impact_subscore": round(self.impact_subscore, 2),
            "exploitability_subscore": round(self.exploitability_subscore, 2),
        }


def calculate_cvss31(
    *,
    av: str = "N",
    ac: str = "L",
    pr: str = "N",
    ui: str = "N",
    s: str = "U",
    c: str = "N",
    i: str = "N",
    a: str = "N",
) -> CVSS31Result:
    """Compute exact CVSS v3.1 Base Score per FIRST.org v3.1 specification."""
    av_u, ac_u, pr_u, ui_u, s_u = av.upper(), ac.upper(), pr.upper(), ui.upper(), s.upper()
    c_u, i_u, a_u = c.upper(), i.upper(), a.upper()

    if av_u not in _AV_WEIGHTS or ac_u not in _AC_WEIGHTS or ui_u not in _UI_WEIGHTS:
        raise ValueError("Metrik AV/AC/UI CVSS v3.1 tidak valid.")
    if s_u not in ("U", "C") or pr_u not in _PR_UNCHANGED:
        raise ValueError("Metrik S/PR CVSS v3.1 tidak valid.")
    if c_u not in ("N", "L", "H") or i_u not in ("N", "L", "H") or a_u not in ("N", "L", "H"):
        raise ValueError("Metrik C/I/A CVSS v3.1 tidak valid.")

    iss = 1.0 - ((1.0 - _CIA_WEIGHTS[c_u]) * (1.0 - _CIA_WEIGHTS[i_u]) * (1.0 - _CIA_WEIGHTS[a_u]))

    if s_u == "U":
        impact = 6.42 * iss
        pr_weight = _PR_UNCHANGED[pr_u]
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * math.pow(iss - 0.02, 15)
        pr_weight = _PR_CHANGED[pr_u]

    exploitability = 8.22 * _AV_WEIGHTS[av_u] * _AC_WEIGHTS[ac_u] * pr_weight * _UI_WEIGHTS[ui_u]

    if impact <= 0.0:
        base_score = 0.0
    elif s_u == "U":
        base_score = cvss31_roundup(min(impact + exploitability, 10.0))
    else:
        base_score = cvss31_roundup(min(1.08 * (impact + exploitability), 10.0))

    vector = f"CVSS:3.1/AV:{av_u}/AC:{ac_u}/PR:{pr_u}/UI:{ui_u}/S:{s_u}/C:{c_u}/I:{i_u}/A:{a_u}"
    return CVSS31Result(
        vector=vector,
        base_score=base_score,
        rating=cvss31_severity_rating(base_score),
        impact_subscore=max(0.0, impact),
        exploitability_subscore=exploitability,
    )


def _has_privilege_takeover_signal(signals: list[str]) -> bool:
    """Detect site-takeover / role escalation using exact option names (never substring matching)."""
    if any(s.startswith(("user_privilege_mutated:", "rogue_administrator_created")) for s in signals):
        return True
    mutated_opts = extract_mutated_options(signals)
    return any(opt.lower() in CRITICAL_SITE_TAKEOVER_OPTIONS for opt in mutated_opts)


def derive_cvss31_for_finding(hypothesis: dict[str, Any]) -> CVSS31Result:
    """Derive an evidence-grounded Wordfence-aligned CVSS v3.1 vector from verified actor & oracle signals."""
    inv = str(hypothesis.get("violated_invariant") or "")
    vspec = hypothesis.get("verification_spec") or {}
    actor = str(vspec.get("actor") or "unauthenticated").lower()

    oracle_detail = ((hypothesis.get("oracle") or {}).get("detail")) or {}
    signals: list[str] = [str(s) for s in (oracle_detail.get("signals") or [])]

    # Map verified WordPress actor to Privileges Required (PR)
    if inv == "csrf_state_mutation" or actor == "unauthenticated":
        pr = "N"
    elif actor in ("subscriber", "customer", "contributor", "author"):
        pr = "L"
    else:
        pr = "H"

    # Default Network, Low Complexity, No User Interaction, Unchanged Scope
    av, ac, ui, scope = "N", "L", "N", "U"
    c, i, a = "N", "N", "N"

    if inv == "authentication_bypass":
        c, i, a = "H", "H", "H"

    elif inv == "sql_structure_anomaly":
        # In WordPress single-DB architecture, SQLi exposes wp_users/wp_options hashes & session keys (C:H)
        c, i, a = "H", "N", "N"

    elif inv == "unauthorized_state_mutation":
        if _has_privilege_takeover_signal(signals):
            c, i, a = "H", "H", "H"
        elif any(
            s.startswith("users_deleted:") or ("posts_mutated:" in s and ",del=0" not in s)
            for s in signals
        ):
            c, i, a = "N", "L", "L"
        else:
            c, i, a = "N", "L", "N"

    elif inv == "authorization_bypass":
        # Missing/ineffective authorization: the attacker performs a privileged read or action at
        # low privilege. Confidentiality is hit whenever the guarded resource or response is exposed.
        if any("capability_denied_but_request_proceeded:" in s for s in signals):
            c, i, a = "H", "L", "N"
        else:
            c, i, a = "H", "N", "N"

    elif inv == "unauthorized_data_exposure":
        c, i, a = "L", "N", "N"
        if any("user_pass" in s or "secret" in s or "PRIVATE" in s.upper() for s in signals):
            c = "H"

    elif inv == "arbitrary_file_operation":
        if any(s.startswith(("exec_file_added:", "exec_file_modified:")) for s in signals):
            c, i, a = "H", "H", "H"
        elif any("arbitrary_file_content_read:" in s for s in signals):
            c, i, a = "H", "N", "N"
        elif any("deleted:" in s for s in signals):
            c, i, a = "N", "H", "H"
        else:
            c, i, a = "N", "L", "N"

    elif inv == "csrf_state_mutation":
        pr = "N"
        ui = "R"
        if _has_privilege_takeover_signal(signals):
            c, i, a = "H", "H", "H"
        else:
            c, i, a = "N", "L", "N"

    elif inv == "unescaped_output_reflection":
        scope = "C"
        c, i, a = "L", "L", "N"
        # Stored XSS (verified via separate readback_request) requires UI:N when admin views page, or UI:R per Wordfence convention
        if vspec.get("readback_request"):
            ui = "N" if pr != "N" else "R"
        else:
            pr = "N"
            ui = "R"

    elif inv == "open_redirect_or_ssrf":
        if any(s.startswith("outbound_ssrf_canary") for s in signals):
            scope = "C"
            c, i, a = "L", "N", "N"
        else:
            # Open redirect typically requires User Interaction
            ui = "R"
            c, i, a = "N", "L", "N"

    else:
        c, i, a = "N", "L", "N"

    return calculate_cvss31(av=av, ac=ac, pr=pr, ui=ui, s=scope, c=c, i=i, a=a)
