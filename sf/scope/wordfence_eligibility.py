"""Wordfence Bug Bounty Program eligibility rules, PR:H exclusions, and anti-noise filters."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Any

# Holiday Slow-Down window (Dec 15 - Jan 15): High-Threat ONLY, 1,000+ active installs, for all
# researcher tiers, exploitable by unauthenticated or low-level authenticated (Subscriber/Customer)
# attackers. Single source of truth for the window's class allowlist, transcribed from the published
# Wordfence notice:
#   * Arbitrary PHP File Upload or Read        -> arbitrary_file_operation
#   * Arbitrary PHP File Deletion             -> arbitrary_file_operation
#   * Arbitrary Options Update                -> unauthorized_state_mutation (non-noise key)
#   * Remote Code Execution                   -> arbitrary_file_operation (exec file)
#   * Authentication Bypass to Admin          -> authentication_bypass
#   * Privilege Escalation to Admin           -> authorization_bypass, admin-equivalent only
# NOT accepted during the window (returns Jan 15): SQL Injection, SSRF, open redirect, XSS, IDOR/data
# exposure, and CSRF (a CSRF needs a victim session, so it is not directly exploitable by an
# unauthenticated or Subscriber/Customer attacker).
HOLIDAY_SLOWDOWN_INVARIANTS = frozenset(
    {
        "authentication_bypass",
        "authorization_bypass",
        "arbitrary_file_operation",
        "unauthorized_state_mutation",
    }
)

# Capabilities that mean the attacker reached administrator-equivalent power. Only these make a
# missing-capability finding count as Privilege Escalation to Admin during the Holiday Slow-Down.
ADMIN_EQUIVALENT_CAPS = frozenset(
    {
        "manage_options", "manage_network", "manage_network_options",
        "install_plugins", "activate_plugins", "edit_plugins", "delete_plugins", "update_plugins",
        "update_core", "edit_themes", "switch_themes", "edit_theme_options",
        "create_users", "edit_users", "delete_users", "promote_users", "list_users",
        "unfiltered_html", "edit_others_posts", "moderate_comments", "import", "export",
    }
)

# Security-relevant wording that must survive the bookkeeping-option noise filter (`*_cache`, `*_version`, ...).
_SECURITY_OPTION_TOKENS = (
    "waf",
    "firewall",
    "security",
    "rules",
    "rule",
    "role",
    "cap",
    "auth",
    "secret",
    "token",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "credential",
    "licen",
    "permission",
    "admin",
    "allow",
    "deny",
    "blacklist",
    "whitelist",
    "blocklist",
    "allowlist",
)


def is_holiday_slowdown_window(today: date | None = None) -> bool:
    """Return True during Wordfence's annual Dec 15 - Jan 15 Holiday Slow-Down."""
    d = today or datetime.now(timezone.utc).date()
    return (d.month == 12 and d.day >= 15) or (d.month == 1 and d.day <= 15)

# Tier-1 primary Wordfence bounty actors: unauthenticated (PR:N) and default registration roles (PR:L).
WORDFENCE_PRIMARY_ACTORS = frozenset({"unauthenticated", "subscriber", "customer"})

# Mid-privilege roles granted by an admin: excluded for routine content/XSS unless high-impact escalation.
MID_PRIV_RESTRICTED_ACTORS = frozenset({"contributor", "author"})

# High-privilege or contrived admin-delegated actors rejected from Wordfence bounty promotion (PR:H / out-of-scope).
HIGH_PRIV_OUT_OF_SCOPE_ACTORS = frozenset(
    {
        "editor",
        "administrator",
        "super_admin",
        "shop_manager",
        "create_users",
        "acui_creator",
        "manage_options",
    }
)

# Exact WordPress site-takeover options where arbitrary control grants administrative impact (exact match ONLY).
CRITICAL_SITE_TAKEOVER_OPTIONS = frozenset(
    {
        "users_can_register",
        "default_role",
        "admin_email",
        "siteurl",
        "home",
        "active_plugins",
        "template",
        "stylesheet",
        "wp_user_roles",
        "sf_canary_option",  # Lab proxy proving arbitrary attacker-controlled option key overwrite
    }
)

# Ephemeral / bookkeeping WordPress options automatically updated during normal requests (not security violations).
_NOISE_EXACT_OPTIONS = frozenset(
    {
        "cron",
        "rewrite_rules",
        "recently_activated",
        "can_compress_scripts",
        "auto_core_update_notified",
        "pmpro_addons_timestamp",
        "acui_history",
        "acui_last_import_log",
    }
)

_NOISE_OPTION_PREFIXES = (
    "_transient_",
    "_site_transient_",
    "sf_probe_",
)

_NOISE_OPTION_SUFFIXES = (
    "_timestamp",
    "_last_run",
    "_last_sync",
    "_last_import_log",
    "_history",
    "_cache",
    "_version",
    "_db_version",
)

# Cosmetic UI notice/banner options whose toggle/CSRF is explicitly excluded by Wordfence unless PR:N site-wide abuse.
_COSMETIC_NOTICE_PATTERNS = re.compile(
    r"(?:^|_)(?:dismiss|hide_notice|hide_banner|notice_dismissed|admin_notice|welcome_banner|onboarding_step|rating_notice|black_friday)(?:$|_)",
    re.IGNORECASE,
)

# Mid-privilege actors (Contributor/Author) can ONLY qualify for high/critical boundary breaks, never routine content/UI tweaks.
_HIGH_IMPACT_INVARIANTS_FOR_MID_PRIV = frozenset(
    {
        "authentication_bypass",
        "sql_structure_anomaly",
        "arbitrary_file_operation",
    }
)


def extract_signal_target(signal: str, prefixes: tuple[str, ...]) -> str | None:
    """Extract the exact option/table/symbol identifier following a signal prefix."""
    for pref in prefixes:
        if signal.startswith(pref):
            return signal[len(pref) :].strip()
    return None


def extract_mutated_options(signals: list[str]) -> list[str]:
    """Return exact option names reported across oracle state-mutation signals."""
    prefixes = (
        "option_mutated:",
        "option_modified:",
        "option_added:",
        "option_deleted:",
        "watched_option_mutated:",
    )
    opts: list[str] = []
    for sig in signals:
        target = extract_signal_target(str(sig), prefixes)
        if target and target not in opts:
            opts.append(target)
    return opts


def is_noise_option(option_name: str) -> bool:
    """Return True for benign bookkeeping/cache/transient options unsuitable as implicit security signals."""
    low = (option_name or "").strip().lower()
    if not low:
        return True
    if low in CRITICAL_SITE_TAKEOVER_OPTIONS:
        return False
    # A security-relevant setting (rules, roles, capabilities, secrets, allow/deny lists, ...) is never
    # bookkeeping, even when its name carries a `_cache` / `_version` / `_history` suffix.
    if any(tok in low for tok in _SECURITY_OPTION_TOKENS):
        return False
    if low in _NOISE_EXACT_OPTIONS:
        return True
    if any(low.startswith(pref) for pref in _NOISE_OPTION_PREFIXES):
        return True
    if any(low.endswith(suf) for suf in _NOISE_OPTION_SUFFIXES):
        return True
    return False


def is_cosmetic_notice_option(option_name: str) -> bool:
    """Return True for cosmetic banner/notice-dismiss options out-of-scope for Wordfence bounties."""
    low = (option_name or "").strip().lower()
    if not low or low in CRITICAL_SITE_TAKEOVER_OPTIONS:
        return False
    return bool(_COSMETIC_NOTICE_PATTERNS.search(low))


@dataclass(frozen=True)
class WordfenceEligibilityResult:
    """Structured Wordfence Bug Bounty eligibility decision enforced before confirmation & reporting."""

    eligible: bool
    eligibility_tier: str  # TIER1_WORDFENCE_BOUNTY | TIER2_CONDITIONAL | INELIGIBLE_OUT_OF_SCOPE
    rejection_code: str  # ELIGIBLE | OUT_OF_SCOPE_PR_H | OUT_OF_SCOPE_MID_PRIV_LOW_IMPACT | TRIVIAL_OR_NOISE_MUTATION | VACUOUS_ASSERTIONS | COSMETIC_CSRF | BELOW_INSTALL_THRESHOLD | CLOSED_PLUGIN | KNOWN_DUPLICATE
    actor_tier: str  # PR:N | PR:L | PR:L_MID_PRIV | PR:H_EXCLUDED
    reasons: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "eligible": self.eligible,
            "eligibility_tier": self.eligibility_tier,
            "rejection_code": self.rejection_code,
            "actor_tier": self.actor_tier,
            "reasons": list(self.reasons),
        }


class WordfenceEligibilityGate:
    """Single Source of Truth filtering out PR:H, contrived roles, noise options, and low-value findings."""

    @staticmethod
    def _classify_actor_tier(actor: str, invariant: str) -> str:
        low = (actor or "unauthenticated").strip().lower()
        if invariant == "csrf_state_mutation" or low == "unauthenticated":
            return "PR:N"
        if low in WORDFENCE_PRIMARY_ACTORS:
            return "PR:L"
        if low in MID_PRIV_RESTRICTED_ACTORS:
            return "PR:L_MID_PRIV"
        return "PR:H_EXCLUDED"

    @classmethod
    def evaluate(
        cls,
        hypothesis: dict[str, Any],
        *,
        cvss_base_score: float | None = None,
        active_installs: int | None = None,
        is_closed: bool = False,
        allow_mid_priv_escalation: bool = True,
        holiday_slowdown: bool = False,
    ) -> WordfenceEligibilityResult:
        """Evaluate whether a candidate finding satisfies real Wordfence Bug Bounty program criteria."""
        reasons: list[str] = []
        vspec = hypothesis.get("verification_spec") or {}
        actor = str(vspec.get("actor") or hypothesis.get("actor") or "unauthenticated").strip().lower()
        inv = str(hypothesis.get("violated_invariant") or hypothesis.get("invariant_class") or "").strip()
        assertions = vspec.get("assertions") if isinstance(vspec.get("assertions"), dict) else {}

        oracle = hypothesis.get("oracle") or {}
        oracle_detail = oracle.get("detail") or {}
        signals: list[str] = [
            str(s)
            for s in (
                oracle_detail.get("signals")
                or hypothesis.get("signals")
                or []
            )
        ]
        dedup = hypothesis.get("deduplication") or {}

        actor_tier = cls._classify_actor_tier(actor, inv)

        if dedup.get("is_known_duplicate"):
            reasons.append("Overlaps with existing public Wordfence advisory (known duplicate).")
            return WordfenceEligibilityResult(
                eligible=False,
                eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                rejection_code="KNOWN_DUPLICATE",
                actor_tier=actor_tier,
                reasons=reasons,
            )

        if is_closed:
            reasons.append("Plugin is closed/removed on WordPress.org (out-of-scope for Wordfence bounty).")
            return WordfenceEligibilityResult(
                eligible=False,
                eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                rejection_code="CLOSED_PLUGIN",
                actor_tier=actor_tier,
                reasons=reasons,
            )

        # 1. Hard PR:H / Editor / Admin / Contrived custom-capability exclusion
        if actor_tier == "PR:H_EXCLUDED" or actor in HIGH_PRIV_OUT_OF_SCOPE_ACTORS:
            reasons.append(
                f"Actor {actor!r} requires high/admin-equivalent privileges (PR:H / Editor / Shop Manager / custom create_users), "
                "which is OUT OF SCOPE for Wordfence Bug Bounty main findings."
            )
            return WordfenceEligibilityResult(
                eligible=False,
                eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                rejection_code="OUT_OF_SCOPE_PR_H",
                actor_tier="PR:H_EXCLUDED",
                reasons=reasons,
            )

        # 2. Enforce meaningful non-noise, non-vacuous impact signals
        substantive_signals = [s for s in signals if not s.startswith("telemetry:")]
        mutated_opts = extract_mutated_options(substantive_signals)
        non_noise_opts = [o for o in mutated_opts if not is_noise_option(o)]
        has_priv_takeover = any(
            s.startswith(("user_privilege_mutated:", "rogue_administrator_created"))
            for s in substantive_signals
        ) or any(o in CRITICAL_SITE_TAKEOVER_OPTIONS for o in non_noise_opts)
        has_custom_table = any(s.startswith("custom_table_mutated:") for s in substantive_signals)
        has_user_or_post = any(
            s.startswith(("users_added:", "users_deleted:", "posts_mutated:"))
            for s in substantive_signals
        )
        has_file_impact = any(
            s.startswith(("exec_file_", "upload_deleted:", "target_file_written:", "arbitrary_file_content_read:"))
            for s in substantive_signals
        )

        if oracle and oracle.get("passed") and not substantive_signals:
            reasons.append("Oracle passed without any substantive security-impact signals.")
            return WordfenceEligibilityResult(
                eligible=False,
                eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                rejection_code="TRIVIAL_OR_NOISE_MUTATION",
                actor_tier=actor_tier,
                reasons=reasons,
            )

        if inv == "unauthorized_state_mutation" and substantive_signals:
            # Reject bookkeeping/timestamp/transient-only mutations
            if not (non_noise_opts or has_priv_takeover or has_custom_table or has_user_or_post):
                reasons.append(
                    f"Only benign bookkeeping/timestamp/transient options mutated ({mutated_opts}); "
                    "no security boundary was broken."
                )
                return WordfenceEligibilityResult(
                    eligible=False,
                    eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                    rejection_code="TRIVIAL_OR_NOISE_MUTATION",
                    actor_tier=actor_tier,
                    reasons=reasons,
                )

            # Reject purely cosmetic notice/banner dismissals
            if (
                non_noise_opts
                and all(is_cosmetic_notice_option(o) for o in non_noise_opts)
                and not (has_priv_takeover or has_custom_table or has_user_or_post)
            ):
                reasons.append(
                    f"Only cosmetic UI notice/banner flag mutated ({non_noise_opts}); out of scope for Wordfence bounty."
                )
                return WordfenceEligibilityResult(
                    eligible=False,
                    eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                    rejection_code="TRIVIAL_OR_NOISE_MUTATION",
                    actor_tier=actor_tier,
                    reasons=reasons,
                )

            # Enforce explicit target assertions when only generic options exist (no vacuous empty-assertion confirmation)
            has_explicit_assert = any(
                bool(assertions.get(k))
                for k in (
                    "expected_mutated_options",
                    "expected_custom_tables",
                    "expected_posts_mutated",
                    "expected_users_mutated",
                    "expected_privilege_escalation",
                )
            )
            if not has_explicit_assert and not (has_custom_table or has_priv_takeover):
                reasons.append(
                    "VerificationSpec for unauthorized_state_mutation omitted explicit target assertions "
                    "(expected_mutated_options / expected_custom_tables / expected_privilege_escalation)."
                )
                return WordfenceEligibilityResult(
                    eligible=False,
                    eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                    rejection_code="VACUOUS_ASSERTIONS",
                    actor_tier=actor_tier,
                    reasons=reasons,
                )

        # Decisive high-impact outcome (takeover / file op / user write): also what makes an
        # unauthenticated CSRF submittable during the Holiday Slow-Down window.
        holiday_high_impact_csrf = bool(has_priv_takeover or has_file_impact or has_user_or_post)

        if inv == "csrf_state_mutation":
            if holiday_slowdown:
                reasons.append(
                    "Wordfence Holiday Slow-Down (Dec 15 – Jan 15) does not list CSRF among the accepted "
                    "classes, and a CSRF needs a victim session, so it is not exploitable by an "
                    "unauthenticated or Subscriber/Customer attacker."
                )
                return WordfenceEligibilityResult(
                    eligible=False,
                    eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                    rejection_code="OUT_OF_SCOPE_HOLIDAY_CLASS",
                    actor_tier=actor_tier,
                    reasons=reasons,
                )
            probe_str = str((vspec.get("probe_request") or {})).lower()
            if (
                all(is_cosmetic_notice_option(o) for o in non_noise_opts) and non_noise_opts
            ) or (
                not has_priv_takeover
                and not has_file_impact
                and not has_user_or_post
                and not has_custom_table
                and any(tok in probe_str for tok in ("dismiss", "hide_notice", "hide_banner", "notice"))
            ):
                reasons.append("Cosmetic notice-dismissal or trivial read/UI CSRF is explicitly excluded by Wordfence.")
                return WordfenceEligibilityResult(
                    eligible=False,
                    eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                    rejection_code="COSMETIC_CSRF",
                    actor_tier=actor_tier,
                    reasons=reasons,
                )

        # 2b. Wordfence Holiday Slow-Down (Dec 15 – Jan 15): strictly Unauth/Subscriber/Customer + 6 High-Threat classes on >=1,000 installs.
        if holiday_slowdown:
            if actor_tier not in ("PR:N", "PR:L"):
                reasons.append(
                    f"Actor {actor!r} ({actor_tier}) is OUT OF SCOPE during Wordfence Holiday Slow-Down (Dec 15 – Jan 15); "
                    "only Unauthenticated or low-level authenticated (Subscriber/Customer) attackers are accepted."
                )
                return WordfenceEligibilityResult(
                    eligible=False,
                    eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                    rejection_code="OUT_OF_SCOPE_HOLIDAY_ACTOR",
                    actor_tier=actor_tier,
                    reasons=reasons,
                )
            # Keep the published six-class window strict. A generic state write,
            # custom-table mutation, or user/post write is not automatically an
            # Arbitrary Options Update. The frozen oracle evidence must identify
            # the exact accepted impact class.
            is_holiday_high_threat = (
                (inv == "arbitrary_file_operation" and has_file_impact)
                or (inv == "authentication_bypass" and bool(substantive_signals))
                or (
                    inv == "authorization_bypass"
                    and str(assertions.get("required_capability") or "").strip() in ADMIN_EQUIVALENT_CAPS
                )
                or (inv == "unauthorized_state_mutation" and bool(non_noise_opts))
            )
            if not is_holiday_high_threat:
                reasons.append(
                    f"Invariant {inv!r} is OUT OF SCOPE during Wordfence Holiday Slow-Down (Dec 15 – Jan 15). "
                    "Accepted ONLY: Arbitrary PHP File Upload or Read, Arbitrary PHP File Deletion, "
                    "Arbitrary Options Update, Remote Code Execution, Authentication Bypass to "
                    "Admin, or Privilege Escalation to Admin."
                )
                return WordfenceEligibilityResult(
                    eligible=False,
                    eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                    rejection_code="OUT_OF_SCOPE_HOLIDAY_CLASS",
                    actor_tier=actor_tier,
                    reasons=reasons,
                )
            if active_installs is not None and active_installs < 1_000:
                reasons.append(
                    f"Active installations ({active_installs}) < 1,000 minimum threshold during Wordfence Holiday Slow-Down."
                )
                return WordfenceEligibilityResult(
                    eligible=False,
                    eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                    rejection_code="BELOW_INSTALL_THRESHOLD",
                    actor_tier=actor_tier,
                    reasons=reasons,
                )
            reasons.append("Meets Wordfence Holiday Slow-Down criteria (PR:N/PR:L High-Threat class on >=1,000 installs).")
            return WordfenceEligibilityResult(
                eligible=True,
                eligibility_tier="HOLIDAY_SLOWDOWN_HIGH_THREAT",
                actor_tier=actor_tier,
                rejection_code="ELIGIBLE",
                reasons=reasons,
            )

        # 3. Mid-privilege restriction: Contributor/Author rules differ by Wordfence install tier.
        #    - < 50,000 installs (or unknown): require Privilege Escalation / SQLi / File Op / Auth Bypass / SSRF.
        #    - >= 50,000 installs (Standard Paid Tier): valid bugs >= 4.0 CVSS (incl. Stored XSS & sensitive IDOR/exposure)
        #      are in scope unless trivial/noise (already filtered above).
        if actor_tier == "PR:L_MID_PRIV":
            is_standard_50k_mid_priv_eligible = (
                active_installs is not None
                and active_installs >= 50_000
                and (cvss_base_score is None or cvss_base_score >= 4.0)
                and (
                    (inv == "unescaped_output_reflection" and bool(vspec.get("readback_request")))
                    or inv == "unauthorized_data_exposure"
                    or has_user_or_post
                )
            )
            is_high_impact = (
                inv in _HIGH_IMPACT_INVARIANTS_FOR_MID_PRIV
                or inv in ("open_redirect_or_ssrf", "authorization_bypass")
                or has_priv_takeover
                or has_custom_table
                or is_standard_50k_mid_priv_eligible
            )
            if not allow_mid_priv_escalation or not is_high_impact:
                reasons.append(
                    f"Actor {actor!r} (Contributor/Author) without Privilege Escalation / SQLi / Arbitrary File Op / Auth Bypass / SSRF "
                    "(or Stored XSS / Data Exposure on >=50,000 install plugins) is excluded from Wordfence bounty targets."
                )
                return WordfenceEligibilityResult(
                    eligible=False,
                    eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                    rejection_code="OUT_OF_SCOPE_MID_PRIV_LOW_IMPACT",
                    actor_tier=actor_tier,
                    reasons=reasons,
                )
            reasons.append(
                f"Mid-privilege actor {actor!r} passed eligibility gate (verify plugin does not explicitly trust Contributors with this boundary)."
            )

        # 4. Wordfence Active Installation Thresholds
        if active_installs is not None:
            if active_installs < 25:
                reasons.append(f"Active installations ({active_installs}) < 25 minimum Wordfence threshold.")
                return WordfenceEligibilityResult(
                    eligible=False,
                    eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                    rejection_code="BELOW_INSTALL_THRESHOLD",
                    actor_tier=actor_tier,
                    reasons=reasons,
                )
            if active_installs < 500:
                is_high_threat = (
                    (cvss_base_score is not None and cvss_base_score >= 7.0)
                    or has_priv_takeover
                    or inv in ("authentication_bypass", "sql_structure_anomaly", "arbitrary_file_operation")
                )
                if not is_high_threat:
                    reasons.append(
                        f"Active installations ({active_installs} in 25..499) only eligible for High-Threat (>=7.0) WordPress.org vulnerabilities."
                    )
                    return WordfenceEligibilityResult(
                        eligible=False,
                        eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                        rejection_code="BELOW_INSTALL_THRESHOLD",
                        actor_tier=actor_tier,
                        reasons=reasons,
                    )
            elif active_installs < 50_000:
                is_common_dangerous = (
                    (cvss_base_score is None or cvss_base_score >= 4.3)
                    and (
                        inv
                        in (
                            "authentication_bypass",
                            "sql_structure_anomaly",
                            "arbitrary_file_operation",
                            "unauthorized_data_exposure",
                            "unescaped_output_reflection",
                            "open_redirect_or_ssrf",
                            "csrf_state_mutation",
                        )
                        or has_priv_takeover
                        or has_custom_table
                        or has_user_or_post
                        or (bool(non_noise_opts) and actor_tier in ("PR:N", "PR:L"))
                    )
                )
                if not is_common_dangerous:
                    reasons.append(
                        f"Active installations ({active_installs} < 50,000) requires Common & Dangerous / High-Threat class for bounty eligibility."
                    )
                    return WordfenceEligibilityResult(
                        eligible=False,
                        eligibility_tier="INELIGIBLE_OUT_OF_SCOPE",
                        rejection_code="BELOW_INSTALL_THRESHOLD",
                        actor_tier=actor_tier,
                        reasons=reasons,
                    )

        tier = "TIER2_CONDITIONAL" if actor_tier == "PR:L_MID_PRIV" else "TIER1_WORDFENCE_BOUNTY"
        if not reasons:
            reasons.append(f"Meets Wordfence Bug Bounty actor ({actor_tier}) and non-trivial security impact criteria.")
        return WordfenceEligibilityResult(
            eligible=True,
            eligibility_tier=tier,
            rejection_code="ELIGIBLE",
            actor_tier=actor_tier,
            reasons=reasons,
        )
