"""Deterministic interpretation of lab observations into attacker-oriented next steps."""

from __future__ import annotations

from typing import Any


def classify_lab_observation(observation: dict[str, Any]) -> dict[str, Any]:
    """Turn one probe result into a bounded strategy directive for the next round."""
    http = observation.get("http_probe") if isinstance(observation.get("http_probe"), dict) else {}
    status = int(http.get("status_code") or 0)
    telemetry = observation.get("telemetry_summary") if isinstance(observation.get("telemetry_summary"), dict) else {}
    caps = telemetry.get("capability_checks") if isinstance(telemetry.get("capability_checks"), list) else []
    nonces = telemetry.get("nonce_checks") if isinstance(telemetry.get("nonce_checks"), list) else []
    diff = observation.get("state_diff") if isinstance(observation.get("state_diff"), dict) else {}
    signals = [str(s) for s in (observation.get("signals") or [])]

    if status in {401, 403} and caps:
        denied = [str(c.get("cap") or c.get("requested_cap") or "") for c in caps if isinstance(c, dict)]
        return {
            "classification": "capability_blocked",
            "attacker_perspective": "The current actor did not cross the intended boundary. Do not call this a finding.",
            "next_steps": [
                "Read the exact guard and every caller that can reach it.",
                "Try only a lower-privilege actor already allowed by the program or a reachable guard asymmetry.",
                "Do not add administrator access to the exploit path. Administrator setup is allowed only as a documented feature precondition.",
            ],
            "observed_capabilities": [c for c in denied if c],
        }
    if status in {401, 403} and nonces:
        return {
            "classification": "nonce_or_origin_blocked",
            "attacker_perspective": "The actor was blocked by a nonce or origin check. Prove whether that token is reachable by the same actor before retrying.",
            "next_steps": [
                "Locate the page or response that renders the nonce to the same actor.",
                "Use nonce_harvest only from a page the actor can actually access.",
                "If the nonce is never exposed, dismiss this path with file and line evidence.",
            ],
        }
    if status in {400, 404}:
        return {
            "classification": "route_or_precondition_mismatch",
            "attacker_perspective": "The request did not reach the intended handler. Do not infer security from this response.",
            "next_steps": [
                "Verify the registered route/action and HTTP method from source or JS contracts.",
                "Check required benign feature flags with an explicit environment-precondition setup.",
                "Do not change actor privilege to compensate for a wrong route.",
            ],
        }
    if observation.get("violated"):
        return {
            "classification": "candidate_violation",
            "attacker_perspective": "The low-privilege actor produced a security-relevant signal. Preserve the exact path and build a counterfactual before promotion.",
            "next_steps": [
                "Repeat from a clean reset with the same actor.",
                "Run the counterfactual control and compare state provenance.",
                "Have the skeptic inspect the complete writer-to-sink chain.",
            ],
        }
    if diff and any(
        bool(diff.get(k))
        for k in (
            "options_added",
            "options_modified",
            "options_deleted",
            "custom_tables_mutated",
            "posts_added",
            "posts_modified",
            "posts_deleted",
            "users_added",
            "user_privilege_changes",
            "uploads_added",
            "uploads_modified",
            "uploads_deleted",
            "exec_files_added",
            "exec_files_modified",
            "exec_files_deleted",
        )
    ):
        return {
            "classification": "state_changed_without_asserted_violation",
            "attacker_perspective": "The actor changed state, but the security property is not yet established.",
            "next_steps": [
                "Identify the exact mutated entity and whether it is security-sensitive.",
                "Replace broad assertions with the concrete option, table, user, post, or file marker.",
                "Compare against the intended feature path and a blocked actor control.",
            ],
        }
    return {
        "classification": "no_signal",
        "attacker_perspective": "No security signal was observed for this path. Pivot to a different boundary or state transition.",
        "next_steps": [
            "Do not repeat the identical spec.",
            "Trace a different boundary such as the next writer, reader, hook listener, or dynamic dispatch in the workflow.",
            "Prefer a different actor boundary or lifecycle ordering test supported by source evidence.",
        ],
    }
