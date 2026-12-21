"""Evidence-gated Wordfence Bug Bounty Triage Dossier generator (`READY` vs `DRAFT`)."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..scope.wordfence_eligibility import WordfenceEligibilityGate
from ..store.ledger import STATUS_CONFIRMED
from .cvss import CVSS31Result, derive_cvss31_for_finding

_INVARIANT_CWE_METADATA: dict[str, tuple[str, str, str]] = {
    "unauthorized_state_mutation": (
        "CWE-862",
        "Missing Authorization",
        "Tambahkan pemeriksaan capability eksplisit (`if ( ! current_user_can( 'manage_options' ) ) { wp_send_json_error( 'Forbidden', 403 ); }`) beserta validasi nonce (`check_ajax_referer()` / `X-WP-Nonce`) sebelum memodifikasi option, post, atau metadata user, serta batasi key option menggunakan allowlist statis.",
    ),
    "authentication_bypass": (
        "CWE-288",
        "Authentication Bypass Using an Alternate Path or Channel",
        "Jangan pernah memanggil `wp_set_auth_cookie()` atau `wp_set_current_user()` berdasarkan parameter input pengguna atau token yang tidak diverifikasi secara kriptografis (`hash_equals` terhadap secret server-side yang tidak dapat ditebak).",
    ),
    "unauthorized_data_exposure": (
        "CWE-862",
        "Missing Authorization (Sensitive Data Exposure / IDOR)",
        "Verifikasi kepemilikan objek dan hak baca menggunakan `current_user_can( 'read_post', $post_id )` atau capability tingkat administrator sebelum mengembalikan record privat atau opsi konfigurasi.",
    ),
    "sql_structure_anomaly": (
        "CWE-89",
        "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
        "Gunakan `$wpdb->prepare()` untuk seluruh nilai dinamis dan terapkan allowlist ketat (`in_array( $orderby, $allowed_columns, true )`) untuk identifier kolom/tabel atau klausa `ORDER BY` yang tidak dapat di-parameterize.",
    ),
    "arbitrary_file_operation": (
        "CWE-22 / CWE-434",
        "Improper Limitation of a Pathname / Unrestricted Upload of File",
        "Validasi tipe file menggunakan `wp_check_filetype_and_ext()`, normalisasi nama file dengan `sanitize_file_name()`, batasi operasi baca/tulis/hapus secara ketat di dalam direktori target menggunakan pemeriksaan prefix `realpath()`, dan lindungi endpoint dengan capability + nonce.",
    ),
    "csrf_state_mutation": (
        "CWE-352",
        "Cross-Site Request Forgery (CSRF)",
        "Wajibkan pemeriksaan `check_ajax_referer( '<action>', '<nonce_field>', true )` atau `check_admin_referer()` dan pastikan nilai kembalian `wp_verify_nonce()` diperiksa secara tegas sebelum mengeksekusi perubahan state.",
    ),
    "unescaped_output_reflection": (
        "CWE-79",
        "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
        "Sanitasi seluruh input saat diterima (`sanitize_text_field()` / `wp_kses_post()`) dan terapkan context-aware escaping saat output di-render ke HTML (`esc_html()`, `esc_attr()`, `esc_url()`, atau `esc_js()`).",
    ),
}


def compute_report_blockers(
    hypothesis: dict[str, Any],
    *,
    cvss_base_score: float | None = None,
    active_installs: int | None = None,
    is_closed: bool = False,
    holiday_slowdown: bool = False,
) -> list[str]:
    """Return deterministic proof-gate + Wordfence eligibility blockers. Empty list == READY_FOR_HUMAN_REVIEW."""
    blockers: list[str] = []

    if hypothesis.get("status") != STATUS_CONFIRMED:
        blockers.append(f"Status hipotesis bukan CONFIRMED_FINDING (saat ini: {hypothesis.get('status')!r}).")

    dedup = hypothesis.get("deduplication") or {}
    if dedup.get("is_known_duplicate"):
        blockers.append("Terdeteksi tumpang-tindih dengan advisory publik Wordfence (duplikat).")

    elig = WordfenceEligibilityGate.evaluate(
        hypothesis,
        cvss_base_score=cvss_base_score,
        active_installs=active_installs,
        is_closed=is_closed,
        holiday_slowdown=holiday_slowdown,
    )
    if not elig.eligible:
        for reason in elig.reasons:
            blockers.append(f"Wordfence Eligibility ({elig.rejection_code}): {reason}")

    oracle = hypothesis.get("oracle") or {}
    if not oracle.get("passed"):
        blockers.append("Oracle deterministik belum menghasilkan verdict PASS.")
    oracle_detail = oracle.get("detail") or {}
    p_integrity = oracle_detail.get("plugin_integrity") or {}
    if p_integrity and p_integrity.get("plugin_unmodified_verified") is False:
        blockers.append("Integritas kode vanilla plugin gagal (plugin_unmodified_verified=False).")
    if int(oracle.get("replay_count") or 0) < 2 or not oracle.get("replay_consistent"):
        blockers.append("Replay verifikasi kurang dari 2x atau tidak konsisten.")

    manifest_sha = str(oracle.get("manifest_sha256") or "")
    ev_dir_str = str(oracle.get("evidence_dir") or "")
    if len(manifest_sha) != 64 or not ev_dir_str:
        blockers.append("Metadata SHA-256 manifest bukti fisik belum lengkap.")
    else:
        ev_dir = Path(ev_dir_str)
        mfile = ev_dir / "manifest.json"
        if not mfile.is_file():
            blockers.append(f"File manifest.json tidak ditemukan di disk ({mfile}).")
        else:
            actual_msha = hashlib.sha256(mfile.read_bytes()).hexdigest()
            if actual_msha != manifest_sha:
                blockers.append("Hash SHA-256 manifest.json di disk tidak cocok dengan ledger.")
            else:
                try:
                    mdoc = json.loads(mfile.read_text(encoding="utf-8"))
                    for art in mdoc.get("artifacts") or []:
                        af = ev_dir / str(art.get("file") or "")
                        if not af.is_file() or hashlib.sha256(af.read_bytes()).hexdigest() != art.get("sha256"):
                            blockers.append(f"Artefak bukti {art.get('file')!r} hilang atau hash berubah.")
                except (OSError, json.JSONDecodeError):
                    blockers.append("Gagal memverifikasi daftar artefak di dalam manifest.json.")

    attr = hypothesis.get("attribution") or {}
    if not attr.get("analyst_call_id") or not attr.get("analyst_model"):
        blockers.append("Atribusi panggilan model @analyst tidak lengkap.")

    return blockers


@dataclass(frozen=True)
class DossierArtifact:
    """Metadata of a written Wordfence Triage Dossier file."""

    hypothesis_id: str
    report_status: str  # READY_FOR_HUMAN_REVIEW | DRAFT_BLOCKED
    blockers: list[str]
    cvss: CVSS31Result
    cwe_id: str
    markdown_path: str
    markdown_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "report_status": self.report_status,
            "blockers": list(self.blockers),
            "cwe_id": self.cwe_id,
            "cvss": self.cvss.to_dict(),
            "markdown_path": self.markdown_path,
            "markdown_sha256": self.markdown_sha256,
        }


def _build_context_aware_remediation(
    invariant: str,
    entrypoint: dict[str, Any],
    signals: list[str],
    default_text: str,
) -> str:
    """Provide remediation tailored to endpoint kind (REST vs AJAX vs hook/addon vs SSRF/redirect)."""
    ep_kind = str(entrypoint.get("kind") or "").lower()
    route = str(entrypoint.get("hook_or_route") or "")

    if invariant == "open_redirect_or_ssrf":
        if any("ssrf" in s for s in signals):
            return (
                "Gunakan `wp_safe_remote_get()` / `wp_safe_remote_post()` atau validasi URL menggunakan "
                "`wp_http_validate_url()`, batasi skema (`http`/`https`) dan host allowlist sebelum memanggil HTTP client."
            )
        return (
            "Gunakan `wp_safe_redirect()` (atau validasi tujuan dengan `wp_validate_redirect()`) beserta allowlist host "
            "lokal sebelum memanggil `wp_redirect()`."
        )

    if invariant == "unauthorized_state_mutation":
        if ep_kind == "rest_route" or route.startswith("/wp-json/"):
            return (
                "Definisikan `permission_callback` eksplisit pada `register_rest_route()` dengan pemeriksaan kapabilitas "
                "tingkat admin atau kepemilikan objek (`current_user_can( 'manage_options' )` atau `current_user_can( 'edit_post', $id )`) "
                "alih-alih `__return_true` atau `is_user_logged_in()`, serta sanitasi/allowlist seluruh parameter state."
            )
        if any(s.startswith("custom_table_mutated:") for s in signals):
            return (
                "Tambahkan pemeriksaan capability eksplisit (`current_user_can( 'manage_options' )` atau capability domain) "
                "dan validasi nonce (`check_ajax_referer()`) baik di entrypoint maupun di handler/addon target sebelum "
                "memodifikasi tabel database custom."
            )

    return default_text


class WordfenceDossierGenerator:
    """Renders proof-gated Markdown Triage Dossiers tailored for manual Wordfence Bug Bounty review."""

    def render_markdown(
        self,
        hypothesis: dict[str, Any],
        *,
        active_installs: int | None = None,
        is_closed: bool = False,
        holiday_slowdown: bool = False,
    ) -> tuple[str, str, list[str], CVSS31Result, str]:
        cvss = derive_cvss31_for_finding(hypothesis)
        blockers = compute_report_blockers(
            hypothesis,
            cvss_base_score=cvss.base_score,
            active_installs=active_installs,
            is_closed=is_closed,
            holiday_slowdown=holiday_slowdown,
        )
        report_status = "READY_FOR_HUMAN_REVIEW" if not blockers else "DRAFT_BLOCKED"

        elig = WordfenceEligibilityGate.evaluate(
            hypothesis,
            cvss_base_score=cvss.base_score,
            active_installs=active_installs,
            is_closed=is_closed,
            holiday_slowdown=holiday_slowdown,
        )

        inv = str(hypothesis.get("violated_invariant") or "unauthorized_state_mutation")
        cwe_id, cwe_name, default_remediation = _INVARIANT_CWE_METADATA.get(
            inv,
            ("CWE-284", "Improper Access Control", "Tambahkan validasi capability dan input sanitization."),
        )

        hyp_id = str(hypothesis.get("hypothesis_id") or "UNKNOWN")
        run_id = str(hypothesis.get("run_id") or "UNKNOWN")
        slug = str(hypothesis.get("plugin_slug") or "unknown-plugin")
        ver = str(hypothesis.get("plugin_version") or "unknown")
        title = str(hypothesis.get("title") or f"{slug} - {cwe_name}")
        ep = hypothesis.get("entrypoint") or {}
        chain = hypothesis.get("call_chain") or []
        vspec = hypothesis.get("verification_spec") or {}
        oracle = hypothesis.get("oracle") or {}
        oracle_detail = oracle.get("detail") or {}
        signals = [str(s) for s in (oracle_detail.get("signals") or [])]
        remediation_text = _build_context_aware_remediation(inv, ep, signals, default_remediation)
        p_integrity = oracle_detail.get("plugin_integrity") or {}
        attr = hypothesis.get("attribution") or {}

        # Load sanitized replay_01 summary if available on disk
        replay_excerpt = ""
        ev_dir_str = str(oracle.get("evidence_dir") or "")
        if ev_dir_str and (Path(ev_dir_str) / "replay_01.json").is_file():
            try:
                r1 = json.loads((Path(ev_dir_str) / "replay_01.json").read_text(encoding="utf-8"))
                http_p = r1.get("http_probe") or {}
                t_trace = r1.get("telemetry_trace") or {}
                s_diff = r1.get("state_diff") or {}
                replay_excerpt = json.dumps(
                    {
                        "http_probe": {
                            "actor": http_p.get("actor"),
                            "method": http_p.get("method"),
                            "url": http_p.get("url"),
                            "status_code": http_p.get("status_code"),
                            "body_sha256": http_p.get("body_sha256"),
                        },
                        "whitebox_telemetry_summary": {
                            "actor_init": t_trace.get("actor_init"),
                            "actor_shutdown": t_trace.get("actor_shutdown"),
                            "route": t_trace.get("route"),
                            "capability_checks_count": len(t_trace.get("capability_checks") or []),
                            "nonce_checks": t_trace.get("nonce_checks"),
                            "db_last_error": t_trace.get("db_last_error"),
                        },
                        "state_diff_signature": s_diff.get("structural_signature"),
                        "options_modified": s_diff.get("options_modified"),
                        "watched_options_changed": s_diff.get("watched_options_changed"),
                        "custom_tables_mutated": s_diff.get("custom_tables_mutated"),
                        "user_privilege_changes": s_diff.get("user_privilege_changes"),
                        "exec_files_added": s_diff.get("exec_files_added"),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            except (OSError, json.JSONDecodeError):
                replay_excerpt = ""

        lines: list[str] = [
            f"# [{report_status}] {title}",
            "",
            f"- **Report-Status:** `{report_status}`",
            f"- **Hypothesis-ID:** `{hyp_id}` | **Run-ID:** `{run_id}`",
            f"- **Target Plugin:** `{slug}` (Tested Version: `{ver}`)",
            f"- **Weakness (CWE):** `{cwe_id}` — {cwe_name}",
            f"- **CVSS v3.1 Score:** **{cvss.base_score} ({cvss.rating})** — `{cvss.vector}`",
            f"- **Minimum Required Actor:** `{vspec.get('actor', 'unauthenticated')}` (`{elig.actor_tier}`)",
            f"- **Wordfence Eligibility Gate:** `{elig.eligibility_tier}` (`{elig.rejection_code}`)"
            + (f" | Active Installs: `{active_installs:,}`" if active_installs is not None else ""),
            "",
        ]

        if blockers:
            lines.append("## Proof-Gate Blockers (DO NOT SUBMIT)")
            lines.append("")
            for b in blockers:
                lines.append(f"- `[BLOCKER]` {b}")
            lines.append("")

        lines.extend(
            [
                "## 1. Root-Cause & Code Trace",
                "",
                f"- **Entrypoint Kind:** `{ep.get('kind', '?')}` (`{ep.get('hook_or_route', '?')}`)",
                f"- **Registered At:** `{ep.get('registered_file', '?')}:{ep.get('registered_line', 0)}`",
                f"- **Callback Symbol:** `{ep.get('callback', '?')}`",
                f"- **REST Permission Callback:** `{ep.get('permission_callback') or 'N/A'}`",
                f"- **Call Chain:** `{' -> '.join(str(c) for c in chain)}`",
                "",
                "**Technical Summary:**",
                str(hypothesis.get("root_cause_summary") or ""),
                "",
                "## 2. Local Docker Lab Verification Proof (127.0.0.1 Isolated)",
                "",
                f"- **Oracle Verdict:** `{oracle.get('verdict')}` (`passed={oracle.get('passed')}`)",
                f"- **Unmodified Vanilla Plugin Code Verified:** `{p_integrity.get('plugin_unmodified_verified') if p_integrity else 'NOT_RECORDED'}` "
                f"(Tree SHA-256: `{p_integrity.get('plugin_tree_sha256') or 'not_recorded'}`)",
                f"- **Reproducibility:** `{oracle.get('replay_count', 0)}` independent clean-reset replays (`replay_consistent={oracle.get('replay_consistent')}`)",
                f"- **Deterministic Signals Observed:** `{', '.join(oracle_detail.get('signals') or []) or 'none'}`",
                f"- **Evidence Manifest SHA-256:** `{oracle.get('manifest_sha256') or 'N/A'}`",
                "",
            ]
        )

        if replay_excerpt:
            lines.extend(
                [
                    "### Sanitized Replay-01 Telemetry & State Diff",
                    "",
                    "```json",
                    replay_excerpt,
                    "```",
                    "",
                ]
            )

        lines.extend(
            [
                "## 3. Recommended Defensive Patch (Remediation)",
                "",
                remediation_text,
                "",
                "## 4. Research Attribution & Audit Trail",
                "",
                f"- **Analyst Model:** `{attr.get('analyst_model')}` (`call_id={attr.get('analyst_call_id')}`)",
                f"- **Skeptic Model:** `{attr.get('skeptic_model') or 'disabled'}` (`independent={attr.get('independent_skeptic')}`, `decision={attr.get('skeptic_decision')}`)",
                f"- **Recorded LLM Turns Linked:** `{len(attr.get('llm_calls') or [])}`",
                "",
                "## 5. Mandatory Human Pilot Pre-Submission Checklist (Wordfence Bug Bounty)",
                "",
                "- [ ] Re-verify root cause and behavior manually inside a clean local WordPress installation.",
                "- [ ] Confirm the latest trunk/tag on WordPress.org SVN has NOT already patched this issue.",
                "- [ ] Confirm zero overlap against the live Wordfence Intelligence Vulnerability Database.",
                "- [ ] Confirm plugin meets current Wordfence Bug Bounty scope & active-installation tier rules.",
                "- [ ] Submit manually via the official Wordfence Bug Bounty portal (auto-submission is strictly disabled).",
                "",
            ]
        )

        return "\n".join(lines), report_status, blockers, cvss, cwe_id

    def write_dossier(
        self,
        hypothesis: dict[str, Any],
        out_dir: Path,
        *,
        active_installs: int | None = None,
        is_closed: bool = False,
        holiday_slowdown: bool = False,
    ) -> DossierArtifact:
        """Render and atomically persist `<hypothesis_id>.md` into `out_dir`."""
        md_text, report_status, blockers, cvss, cwe_id = self.render_markdown(
            hypothesis,
            active_installs=active_installs,
            is_closed=is_closed,
            holiday_slowdown=holiday_slowdown,
        )
        hyp_id = str(hypothesis["hypothesis_id"])

        target_dir = Path(out_dir).resolve()
        target_dir.mkdir(parents=True, exist_ok=True)
        out_path = target_dir / f"{hyp_id}.md"

        raw_bytes = md_text.encode("utf-8")
        sha = hashlib.sha256(raw_bytes).hexdigest()
        tmp = out_path.with_suffix(".md.tmp")
        tmp.write_bytes(raw_bytes)
        os.replace(tmp, out_path)

        return DossierArtifact(
            hypothesis_id=hyp_id,
            report_status=report_status,
            blockers=blockers,
            cvss=cvss,
            cwe_id=cwe_id,
            markdown_path=str(out_path),
            markdown_sha256=sha,
        )
