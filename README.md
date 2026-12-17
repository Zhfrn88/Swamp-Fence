# Swamp Fence

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Target: Wordfence Bug Bounty](https://img.shields.io/badge/Target-Wordfence%20Bug%20Bounty-00709E.svg)](#architecture--workflow)
[![Execution: Isolated Local Docker](https://img.shields.io/badge/Lab-127.0.0.1%20Docker%20Only-2496ED.svg)](#ethical--safety-guardrails)

**Swamp Fence** is an OMP-orchestrated, white-box WordPress vulnerability discovery and deterministic local Docker verification framework built exclusively for **Wordfence Bug Bounty** research and **empirical cybersecurity engineering**.

Designed with **zero external Python runtime dependencies** (pure Python 3.11+ standard library) alongside an isolated Docker **WordPress 6.7 + MariaDB 10.11 + `nikic/php-parser` v5** lab, Swamp Fence replaces noisy LLM-scanning heuristics with a strict **"Deterministic-First, Blind Invariant Discovery, Counterfactual Proof"** pipeline:

- **100% Wordfence Ecosystem Focus:** Audits WordPress Plugins & Themes across REST API (`register_rest_route`), AJAX (`wp_ajax_*`, `wp_ajax_nopriv_*`), WooCommerce (`wc_ajax_*`, `woocommerce_api_*`), Gutenberg SSR (`register_block_type` `render_callback`), Shortcodes, `admin_post_*`, WP-Cron / Action Scheduler workers, and custom `$wpdb` tables.
- **Unmodified Vanilla Plugin Guarantee:** Computes a canonical SHA-256 tree digest of `/var/www/html/wp-content/plugins/<slug>` on installation and asserts **0 bytes modified** (`assert_plugin_unmodified`) before and after Oracle verification.
- **Pattern-Free & Blind Discovery:** Discovers authorization, ownership, and cross-component trust deviations from the target's own Program Knowledge Graph (`pkg.sqlite3`) without leaking CVE advisories into discovery prompts. Wordfence deduplication runs **post-freeze** only after experimental evidence is cryptographically locked.

---

## Architecture & Workflow

```mermaid
flowchart TD
    WP["1. WordPress.org Intake<br/>(sf intake / sf hunt)<br/>Filter installs & download vanilla .zip"] --> Lab["2. Isolated Docker Lab<br/>(127.0.0.1:8088, WP_HTTP_BLOCK_EXTERNAL)<br/>Install vanilla plugin + Lock SHA-256 Tree"]
    Lab --> PKG["3A. WordPress PKG + Invariant Engine<br/>(sf/adapters/wordpress_php.py + sf/invariants/)<br/>Custom $wpdb tables, Cron/Action Scheduler, Peer Invariants"]
    Lab --> AST["3B. 2-Pass PHP AST Slicer<br/>(nikic/php-parser v5, 0 LLM tokens)<br/>Prune guarded endpoints & pack CompactSlices"]
    PKG --> Blind["Blind Discovery Firewall<br/>(No CVE/advisory leakage)"]
    AST --> Blind
    Blind --> Analyst["4A. @analyst Agent<br/>Propose falsifiable VerificationSpec<br/>(Benign markers only, 1-hop O(1) expansion)"]
    Analyst --> Skeptic["4B. Independent @skeptic<br/>(Cross-gateway, context-stripped)<br/>Falsify false positives before lab run"]
    Skeptic -->|APPROVE_FOR_ORACLE| Oracle["5. Deterministic Lab Oracle<br/>Clean-reset >= 2x replays + Counterfactual control<br/>White-box sf-telemetry.php + DB/Custom-Table diff<br/>+ assert_plugin_unmodified (0 bytes changed)"]
    Skeptic -->|REJECT_FALSE_POSITIVE| Reject["Drop & Record Telemetry"]
    Oracle -->|CONFIRMED_VIOLATION| Gate["6. SQLite Hard State Gate<br/>(CHECK constraint + SHA-256 manifest)"]
    Oracle -->|BENIGN_INTENDED / SAFE| Reject
    Gate --> Dedup["7. Post-Freeze Wordfence Dedup<br/>(wordfence_index.sqlite3 + patch-diff)"]
    Dedup -->|PUBLIC_ADVISORY_EXISTS| Next["Skip Duplicate -> Next Candidate"]
    Dedup -->|NOVEL_CONFIRMED| Dossier["8. [READY_FOR_HUMAN_REVIEW] Dossier<br/>CVSS v3.1 + Replay Evidence + SHA-256 Proof<br/>(Stop campaign & await human submission)"]
```

---

## Core Modules

| Layer | Directory / File | Responsibility |
| :--- | :--- | :--- |
| **Scope & Intake** | `sf/intake/` (`wp_org.py`, `wordfence.py`, `patch_diff.py`) | WordPress.org candidate search, safe anti-zip-slip `.zip` extraction, local SQLite Wordfence Intelligence v2 index (`<2ms` lookups), and release `patch-diff` sibling variant detection. |
| **WordPress Ecosystem & PKG** | `sf/adapters/` (`detector.py`, `wordpress_php.py`), `sf/pkg/` | Rejects non-WordPress targets (`ScopeViolationError`), builds SQLite Program Knowledge Graph (`pkg.sqlite3`) covering WP hooks, WooCommerce, Gutenberg, Action Scheduler, and custom `$wpdb` tables. |
| **Pattern-Free Invariants** | `sf/invariants/engine.py`, `sf/contracts/v2.py` | Discovers `PEER_INFERRED` authorization/ownership deviations and `cross_component_trust` flows (`External Writer -> StateEntity -> Cron/Reconciler`) without CVE signatures. |
| **2-Pass PHP AST Slicer** | `sf/wp_slicer/`, `lab/scripts/ast_slicer.php` | Parses PHP 8 ASTs inside Docker using `nikic/php-parser`, resolves OOP callbacks, prunes deterministically guarded endpoints at 0 LLM tokens, and packs bounded `CompactSlice` JSONs. |
| **Bounded Multi-Agent & OMP** | `sf/orchestrator/`, `omp_ext/swamp_fence.ts`, `.omp/` | Orchestrates `@analyst` and independent cross-gateway `@skeptic` under strict token/call/wall-clock budgets, bounded schema + oracle-feedback spec repair, deterministic fallback specs for high-signal slices, self-provisioning preflight, plus `/sf-auto` and `/sf-*` interactive OMP cockpit commands. |
| **Isolated Lab & Oracle** | `lab/`, `sf/lab/manager.py`, `sf/oracle/` | Manages hardened Docker Compose lab (`127.0.0.1:8088`, `internal: true` DB network), `sf-telemetry.php` white-box sensor, custom `$wpdb` table hashing (`capture_state.php`), counterfactual controls, `>= 2x` clean-reset replays, and unmodified-plugin SHA-256 verification. |
| **Proof Gate & Novelty** | `sf/store/ledger.py`, `sf/novelty/` | SQLite WAL ledger with `CHECK` constraints + SHA-256 disk tamper gate (`promote_confirmed`), `BlindLeakageGuard`, and `PostFreezeNoveltyAssessor`. |
| **Dossier & Evaluation** | `sf/report/` (`cvss.py`, `dossier.py`), `sf/eval/` | Generates FIRST.org CVSS v3.1 `[READY_FOR_HUMAN_REVIEW]` Markdown/JSON dossiers and runs 3-variant blind ablation benchmarks (`corpus/`). |

---

## Quick Start

### Prerequisites
- **Python 3.11+** (no external `pip` packages required; stdlib only)
- **Docker Desktop** (Linux containers running)
- **OMP (`omp` CLI)** configured with LLM provider credentials (two distinct providers/models recommended so `@skeptic` is genuinely independent from `@analyst`)

### 1. Check Host & Initialize the Local Docker Lab
```powershell
cd Swamp-Fence

# Verify Docker, Compose, MU-plugin, Wordfence index, and OMP roles
python -m sf.cli doctor

# Generate high-entropy lab/.env secrets, build WP 6.7 + nikic/php-parser image,
# bootstrap 6 lab actors, and create the golden baseline snapshot
python -m sf.cli lab init

# Optional: verify container isolation (network block, resource limits, no-new-privileges)
python -m sf.cli lab verify-isolation

# Sync public Wordfence Intelligence v2 advisory index into local SQLite
python -m sf.cli intake wf-sync
```

### 2. Configure OMP Models & Launch the Cockpit
```powershell
# Auto-pick cross-gateway models from your live OMP catalog (or use /sf-pick inside OMP)
python -m sf.cli roles --bootstrap

# Launch interactive OMP cockpit with /sf-* slash commands
python -m sf.cli omp
```

Available slash commands inside OMP:
- `/sf-auto` — **Fully Automated Wordfence Hunt** (auto-prepares lab, Wordfence index, and OMP roles, then runs Step 1 through Step 6 with zero manual steps)
- `/sf-hunt` — **Interactive Wordfence Auto-Hunt Menu** (select bounty install tier `1,000–50,000`, `10,000+`, `50,000+`, or active target; autonomously runs Step 1 through Step 6 and stops on the first confirmed non-duplicate bug)
- `/sf-doctor` — Check Docker lab readiness, Wordfence SQLite index, and OMP roles
- `/sf-pick` — Interactively assign OMP models per role (`orchestrator`, `analyst`, `skeptic`, `verifier`, `collector`)
- `/sf-intake --min-installs 10000 --limit 15` — Search WordPress.org candidate plugins
- `/sf-target <slug_or_zip>` — Lock a specific WordPress.org slug or local `.zip`/folder as active target
- `/sf-run` — Run the full pipeline on the active target
- `/sf-status` — Inspect token savings, processed slices, and `CONFIRMED_FINDING` count
- `/sf-report` — Generate or view `[READY_FOR_HUMAN_REVIEW]` Wordfence Triage Dossiers

### 3. Headless CLI Commands
```powershell
# Autonomous Wordfence bounty campaign (Step 1 WP.org Search -> Step 6 Novel Confirmed Dossier)
# Self-provisioning: auto-picks OMP roles, auto-syncs Wordfence index, auto-inits the Docker lab,
# and runs one bounded oracle-feedback spec repair before discarding a hypothesis.
python -m sf.cli hunt --min-installs 1000 --max-installs 50000 --max-plugins 5

# Hunt a single WordPress.org slug or local plugin .zip/directory
python -m sf.cli hunt <plugin-slug-or-path>

# Build & inspect WordPress Program Knowledge Graph + Pattern-Free Invariants standalone
python -m sf.cli pkg detect .\path\to\plugin
python -m sf.cli pkg build .\path\to\plugin --out-dir .\engagements\demo\pkg
python -m sf.cli invariants discover .\engagements\demo\pkg\pkg.sqlite3 --only-deviations

# Run 2-pass PHP AST slicer + patch-diff variant boost standalone
python -m sf.cli slice run .\path\to\plugin.1.2.1.zip --patch-base .\path\to\plugin.1.2.0.zip --out .\engagements\demo\slices

# Validate benchmark corpus & run 3-variant ablation evaluation
python -m sf.cli eval stats .\corpus\manifest.example.json
python -m sf.cli eval run .\corpus\my_frozen_corpus.json --split held_out_test --repeats 3 --out .\reports\eval
```

---

## Verification & Testing

Run the automated test suite (pure Python unittest, zero external dependencies, strict `ResourceWarning` check):

```powershell
python -W error::ResourceWarning -m unittest discover -s tests -v
```

Test suites included in `tests/`:
- `test_phase1_invariants.py` — Loopback firewall, secret generation, SQL structure anomaly, and baseline state-diff oracle.
- `test_phase2_intake_and_slicer.py` — Anti-zip-slip extraction, PHP version comparison, Wordfence SQLite deduplication, AST slicer pruning, and patch-diff variant detection.
- `test_phase3_store_and_orchestrator.py` — SQLite `CHECK` constraints, SHA-256 tamper gate, benign probe firewall, cross-gateway role selection, and bounded orchestrator loop.
- `test_phase4_report_and_eval.py` — FIRST.org CVSS v3.1 vectors, `[READY_FOR_HUMAN_REVIEW]` proof-gate enforcement, blind corpus isolation, and 3-variant ablation metrics.
- `test_p0_v2_wordfence_pkg_and_hunt.py` — WordPress ecosystem scope guard, custom `$wpdb` peer invariants, cross-component cron flows, counterfactual false-positive rejection, unmodified plugin SHA-256 proof, and autonomous Wordfence hunt loop.

---

## Further Documentation
- [BLUEPRINT.md](BLUEPRINT.md) — Phase 1–4 foundational architecture, lab isolation specification, and Wordfence triage workflow.
- [ARCHITECTURE_V2.md](ARCHITECTURE_V2.md) — Wordfence-exclusive v2 architecture, PKG schema contracts, Security Invariant Discovery, Blind Discovery Firewall, and Post-Freeze Novelty Assessment.

---

## Ethical & Safety Guardrails
- **100% Loopback Confinement:** `GuardedLocalClient` rejects any non-loopback host or non-lab port (`ScopeViolationError`), and the WordPress container blocks all outbound HTTP (`WP_HTTP_BLOCK_EXTERNAL = true`) on an `internal: true` database network.
- **Benign-Marker Policy:** `_assert_benign_probe_payload` deterministically blocks destructive SQL (`UNION SELECT`, `DROP TABLE`, `SLEEP()`), `<script>`, shell execution calls, and executable file uploads (`.php`, `.phar`, `.htaccess`).
- **Unmodified Target Code:** Target plugin/theme source files are never patched or instrumented during testing; every confirmed finding includes cryptographic SHA-256 verification that 0 bytes of the vanilla plugin were altered.
- **Human Pilot Final Gate:** Swamp Fence **never** auto-submits reports. Every `[READY_FOR_HUMAN_REVIEW]` dossier requires manual verification and submission by the researcher on the official Wordfence Bug Bounty portal.

---

## License

Licensed under the [MIT License](LICENSE).
