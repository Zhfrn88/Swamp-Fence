# Swamp Fence Architecture v2.0 — Autonomous Wordfence Bug Bounty & Novel WordPress Vulnerability Discovery

- **Document Version:** `2.0.0`
- **Status:** `ACTIVE — Wordfence Ecosystem Exclusive`
- **Last Updated:** `2026-12-14`
- **Repository Root:** `c:\Users\mufid\Downloads\Swamp Droid\Swamp-Fence`
- **Preserved Prior Documents:** [BLUEPRINT.md](./BLUEPRINT.md), [README.md](./README.md)

---

## 1. Purpose & Core Guarantee

`Swamp Fence v2.0` is an OMP-orchestrated, white-box **WordPress Plugin & Theme vulnerability discovery and deterministic local Docker verification framework** built exclusively for the **Wordfence Bug Bounty** program and academic security research.

### Three Non-Negotiable Operational Invariants
1. **Zero Modification of Target Plugin Code:** The official `.zip` downloaded from `downloads.wordpress.org` is installed untouched into `/var/www/html/wp-content/plugins/<slug>`. All white-box runtime sensors (`sf-telemetry.php`) live outside the plugin in read-only `/var/www/html/wp-content/mu-plugins/`. Before and after every verification run, Swamp Fence verifies the cryptographic SHA-256 tree hash of the installed plugin directory to prove **0 bytes of the original plugin source were modified**.
2. **Pattern-Free Novel Discovery + Zero False Positives:** Rather than relying solely on hardcoded CWE sink lists, Swamp Fence builds a **WordPress Program Knowledge Graph (PKG)** mapping custom `$wpdb` tables, options, user/post meta, REST API, `wp_ajax_*`, WooCommerce `wc_ajax_*` / `woocommerce_api_*`, Gutenberg `render_callback`, Shortcodes, and WP-Cron / Action Scheduler workers. It discovers target-specific **Security Invariants** (`DOCUMENTED`, `PEER_INFERRED` statistical deviance, and `cross_component_trust`) in **Strict Blind Mode**, falsifies weak claims via a context-stripped `@skeptic` backed by primary PKG checks, and eliminates benign public-feature false positives through **Counterfactual Controls** and `>= 2x` clean-reset Docker replays.
3. **End-to-End Autonomous Hunting via OMP (`/sf-hunt`):** Inside OMP (`python -m sf.cli omp`), the Human Pilot launches `/sf-hunt` to automatically execute **Step 1 (Intake) -> Step 2 (Unmodified Lab Provisioning) -> Step 3 (Blind PKG + Invariant + AST Slicing) -> Step 4 (Bounded `@analyst` + `@skeptic`) -> Step 5 (Counterfactual Docker Oracle & Hard State Gate) -> Step 6 (Post-Freeze Wordfence Duplicate Check & CVSS v3.1 `[READY_FOR_HUMAN_REVIEW]` Dossier)** until a valid, non-duplicate finding is proven or the campaign budget is reached.

---

## 2. Autonomous End-to-End Wordfence Workflow

```mermaid
flowchart TB
    PILOT["Human Pilot inside OMP (/sf-hunt Menu)"]

    subgraph STEP1["Step 1: WordPress.org Intake & Scope Pin"]
        SEARCH["WordPressOrgClient (Filter Active Installs Tier & Recent Updates)"]
        ZIP["Download Official Vanilla .zip + Compute SHA-256 Provenance Pin"]
        DETECT["WordPressEcosystemDetector (Verify Plugin/Theme & Map Surfaces)"]
        SEARCH --> ZIP --> DETECT
    end

    subgraph STEP2["Step 2: Unmodified Local Docker WP Provisioning (127.0.0.1 Only)"]
        INSTALL["Install Vanilla Plugin Untouched + Record Baseline Tree SHA-256"]
        SNAP["Save Clean 'active' DB & Uploads Snapshot (<2s Restore)"]
        INSTALL --> SNAP
    end

    subgraph STEP3["Step 3: Blind WordPress PKG, Invariant Engine & AST Slicer (0 Token)"]
        PKG["WordPressPhpAdapter -> SQLite PKG (Custom wpdb Tables, Options, WooCommerce, Gutenberg, Cron)"]
        INV["SecurityInvariantDiscoveryEngine (Peer-Consistency Deviance + Cross-Component Trust)"]
        SLICE["Merge Deviating Invariant Contexts + AST Slices (BlindLeakageGuard Enforced)"]
        PKG --> INV --> SLICE
    end

    subgraph STEP4["Step 4: De-Contaminated Multi-Agent Reasoning (--no-tools)"]
        ANALYST["@analyst (Derive Hypothesis + Benign Alternatives + Controls + Benign-Marker Probe)"]
        SKEPTIC["@skeptic (Cross-Gateway Model, Persuasive Prose Stripped + PKG Guard Verification)"]
        ANALYST --> SKEPTIC
    end

    subgraph STEP5["Step 5: Counterfactual Docker Oracle & Unmodified-Code Proof"]
        CONTROLS["Clean Reset -> Optional Positive & Counterfactual Negative Controls"]
        REPLAY["Clean Reset -> >=2x Independent Replays (sf-telemetry.php + capture_state.php Diff)"]
        HASHCHK["Re-Verify Installed Plugin Tree SHA-256 == Vanilla Baseline (0 Bytes Modified)"]
        GATE["SQLite Hard State Gate (CHECK Constraint + Disk SHA-256 Evidence Re-Hash)"]
        CONTROLS --> REPLAY --> HASHCHK --> GATE
    end

    subgraph STEP6["Step 6: Post-Freeze Wordfence Dedup & Dossier"]
        NOV["PostFreezeNoveltyAssessor (Check Wordfence SQLite Index ONLY After Evidence Freeze)"]
        DECIDE{"Known Wordfence Duplicate?"}
        DOSSIER["Emit [READY_FOR_HUMAN_REVIEW] CVSS v3.1 Wordfence Triage Dossier"]
        NOV --> DECIDE
        DECIDE -->|"Yes (Duplicate)"| SEARCH
        DECIDE -->|"No (Novel Confirmed Bug!)"| DOSSIER
    end

    PILOT --> STEP1 --> STEP2 --> STEP3 --> STEP4
    SKEPTIC -->|"APPROVE_FOR_ORACLE"| STEP5
    GATE -->|"CONFIRMED_FINDING"| STEP6
    DOSSIER --> PILOT
```

---

## 3. Explicit Verified Facts vs Unverified Assumptions

- **Verified Facts:** Python 3.13.3, Docker CLI 29.10.1, Docker Compose v5.8.1, and `omp.EXE` are present on host; `docker-compose.yml` enforces `internal: true` backend DB isolation, `127.0.0.1` loopback HTTP binding, `no-new-privileges:true`, and CPU/RAM/PID cgroup caps; SQLite Hard State Gate and `BlindLeakageGuard` are enforced in code and covered by automated invariant tests.
- **Unverified Runtime Assumptions (Until Live Docker Run):** Empirical False Discovery Rate (FDR) and token cost per confirmed bug across live WordPress.org plugins depend on turning on Docker Desktop (`sf lab init`) and selecting live models in OMP (`/sf-pick`). Absence of a public Wordfence advisory never automatically proves vendor ignorance (`zero_day_claim_guard`).
