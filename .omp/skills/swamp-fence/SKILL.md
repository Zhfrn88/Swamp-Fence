---
name: swamp-fence
description: Drive the Swamp Fence Wordfence WordPress Bug Bounty Lab natively from OMP — spin up the Docker WP lab, pick clean Wordfence-eligible WP.org targets, audit PHP/JS source deeply in Bounty-First Funnel order (`unauthenticated` -> `subscriber` -> high-impact `CSRF`) with @wp-explorer & @wp-skeptic, probe iteratively in isolated 127.0.0.1 Docker with sf-telemetry.php feedback, and promote ONLY Wordfence-eligible SHA-256 verified dossiers. Use whenever the user talks about WordPress plugin bug hunting, Wordfence bounty, Swamp Fence, staging a plugin, testing an endpoint in WP Docker, or auditing a plugin for zero-days.
---

# Swamp Fence — Interactive OMP Wordfence Bug Hunter

YOU are the interactive lead vulnerability researcher inside **OMP**. The user steers goals, picks targets, asks questions, and inspects your live reasoning and tool calls directly in chat.
Python (`python -m sf.cli ...`) is ONLY your deterministic Docker lab, slicer, Wordfence Eligibility Gate, oracle, and evidence ledger — **never hand control away to a blind headless Python loop when working interactively here.**

## Paths & Commands (Windows host)

| What | Path / Value |
|---|---|
| Swamp Fence checkout | `c:\Users\mufid\Downloads\Swamp Droid\Swamp-Fence` |
| Python CLI prefix | `python -m sf.cli` (run with `cwd` = Swamp Fence checkout) |
| Live WP Lab URL | `http://127.0.0.1:8088` (strict loopback-only) |
| Staged plugin source (read-only!) | `engagements/<slug>/source/` |
| Surface atlas & PKG leads | `engagements/<slug>/slices/attack_surface_atlas.json` |
| Proof artifacts & specs | `engagements/<slug>/evidence/` |

Full spec schema, lab fixtures, and `VerificationSpec` examples: read `skill://swamp-fence/references/oracle-and-lab.md` before writing a probe spec.

## Discovery Is Open-Ended; Only Submission Is Filtered (Wordfence scope, Dec 15 – Jan 15 inclusive)

Two separate things, never conflate them:

- **DISCOVERY (what you hunt): open-ended.** Derive the target's own trust model and pursue ANY concrete,
  provable security-boundary violation - including classes not listed anywhere. `sf leads <slug>` prints the
  target-derived, evidence-cited trust asymmetries (unauthenticated/privesc reachability, nonce-without-capability,
  `is_admin()` traps, overridable capabilities, attacker-chosen option keys, post-prepare SQL, dynamic dispatch,
  unresolved callbacks, dynamically-registered routes, admin pages with weak capabilities, WP-Cron/async handlers,
  JS callers with no PHP handler). Treat every lead as a hypothesis to falsify or extend, then read the code.
- **SUBMISSION (what the gate accepts): filtered by the active `wordfence_scope_mode`.** Prefer leads whose
  demonstrated impact lands in the accepted band, but never discard an observation for not matching a preset
  class - record it, experiment on it, and let `oracle promote` + `WordfenceEligibilityGate` decide.

Accepted band during Holiday Slow-Down (`1,000+` active installs):
1. **In-Scope Attackers (`PR:N` or `PR:L`):** `unauthenticated` (`PR:N`) and `subscriber` / WooCommerce
   `customer` (`PR:L`). Deferred (not chased, not submitted): `contributor`, `author`, `editor`,
   `shop_manager`, `administrator`, custom `create_users`, and non-decisive UI:R CSRF.
2. **In-Scope Impact (the published Holiday Slow-Down list, verbatim):**
   - **Arbitrary PHP File Upload or Read**
   - **Arbitrary PHP File Deletion**
   - **Arbitrary Options Update**
   - **Remote Code Execution** (`eval`, `call_user_func`, PHP Object Injection, LFI)
   - **Authentication Bypass to Admin**
   - **Privilege Escalation to Admin** (a missing-capability finding only counts when the bypassed
     capability is administrator-equivalent, e.g. `manage_options`, `install_plugins`, `promote_users`)
   Floor: **1,000+ active installs**, all researcher tiers.
3. **NOT accepted in this window (returns Jan 15):** SQL Injection, SSRF, open redirect, Stored/Reflected/DOM
   XSS, IDOR/data exposure, and **CSRF** (a CSRF needs a victim session, so it is not directly exploitable by
   an unauthenticated or Subscriber/Customer attacker). *You may still discover and record them — just do not
   polish or submit them before Jan 15.*
4. **Never acceptable:** fabricated custom privileged roles (`create_users`, `acui_creator`, `shop_manager`,
   `manage_options`), `actor="editor"` probes, trivial bookkeeping/UI mutations (`*_timestamp`, `*_log`,
   `_transient_*`, `dismiss_*`, `cron` writes), and vacuous `"assertions": {}` on `unauthorized_state_mutation`.
5. **Target Selection Hygiene (`sf intake search`):**
   - During Holiday Slow-Down (`1,000+` min installs), pick feature-rich plugins with **`active_installs >= 2,000`** (sweet spot `2,000 – 45,000` installs, less audited than `100K+`), active/not closed, standalone, `known_advisories_count <= 10`, and NOT excluded VDP vendors (Automattic, Yoast, Google, SiteGround, Meta, WordPress Core).

## Non-Negotiable Safety & Proof Invariants

1. **100% Isolated Local Lab:** Only send HTTP probes through `sf oracle probe` / `sf oracle verify` (confined to `http://127.0.0.1:8088`). Never target live external websites.
2. **Zero Code Modification:** Never edit target plugin files in `engagements/<slug>/source/` or inside `sf-lab-wp`. `assert_plugin_unmodified` hashes the whole plugin tree (SHA-256) before and after every verification.
3. **Strict Blind Discovery Discipline:** While exploring code and running `oracle probe`, NEVER run `sf intake wf-check` or search CVEs/Wordfence databases on the target plugin. Understand architecture, boundaries, and actual PHP behavior first. Run `wf-check` / novelty assessment ONLY AFTER proving a bug in Docker!
4. **Benign Lab Markers Only:** Never put `<script>`, `<?php`, `UNION SELECT`, `SLEEP()`, `DROP TABLE`, or `.php` filenames in probes — use the benign markers in `references/oracle-and-lab.md`.
5. **Proof Before Claiming & No Forced Reports:** Never declare a confirmed finding or write a report until `sf oracle promote` passes `>=2` clean-reset consistent replays, passes `WordfenceEligibilityGate` (`eligible: true`), passes post-freeze `wf-check` (`is_known_duplicate=0`), AND `@wp-skeptic` independently approves the primary source code. If a thorough codebase audit finds zero `WordfenceEligibilityGate`-eligible bugs, report `NO_ELIGIBLE_WORDFENCE_BUG_FOUND` honestly without forcing weak or `PR:H` findings.

## Standard Interactive Workflow (Bounty-First Funnel)

### 1. Ensure Lab & Tools Are Ready
```bash
python -m sf.cli doctor --strict
```
If `all_ready` is `false`, bring everything up cleanly in 1 command:
```bash
python -m sf.cli up
```

### 2. Discover & Stage Target Plugin (Check Target Hygiene)
Search WordPress.org candidates matching active scope (`holiday_slowdown` sweet spot `2,000–45,000` installs, minimum `1,000+`):
```bash
python -m sf.cli intake search --min-installs 2000 --limit 25
```
Stage source code + install unmodified plugin into Docker WP lab + build blind `attack_surface_atlas.json` & `slice_report.json`:
```bash
python -m sf.cli stage <slug_or_zip_path>
```
Check the JSON output for `plugin_version` (exact version), `source_dir`, `entrypoints_count`/`total_entrypoints`,
`entrypoint_kind_counts`, `derived_attack_leads.count`, `attack_surface_atlas`, `lab_fixtures`, and `next_command`.

**Staging is not auditing.** Two ways to actually run the AI research:
```bash
# A. Interactive (you + subagents drive it) - see section 3 below
python -m sf.cli leads <slug>            # target-derived, evidence-cited attack leads to start from
# B. Autonomous deep investigation (stages if needed, then hunts) - tools + live lab feedback
python -m sf.cli deep <slug_or_zip>      # alias: python -m sf.cli audit <slug_or_zip>
python -m sf.cli stage <slug> --hunt     # same thing chained onto staging
```

### 2b. Upstream GitHub & Companion Repository Intelligence (Deep Architecture Context)
Whenever the user provides a GitHub repository (e.g., `https://github.com/awesomemotive/wpvibe-ai-mcp`) or the plugin's `readme.txt` / `Plugin URI` / `composer.json` links an official public repository or companion repo:
1. Inspect the repository's **`README.md`**, **`CHANGELOG.md`**, **architecture diagrams**, **recent commits**, **uncompiled source (`src/`, `tests/`, `.github/workflows/`)**, and **companion MCP/client/gateway docs** (strictly avoiding public CVE/Security Advisory tabs to preserve Blind Discovery!).
2. Use that upstream context to build a true mental model of:
   - **Intended protocol & trust boundaries** (custom auth headers, signed proofs, single-use tokens, loopback probes, client-vs-server assumptions);
   - **Recent high-churn subsystems** (newly shipped endpoints, builder integrations, media/SVG handlers, custom field APIs, recent security patches where adjacent siblings may remain unpatched);
   - **Cross-layer seams** between external workers/clients/JS bundles and PHP REST/AJAX/hook handlers.
3. Combine that architectural map with `engagements/<slug>/slices/attack_surface_atlas.json` before launching Wave 1–4 deep tracing — never hunt blind with superficial keyword greps when full design context is available.

### 3. Fast Parallel Specialist Fan-Out (Small Subagents -> High Speed & Depth)
Work transparently with the user using `todo`, `read`, `grep`, `glob`, and **small specialist OMP subagents (`task`)** running in parallel!
Start from `engagements/<slug>/slices/attack_surface_atlas.json` (`derived_attack_leads`, `priority_file_risk_map`,
`hook_trust_boundaries`, `js_surface_contracts`, `all_entrypoints`, `entrypoint_kind_counts`,
`unresolved_surface_leads`, `nonce_creation_sites`) and immediately launch:
- **`@wp-hook-mapper`**: Quickly maps all `nopriv` + `subscriber/customer` + `init`/`template_redirect` + `wp_create_nonce` leaks.
- **`@wp-auth-hunter`**: Deep-traces Authentication Bypass to Admin, Authorization Bypass / missing capability checks, & Privilege Escalation to Admin.
- **`@wp-file-hunter`**: Deep-traces Arbitrary PHP File Upload / Read / Deletion & RCE / LFI / `unserialize`.
- **`@wp-options-hunter`**: Deep-traces Arbitrary Options Update (`update_option`, settings import/reset) reachable by Unauth/Subscriber.
- **`@wp-explorer`** (fan out several, one per subsystem): the surfaces the old funnel never looked at -
  `cron_hook`/`custom_hook`/`dynamic_hook` entrypoints (WP-Cron, Action Scheduler, `save_post`,
  `personal_options_update`, `authenticate`, `registration_errors`, WooCommerce/ACF hooks), `admin_page`
  handlers registered with a weak capability, `rest_route_dynamic`/`gutenberg_block_dynamic` registrations,
  `$obj->$method()` dynamic dispatch, closures as callbacks, and every `unresolved_surface_leads` item.
*(Discover everything; only *submission* is filtered. XSS/SSRF/plain IDOR leads found now are recorded and held for the Jan 15 expanded scope.)*

### 4. Live Iterative Lab Probing (`sf oracle probe`)
1. Write a clean JSON spec `engagements/<slug>/evidence/<lead>.spec.json` using ONLY `unauthenticated`, `subscriber`, `contributor`, or `author` and **explicit `assertions`**.
2. Run a single clean-reset diagnostic cycle:
   ```bash
   python -m sf.cli oracle probe engagements/<slug>/evidence/<lead>.spec.json
   ```
3. Inspect the returned JSON:
   - `violated`, `signals`, `telemetry_summary` (`capability_checks`, `nonce_checks`, `plugin_sql_sample`, `mutations`), `state_diff`.
   - `cvss_preview` & **`wordfence_eligibility`** (`TIER1_WORDFENCE_BOUNTY` vs `INELIGIBLE_OUT_OF_SCOPE`!). If `eligible == false`, drop/pivot immediately instead of polishing an ineligible bug!

### 5. Independent Skeptic Review + Proof Promotion + Wordfence Dedup
Once `sf oracle probe` triggers `"violated": true` AND `"wordfence_eligibility.eligible": true`:
1. Dispatch `@wp-skeptic` via OMP's `task` tool (`subagent_type: wp-skeptic`) giving ONLY the plugin `source_dir`, the `.spec.json`, and the `probe` output. Require `@wp-skeptic` to challenge guards, unintended-vs-intended behavior, AND Wordfence eligibility (`PR:N`/`PR:L`, non-trivial impact).
2. Add `"counterfactual_control"` to `.spec.json` whenever contrasting against public behavior, then run `oracle promote`:
   ```bash
   python -m sf.cli oracle promote engagements/<slug>/evidence/<lead>.spec.json --project <slug> --title "<Wordfence title>" --severity <CRITICAL|HIGH|MEDIUM> --root-cause "<file:line summary>" --skeptic-model "mimo" --skeptic-notes "<skeptic verdict summary>"
   ```
   (`oracle promote` enforces `WordfenceEligibilityGate`, `>=2x` clean replay, SHA-256 ledger lock, atlas entrypoint resolution, post-freeze Wordfence duplicate check, and exact CVSS v3.1 Dossier emission.)
3. Inspect `engagements/<slug>/reports/<hyp_id>.md` (`READY_FOR_HUMAN_REVIEW`) and `post_freeze_novelty` before reporting to the user.

### 6. Conversational Steering
- If the user asks about any function, guard, dismissed path, or escalation chain, inspect the exact file lines inside `engagements/<slug>/source/` and answer transparently with `file:line` citations — and tell the user honestly whenever a path is safely guarded or `OUT_OF_SCOPE` (`PR:H`).
