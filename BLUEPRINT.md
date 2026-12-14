# Swamp Fence — Master Architecture & Execution Blueprint

**Status:** Design Spec (Clean-Slate Replacement for `swamp-titi`)  
**Control Plane:** OMP (`omp -e omp_ext/swamp_fence.ts` + `.omp/agents/`)  
**Target Domain:** White-Box WordPress Plugin Security Auditing & Local Docker Verification (Wordfence Bug Bounty + Academic Research)

---

## 1. Visi & Dua Jalur Nilai (Riset Akademik + Monetisasi Nyata)

`Swamp Fence` dibangun dengan satu arsitektur inti yang melayani dua tujuan secara bersamaan tanpa mengorbankan integritas ilmiah maupun kelayakan komersial:

1. **Jalur Riset Akademik (Skripsi / Publikasi):**
   - Diuji di atas **Frozen Benchmark Corpus** (kumpulan plugin historis dari Wordfence Intelligence yang memiliki pasangan *Vulnerable Version* vs *Patched Version*).
   - Mengukur secara kuantitatif: *Precision*, *Recall*, *False Positive Rate (FPR)*, *Localization Accuracy*, *Token Cost per Confirmed Finding*, serta studi ablasi (*Static-Only* vs *Single-Agent* vs *Multi-Agent + Skeptic + Oracle*).
2. **Jalur Monetisasi (Wordfence Bug Bounty):**
   - Menjalankan pipeline yang sama terhadap **plugin aktif terbaru di WordPress.org** (terfilter berdasarkan *active installs*, *recent code churn*, dan histori patch) di dalam **lab Docker 100% lokal**.
   - Fokus pada temuan bernilai tinggi (**Medium, High, Critical, hingga 0-day**), bebas duplikat, dan dilengkapi *Triage Dossier* siap review untuk disubmit secara manual oleh *Human Pilot* ke program **Wordfence Bug Bounty**.

> **Prinsip Anti-Mock (Wajib):**  
> Tidak ada `dummy_oracle`, tidak ada `mock_llm_verdict`, dan tidak ada status `CONFIRMED` yang boleh ditulis oleh LLM. Seluruh parsing PHP menggunakan AST nyata (`nikic/php-parser`), seluruh pengujian runtime berjalan di container WordPress + MariaDB nyata, dan seluruh status temuan hanya dapat dipromosikan oleh validator deterministik setelah membaca bukti eksekusi di container.

---

## 2. Mengapa Pendekatan Ini Bisa Menemukan Medium–Critical & Potensi 0-Day

Scanner tradisional (SAST regex biasa) gagal menemukan *0-day* karena tidak memahami **konteks logika WordPress**. Sebaliknya, LLM murni gagal karena **kebanjiran konteks (boros token)** dan **halusinasi**.

`Swamp Fence` menggabungkan keduanya pada titik lemah masing-masing:

### A. Pola Celah Bernilai Tinggi di WordPress (Yang Sering Lolos SAST Biasa)
1. **Capability Confusion (`is_admin()` Trap):**  
   Di WordPress, `is_admin()` hanya memeriksa apakah URL berada di area `/wp-admin/` — fungsi ini bernilai `true` bagi user `subscriber` pada `admin-ajax.php`, **bukan** pengecekan hak akses admin. Banyak developer menulis `if (!is_admin()) return;` sebagai pengganti `current_user_can('manage_options')`.
2. **Nonce Tanpa Capability Check (Privilege Escalation dari Subscriber):**  
   Endpoint AJAX/REST mengecek `check_ajax_referer()`, tetapi tidak mengecek `current_user_can()`. Jika nonce tersebut dibocorkan di halaman dashboard atau *enqueue script* yang dapat diakses `subscriber`/`contributor`, maka aktor berprivilese rendah dapat mengeksekusi aksi administrator.
3. **REST API `permission_callback` Lemah:**  
   Route terdaftar dengan `'permission_callback' => '__return_true'` atau hanya mengecek `is_user_logged_in()`, padahal callback-nya memutasi opsi global, membaca data user lain (IDOR), atau memanggil sink SQL/file.
4. **Incomplete Patch / Variant Analysis (Tambang 0-Day):**  
   Plugin yang baru menambal 1 CVE (misalnya di fungsi `ajax_save_settings`) sering memiliki 2-3 handler saudara (`ajax_import_settings`, `ajax_reset_settings`, `rest_update_config`) dengan pola kode identik yang lupa ditambal oleh developer.
5. **Multi-File / Wrapper Sanitization Bypass:**  
   Input melewati helper `sanitize_custom_input()` yang ternyata hanya membungkus `trim()` atau `stripslashes()`, bukan `absint()` / `$wpdb->prepare()` / `realpath()` path confinement, lalu mengalir ke sink sensitif (`$wpdb->query`, `unlink`, `file_put_contents`, `unserialize`).

### B. Matriks Severity & Target Bounty Scope
| Severity | Perkiraan CVSS v3.1 | Kelas Kerentanan Target di Swamp Fence |
|---|---|---|
| **Critical** | 9.0 – 10.0 | Unauthenticated Privilege Escalation (`update_option`, `wp_set_auth_cookie`), Unauthenticated Arbitrary File Upload/Write/Delete, Unauthenticated SQL Injection, Unauthenticated PHP Object Injection (`unserialize`). |
| **High** | 7.0 – 8.9 | Authenticated (`Subscriber`/`Contributor+`) Privilege Escalation, Arbitrary Option Update, SQL Injection, Arbitrary File Read/Path Traversal, Stored XSS pada konteks admin oleh aktor rendah. |
| **Medium** | 4.0 – 6.9 | CSRF pada aksi sensitif (ada capability check, tidak ada nonce), IDOR (akses/mutasi objek milik user lain), Reflected XSS, Sensitive Data Exposure via REST/AJAX. |

---

## 3. Arsitektur End-to-End (OMP-Centric, 6 Stage Pipeline)

```mermaid
flowchart TB
    PILOT["Human Pilot (Pilih Target Plugin / Mode, Approve Submission)"]

    subgraph OMP["OMP Control Plane (omp_ext/swamp_fence.ts)"]
        CMD["Slash Commands (/sf-intake, /sf-target, /sf-run, /sf-status, /sf-report)"]
        ORCH["@orchestrator (Otak State Machine, Budget & Priority Queue)"]
        CMD --> ORCH
    end

    subgraph S1["Stage 1: Target Intake & Deduplication"]
        WPAPI["WordPress.org API (Active Installs, Churn, Zip Download)"]
        WFINT["Wordfence Intelligence Feed Check (Cegah Duplikat)"]
        PATCH["Patch-Diff Monitor (Deteksi Variant dari Fix Terbaru)"]
        WPAPI --> WFINT --> PATCH
    end

    subgraph S2["Stage 2: Ephemeral Docker WP Lab"]
        DOCK["WordPress + MariaDB Container (Snapshot & Fast Reset)"]
        MU["MU-Plugin Telemetry (Hook, Capability & SQL Structure Logger)"]
        ACTORS["Standardized Actors (unauth, subscriber, contributor, editor, admin)"]
        DOCK --- MU
        DOCK --- ACTORS
    end

    subgraph S3["Stage 3: Deterministic Static Slicer (0 Token LLM)"]
        AST["PHP-Parser Worker (Real AST & Symbol Table)"]
        CG["Entrypoint-to-Sink Call Graph + Guard Annotator"]
        SLICE["Compact Slice Builder (50-200 Baris per Kandidat)"]
        AST --> CG --> SLICE
    end

    subgraph S4["Stage 4: Bounded Multi-Agent Reasoning"]
        ANALYST["@analyst (Analisis Semantic Guard, Capability Confusion, Dataflow)"]
        SKEPTIC["@skeptic (Model Independen: Cari False Positive & Missed Guard)"]
        ANALYST --> SKEPTIC
    end

    subgraph S5["Stage 5: Deterministic Lab Verification & Oracle"]
        RUN["@verifier -> Guarded Local HTTP/WP-CLI Runner (127.0.0.1 Only)"]
        ORC["Multi-Signal Oracle (State Readback Diff + MU-Plugin Trace + 2x Replay)"]
        GATE["Hard State Gate (Tolak CONFIRMED tanpa Oracle PASS & Telemetry)"]
        RUN --> ORC --> GATE
    end

    subgraph S6["Stage 6: Monetization & Research Output"]
        DOSSIER["Wordfence Triage Dossier (CVSS, Root Cause, Patch Diff, Lab Evidence)"]
        EVAL["Benchmark Evaluator (Precision, Recall, FPR, Cost/Finding)"]
        GATE --> DOSSIER
        GATE --> EVAL
    end

    PILOT --> CMD
    ORCH --> S1
    S1 -->|"Plugin Source Zip"| S2
    S1 -->|"Plugin Source PHP/JS"| S3
    ORCH --> S2
    ORCH --> S3
    S3 -->|"Kandidat Slice Berisiko"| S4
    S4 -->|"Declarative Verification Spec"| S5
    S2 <-->|"Isolated Probe & Reset"| S5
    S6 -->|"Notifikasi Hasil ke Terminal"| PILOT
```

---

## 4. Alur Kerja Detail (Step-by-Step Anti-Mock)

### Tahap 0 — Peran Human Pilot (Minimal Touchpoint)
Pilot manusia tidak lagi mengetik prompt panjang atau mengatur file JSON manual:
1. Menjalankan `sf -omp` (membuka OMP dengan extension `omp_ext/swamp_fence.ts`).
2. Menjalankan `/sf-intake --min-installs 10000 --limit 20` untuk melihat kandidat plugin bernilai bounty tinggi yang belum jenuh advisory, **atau** langsung memilih target dengan `/sf-target <plugin-slug>`.
3. Menjalankan `/sf-run`. Mulai titik ini, `@orchestrator` mengambil alih 100% eksekusi hingga menghasilkan laporan `READY` atau `PRUNED`.
4. Di akhir, jika ada temuan `CONFIRMED_FINDING`, pilot me-review *Triage Dossier*, memverifikasi ulang secara manual di lab, dan melakukan submit secara manual ke portal Wordfence.

---

### Tahap 1 — Target Intake, Prioritas Bounty & Deduplication (0 Token)
Sebelum menyentuh AST atau LLM, `sf/intake/` melakukan penyaringan ekonomis dan etis:
1. **Fetch Metadata Resmi (`WordPress.org Plugin API`):**
   - Ambil `slug`, `version`, `active_installs`, `last_updated`, `requires_php`, `download_link`.
   - Prioritaskan plugin dengan *active installs* yang memenuhi tier bounty (misalnya `>= 1,000` untuk High/Critical, `>= 10,000+` untuk target utama) dan baru diupdate (sering memuat fitur baru atau *incomplete patch*).
2. **Wordfence Intelligence Deduplication Check:**
   - Cocokkan `slug` + `version` terhadap snapshot lokal/API Wordfence Intelligence.
   - Simpan daftar endpoint/file yang sudah memiliki CVE terbuka di `known_advisories.json` agar pipeline tidak melaporkan ulang bug yang sudah diketahui (*duplicate = $0 bounty*).
3. **Variant-Hunting Trigger (Opsional untuk 0-Day):**
   - Jika plugin baru saja merilis versi patch (misalnya `2.1.4 -> 2.1.5`), modul `sf/intake/patch_diff.py` mengunduh kedua versi, menghitung AST/file diff, dan memberi bobot prioritas tinggi pada **file/class saudara** yang tidak ikut disentuh oleh patch tersebut.

---

### Tahap 2 — Ephemeral Docker Lab & Telemetry Instrumentation (0 Token)
Lab dibangun dengan `docker-compose.yml` berisi **WordPress + MariaDB + WP-CLI** yang terisolasi di jaringan lokal (`127.0.0.1` only, tanpa akses internet keluar dari container):
1. **Baseline Snapshot:** DB baseline dengan 5 aktor terstandar (`unauth`, `subscriber`, `contributor`, `editor`, `admin`) + objek dummy terukur (post milik admin, user meta target, option test `sf_lab_marker`).
2. **Fast Reset (`< 2 detik`):** Sebelum setiap verifikasi hipotesis, runner mengembalikan snapshot tabel MariaDB dan direktori `wp-content/uploads` ke kondisi baseline bersih sehingga tidak ada kontaminasi antar-uji.
3. **MU-Plugin Telemetry (`lab/mu-plugins/sf-telemetry.php`):**
   Terpasang otomatis di `wp-content/mu-plugins/` sebagai *white-box sensor* untuk oracle:
   - **Query Telemetry:** Mencatat query SQL yang dieksekusi oleh `$wpdb` selama request uji berlangsung (membedakan apakah input melalui `$wpdb->prepare()` atau terinterpolasi langsung ke struktur query).
   - **Capability & Nonce Telemetry:** Mencatat apakah `current_user_can()` dan `wp_verify_nonce()` benar-benar dipanggil selama request, dengan argumen apa, dan apa nilai kembaliannya.
   - **File & Option Mutation Telemetry:** Mencatat panggilan ke `update_option` / `delete_option` / hook file sensitif beserta actor ID yang memicunya.

---

### Tahap 3 — Deterministic PHP AST Slicer (`sf/wp_slicer/`, 0 Token)
Ini adalah mesin utama penghemat token dan pendorong akurasi. Menggunakan **PHP CLI worker berbasis `nikic/php-parser`** (karena PHP memahami syntax PHP 7/8, namespace, trait, dan OOP WordPress dengan akurasi 100%, bukan regex):

```mermaid
flowchart LR
    SRC["Plugin PHP Files"] --> PARSE["nikic/php-parser -> AST & Call Graph"]
    PARSE --> ENTRY["1. Ekstrak Entrypoints (wp_ajax, REST, admin_post, init, shortcode)"]
    ENTRY --> TRACE["2. Lacak Call Path ke Sinks (DB, Option, User/Auth, File, Unserialize, Output)"]
    TRACE --> GUARD["3. Anotasi Guards (current_user_can, nonce, prepare, esc_*, absint)"]
    GUARD --> DROP{"Guard Lengkap & Valid Struktural?"}
    DROP -->|"Ya (Safe)"| DISCARD["Buang di Tahap Statis (0 Token LLM)"]
    DROP -->|"Tidak / Ambigu / Ada Helper Custom"| PACK["Kemas Compact Slice (50-200 Baris + Metadata)"]
```

Setiap **Compact Slice JSON** yang dihasilkan berisi:
- `slice_id`, `track` (`auth_priv_esc`, `sqli`, `file_ops`, `deserialization`, `xss_csrf`)
- `entrypoint`: jenis hook (`wp_ajax_nopriv_...`, `register_rest_route`, dll.), URL/action target, autentikasi yang dibutuhkan oleh WordPress core secara default
- `call_chain`: daftar fungsi/method dari entrypoint hingga sink
- `code_blocks`: potongan kode terformat (hanya fungsi-fungsi yang ada di `call_chain`, maksimal ~200 baris)
- `static_flags`: misal `["no_capability_check", "uses_is_admin_only", "raw_wpdb_concat", "permission_callback_return_true"]`
- `prior_patch_context`: (jika mode variant hunting) ringkasan fungsi saudara yang baru saja di-patch.

---

### Tahap 4 — Bounded Agentic Reasoning via OMP (`.omp/agents/`)

Hanya slice yang lolos Stage 3 yang menyentuh LLM, dengan alur ketat antar-peran:

```mermaid
sequenceDiagram
    participant Orch as "@orchestrator"
    participant Analyst as "@analyst (Reasoning Model)"
    participant Skeptic as "@skeptic (Independent Model)"
    participant Store as "Hard State Store (SQLite/JSON)"

    Orch->>Analyst: Kirim 1 Compact Slice + Track Priority
    Note over Analyst: Dilarang baca repo liar.<br/>Maks 1x request expand_helper(symbol)
    Analyst-->>Orch: Structured Hypothesis JSON (invariant + probe_spec)

    alt Confidence >= Threshold (Medium/High/Critical)
        Orch->>Skeptic: Kirim Slice + Hypothesis + Class Constructor/Parent Hooks
        Skeptic-->>Orch: AUDIT (KEEP atau REJECT_FP + Alasan Baris Kode)
        alt REJECT_FP oleh Skeptic
            Orch->>Store: Simpan status PRUNED_STATIC (hemat lab & catat alasan)
        else KEEP oleh Skeptic
            Orch->>Store: Enqueue ke Verification Queue (status = READY_TO_VERIFY)
        end
    else Low Confidence / Out-of-Scope
        Orch->>Store: Simpan status PRUNED_TRIAGE
    end
```

Aturan keras di tahap ini:
1. **Budget Guard per Plugin:** `@orchestrator` menegakkan batas maksimal token/dollar per plugin (mis. $0.50 atau 150K token per plugin) agar biaya riset tetap jauh di bawah ekspektasi nilai bounty.
2. **Independent Skeptic (`skeptic_model != analyst_model`):** Jika `@analyst` memakai model A, `@skeptic` wajib memakai model B dari keluarga berbeda (mengadopsi mekanisme `enforce_independent_skeptic` dari `swamp-titi`, tetapi benar-benar tercatat di record hipotesis).
3. **Declarative Probe Spec (Bukan Kode Bebas):** `@analyst` tidak menghasilkan script Python/bash acak, melainkan spesifikasi terstruktur JSON (`verification_spec`) yang menjelaskan:
   - `actor`: `unauthenticated` | `subscriber` | `contributor`
   - `transport`: `admin_ajax` | `rest_api` | `admin_post` | `frontend_get`
   - `action_or_route`: nama action/endpoint
   - `pre_state_setup`: (opsional) apakah butuh mengambil nonce dari halaman subscriber terlebih dahulu
   - `inputs`: parameter uji berbasis **benign marker** (`sf_marker_val`, integer/string penanda, atau canary non-eksekusi)
   - `expected_invariant_violation`: apa perubahan state terlarang yang seharusnya **tidak boleh** terjadi jika sistem aman.

---

### Tahap 5 — Deterministic Lab Verification & Hard Proof Gate (`sf/oracle/`)

Di sinilah pembeda antara *prototype halusinasi* dan *framework penemuan bug nyata*:

1. **Pre-Probe Reset:** Container lab di-reset ke snapshot DB & filesystem bersih.
2. **Controlled Baseline vs Probe Execution (`GuardedLocalClient`):**
   - Client terkunci keras hanya boleh menghubungi `127.0.0.1:<wp_port>`.
   - Menjalankan request dengan kredensial aktor uji (`unauth` atau `subscriber`) terhadap endpoint target.
   - Jika endpoint memerlukan nonce yang ternyata terekspos di UI `subscriber`, runner mengambil nonce tersebut secara sah sebagai `subscriber` (membuktikan *Missing Capability Check*, bukan memalsukan nonce).
3. **Multi-Signal Oracle (4 Jenis Pembuktian Deterministik):**
   - **Oracle PrivEsc / Option / IDOR:** Bandingkan snapshot DB (`wp_options`, `wp_usermeta`, `wp_posts`, role user) sebelum vs sesudah request + verifikasi via MU-Plugin bahwa `current_user_can()` tidak dipanggil atau gagal memblokir mutasi.
   - **Oracle SQL Injection (Instrumentation-Based):** MU-Plugin `$wpdb` logger memeriksa apakah struktur SQL query yang dieksekusi di DB menunjukkan parameter uji keluar dari literal/placeholder (tanpa `$wpdb->prepare`) atau memicu syntax/SQL anomaly pada log MariaDB internal.
   - **Oracle File Ops (Path/Upload):** Periksa apakah handler menulis/membaca/menghapus file uji *benign* di luar direktori yang diizinkan di dalam filesystem container terisolasi.
   - **Oracle XSS / CSRF:** Periksa apakah *benign canary token* muncul ter-render tanpa escaping pada DOM response (XSS), atau apakah mutasi state berhasil tanpa `nonce` valid (CSRF).
4. **Replay Consistency (Anti-Flake):**
   - Reset lab lagi -> ulangi verifikasi **minimal 2 kali**. Keduanya harus menghasilkan pelanggaran invariant yang identik.
5. **Hard State Gate (`sf/store.py`):**
   Status `CONFIRMED_FINDING` **hanya boleh ditetapkan oleh kode Python `store.promote_confirmed()`** yang memverifikasi seluruh syarat wajib berikut (gagal = raise `InvariantViolationError`):
   - `oracle_result.passed == True`
   - `oracle_result.replay_count >= 2 and oracle_result.replay_consistent == True`
   - `evidence_refs` minimal berisi: request/response ter-redaksi, DB/file diff sebelum-sesudah, MU-Plugin telemetry log, dan seluruh hash SHA-256 valid di disk
   - `duplicate_check.is_duplicate == False`
   - `attribution` lengkap: `run_id`, `plugin_slug`, `plugin_version`, `analyst_model`, `skeptic_model`, `prompt_hashes`, `total_tokens`, `estimated_cost_usd`.

---

### Tahap 6 — Wordfence Triage Dossier & Human Gate (Jalur Monetisasi)

Untuk setiap `CONFIRMED_FINDING`, sistem menghasilkan **Triage Dossier** (`reports/<plugin>/<finding_id>.md`) yang siap ditinjau pilot:
1. **Ringkasan Eksekutif & Estimasi CVSS v3.1** (kalkulasi vektor deterministik berdasarkan `actor` minimum dan `impact` yang dibuktikan oleh oracle).
2. **Root Cause Trace** (file path, line numbers, potongan kode rentan, dan penjelasan mengapa guard WordPress gagal).
3. **Lab Reproduction Evidence** (rekaman request lokal bersih, state diff DB/MU-plugin, hasil 2x replay).
4. **Rekomendasi Patch (Fix Diff)** (saran penambahan `current_user_can`, `check_ajax_referer`, `$wpdb->prepare`, atau `esc_*` yang tepat).
5. **Mandatory Human Pre-Submission Checklist:**
   - [ ] Pilot memverifikasi bug secara manual pada fresh WordPress container.
   - [ ] Pilot mengecek ulang Wordfence Intelligence & changelog plugin versi terbaru (memastikan bukan duplikat / *already fixed in trunk*).
   - [ ] Pilot memverifikasi plugin memenuhi syarat program Wordfence Bug Bounty saat ini.
   - [ ] **Manual submission only** oleh pilot melalui portal resmi Wordfence.

---

## 5. Struktur Repositori `Swamp Fence` (Di Dalam `Swamp Droid`)

Seluruh kode baru ditempatkan terpisah dari arsip lama `swamp-titi/`:

```text
Swamp Droid/
├── swamp-titi/                     # Legacy archive (read-only)
├── Audit-TA-Swamp-Titi.md          # Audit historis sebagai pengingat anti-regresi
└── Swamp-Fence/                    # Framework baru (WordPress / Wordfence)
    ├── BLUEPRINT.md                # Dokumen arsitektur & alur ini
    ├── pyproject.toml              # Package `sf` (Swamp Fence CLI)
    ├── omp_ext/
    │   └── swamp_fence.ts          # OMP interactive commands (/sf-intake, /sf-target, /sf-run, dll)
    ├── .omp/
    │   ├── config.yml
    │   └── agents/                 # orchestrator.md, collector.md, analyst.md, skeptic.md, verifier.md
    ├── lab/
    │   ├── docker-compose.yml      # WordPress + MariaDB + PHP CLI
    │   ├── mu-plugins/
    │   │   └── sf-telemetry.php    # White-box $wpdb, capability, nonce, option mutation logger
    │   └── scripts/
    │       ├── reset_lab.ps1       # Reset snapshot DB + uploads < 2 detik
    │       └── wp_actors.sh        # Provision akun unauth/sub/contrib/editor/admin
    ├── sf/
    │   ├── cli.py                  # `sf -omp`, `sf --headless`, `sf internal ...`
    │   ├── intake/                 # WordPress.org API, Wordfence dedup, patch-diff monitor
    │   ├── wp_slicer/              # PHP-Parser worker wrapper + call-graph + guard annotator
    │   ├── oracle/                 # GuardedLocalClient, DB diff, MU-plugin log parser, replay engine
    │   ├── orchestrator/           # Priority queue, budget cap, skeptic gate, retry/prune
    │   ├── store/                  # SQLite + JSON atomic store dengan Hard Invariant Gate
    │   ├── report/                 # Wordfence Triage Dossier + CVSS v3.1 calculator + patch suggester
    │   └── eval/                   # Benchmark runner (Frozen CVE Corpus) & ablation metrics
    ├── corpus/                     # Frozen CVE manifests untuk pengujian validitas riset (terpisah dari agen)
    └── tests/                      # Unit & integration tests (AST slicer, hard state gate, lab oracle)
```

---

## 6. Roadmap Implementasi Realistis (Anti-Skip, Bottom-Up)

Jangan membangun UI/OMP sebelum lab dan oracle bekerja 100% deterministik. Urutan build wajib:

### Fase 1 — Lab Deterministik & Telemetry Oracle (Minggu 1–2)
- Bangun `lab/docker-compose.yml` (WordPress + MariaDB + WP-CLI) + `sf-telemetry.php` (MU-plugin logger) + `reset_lab.ps1`.
- **Kriteria Lulus Fase 1 (Anti-Mock):** Jalankan skrip verifikasi terhadap **3 plugin CVE historis Wordfence** (mis. 1 Missing Auth, 1 SQLi, 1 Stored XSS/CSRF) pada versi *vulnerable* dan *patched*. Oracle **harus** memberi verdict `PASS` (rentan) pada versi lama dan `FAIL/SAFE` pada versi patched dengan 0% error.

### Fase 2 — Real PHP AST Slicer (`sf/wp_slicer/`) (Minggu 3–4)
- Bangun worker PHP berbasis `nikic/php-parser` (dijalankan di dalam container PHP yang sudah ada di Docker sehingga tidak mengotori Windows host!).
- Ekstrak semua entrypoint WordPress (`wp_ajax_*`, `register_rest_route`, `admin_post_*`, `init`, `add_shortcode`) dan bangun *Compact Slice*.
- **Kriteria Lulus Fase 2:** Pada 5 plugin nyata ukuran menengah (> 10.000 LOC), slicer mampu membuang >= 75% endpoint aman secara deterministik dan tetap menangkap 100% fungsi target dari CVE uji.

### Fase 3 — Hard State Gate + OMP Orchestration (Minggu 5–6)
- Implementasikan `sf/store/` (SQLite + atomic JSON dengan validasi `promote_confirmed()` anti-bypass), `omp_ext/swamp_fence.ts`, dan `.omp/agents/`.
- Mulai dengan `Slicer -> @analyst -> Oracle` terlebih dahulu, baru aktifkan `@skeptic` (cross-model) dan ukur berapa banyak *false positive* yang berhasil dicegah sebelum masuk ke Docker runtime.
- **Kriteria Lulus Fase 3:** Seluruh record temuan di SQLite/JSON memiliki `run_id`, `agent_id`, `model`, `token_usage`, `oracle_result`, dan `evidence_refs` SHA-256 yang 100% konsisten (lolos audit ketat ala `Audit-TA-Swamp-Titi.md`).

### Fase 4 — Academic Benchmark & Live Wordfence Hunting Cycle (Minggu 7–8+)
- **Academic Eval:** Jalankan ablasi pada *Frozen Corpus* (mis. 30–40 plugin: 50% versi rentan, 50% versi patched sebagai *hard negatives*) untuk membuktikan angka *Precision*, *Recall*, *FPR*, dan efisiensi token.
- **Production Hunting:** Jalankan `sf/intake/` pada plugin aktif WordPress.org terbaru -> biarkan OMP melakukan scanning lokal secara batch -> *Human Pilot* me-review `CONFIRMED_FINDING` untuk validasi akhir dan submit ke Wordfence Bug Bounty.
