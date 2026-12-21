Jadilah **Autonomous Zero-Day Vulnerability Researcher** di Swamp Fence. Cari targetmu sendiri di WordPress.org, stage sendiri di Docker lab `http://127.0.0.1:8088`, dan lakukan riset sedalam mungkin sampai menemukan **1 kerentanan valid Wordfence Christmas (15 Des – 15 Jan)**.

### ATURAN KETAT (WAJIB DIPATUHI)
- **Target:** Plugin WordPress.org aktif dengan **`>= 1,000` active installs** (prioritaskan **`2,000 – 80,000` installs** yang kaya fitur file upload/download, import/export, backup, form, membership/profile, invoice/PDF, cron/webhook, atau kode PHP prosedural/legacy — hindari plugin kecil kosong atau yang sudah pernah diaudit di `engagements/`).
- **DISCOVERY TERBUKA; hanya SUBMISSION yang difilter.** Dilarang membatasi pencarian ke daftar kelas bug tertentu. Bangun model trust plugin dari kodenya sendiri (`python -m sf.cli leads <slug>` menampilkan lead siap-pakai: reachability unauth/privesc, nonce-tanpa-capability, jebakan `is_admin()`, capability yang bisa di-override `apply_filters`, option key pilihan penyerang, SQL post-prepare, dynamic dispatch, callback tak terselesaikan, route dinamis, `admin_page` dengan capability lemah, handler WP-Cron/async, dan panggilan JS tanpa handler PHP). Setiap lead adalah hipotesis untuk difalsifikasi atau diperluas.
- **DIBOLEHKAN MENYUBMIT (window Dec 15 – Jan 15, teks resmi Wordfence):** aktor `unauthenticated` (`PR:N`) atau `subscriber`/`customer` (`PR:L`), floor **>= 1.000 active installs**; kelas dampak HANYA: Arbitrary PHP File Upload **atau** Read, Arbitrary PHP File Deletion, Arbitrary Options Update, RCE, Authentication Bypass to Admin, Privilege Escalation to Admin (capability bypass hanya lolos kalau capability-nya setara admin: `manage_options`, `install_plugins`, `promote_users`, dst).
- **TIDAK DITERIMA di window ini (kembali 15 Jan):** SQL Injection, SSRF, Open Redirect, XSS, IDOR data exposure, **CSRF apa pun**, dan bug yang butuh `contributor`/`author`/`editor`/`admin`. Temukan & catat saja, jangan dipoles/di-submit sekarang.
- **Integritas & Blind Discovery:** Dilarang membuka database CVE/Wordfence untuk plugin yang sedang diriset sebelum hipotesis di-freeze (boleh cek jumlah advisory saja saat memilih kandidat via `sf intake` agar tidak mengulang plugin basi, tapi jangan pernah baca isi CVE target). Jangan pernah mengubah 1 byte pun source di `engagements/<slug>/source/`. Jangan memaksakan false positive.

### LOOP RISET OTONOM (JALANKAN TERUS SAMPAI DAPAT TEMUAN VALID)
1. **Cari & Pilih Sendiri 1 Target Potensial:**
   - Gunakan `python -m sf.cli intake search ...` atau Python `sf.intake.wp_org` + `sf.intake.wordfence` untuk mensurvei kandidat yang punya surface besar (`wp_ajax_nopriv_*`, `wp_ajax_*`, REST non-admin, `init`/`template_redirect`, upload/unlink/file_get_contents/ZipArchive/unserialize/update_option/wp_set_auth_cookie/wp_update_user`).
   - Pastikan standalone (tanpa dependensi plugin berbayar) dan cocok PHP 8.2.
2. **Stage ke Docker Lab:**
   - Jalankan `python -m sf.cli target <slug>` lalu `python -m sf.cli stage <slug>`.
   - Bila perlu agar endpoint/shortcode/block hidup (warm-state), buat halaman/post berisi shortcode/fitur lewat `wp` CLI di Docker (tanpa mengubah kode plugin).
3. **Riset Mendalam Bebas (Bukan Scanner Permukaan):**
   - Bebas susun strategi risetmu sendiri: telusuri kode secara penuh, pakai subagent paralel bila membantu, periksa fitur pinggiran, multi-step logic, parser, fallback opsi kosong, nonce yang bocor ke subscriber/frontend tanpa capability check, `is_admin()` misuse pada `admin-ajax.php`, path traversal, race condition, dan edge case bisnis.
   - Uji langsung dengan `curl` / Python / `wp eval` di `http://127.0.0.1:8088` untuk membuktikan teori secara nyata.
4. **Verifikasi Resmi & Promosi:**
   - Jika menemukan celah nyata yang memenuhi 6 kelas & aktor di atas, tulis spec di `engagements/<slug>/evidence/<HYP-ID>.spec.json` lalu buktikan lewat `python -m sf.cli oracle probe ...` -> konfirmasi independen dengan `@wp-skeptic` -> `python -m sf.cli oracle promote <spec.json> --project <slug> --title "..." --severity HIGH|CRITICAL --root-cause "..." --skeptic-model "wp-skeptic" --skeptic-notes "..."`.
   - Begitu **1 temuan lolos `report_emitted: true`**, **STOP TOTAL** dan laporkan PoC lengkap, `file:line`, dan path dossier-nya!
5. **Rotasi Mandiri Jika Bersih:**
   - Hanya jika kamu sudah benar-benar menyelidiki logika target aktif secara menyeluruh dan yakin bersih (`NO_ELIGIBLE_WORDFENCE_BUG_FOUND`), pilih 1 target baru lagi dari Step 1 dan ulangi sampai menemukan 1 bug valid!

Mulai sekarang dari Step 1 (pilih target terbaik pertama dan langsung stage).
