Jalankan perburuan **1 plugin penuh secara mendalam (DEEP SINGLE-TARGET HUNT)** untuk **Wordfence Holiday Slow-Down (Dec 15 - Jan 15)**. Jangan terburu-buru mengaudit banyak plugin secara dangkal!

### 1. GUARDLIST SUBMISSION (DISCOVERY TETAP TERBUKA!)
- **Discovery bebas:** telusuri SEMUA trust boundary yang bisa diturunkan dari kode plugin — jangan batasi ke daftar kelas tertentu. Jalankan `python -m sf.cli leads <slug>` untuk melihat lead turunan-target (cron/async hook, handler `admin_page` ber-capability lemah, route dinamis, dynamic dispatch, callback tak terselesaikan, nonce-tanpa-capability, jebakan `is_admin()`, capability overridable, option key arbitrer, SQL post-prepare). Setiap lead = hipotesis.
- **Aktor yang DI-SUBMIT:** `unauthenticated` (`PR:N`) atau `subscriber` / `customer` (`PR:L`). **Ditunda (catat saja):** `contributor`, `author`, `editor`, `shop_manager`, `administrator`, dan **CSRF apa pun**.
- **Kelas dampak yang DI-SUBMIT (teks resmi Wordfence Holiday Slow-Down):** Arbitrary PHP File Upload **atau** Read, Arbitrary PHP File Deletion, Arbitrary Options Update, Remote Code Execution (RCE), Authentication Bypass to Admin, Privilege Escalation to Admin (capability bypass hanya lolos kalau capability-nya setara admin: `manage_options`, `install_plugins`, `promote_users`, dst). Floor **>= 1.000 active installs**.
- **TIDAK diterima di window ini (kembali 15 Jan):** SQL Injection, SSRF, Open Redirect, XSS, IDOR data exposure, dan **CSRF** (butuh sesi korban, jadi bukan langsung dieksploitasi penyerang unauth/subscriber). Temukan & catat saja, jangan dipoles/di-submit sekarang. Dilarang memaksakan temuan, dilarang memakai aktor `editor`/`create_users` fiktif, dilarang melaporkan mutasi bookkeeping/notice.
- **BLIND DISCOVERY:** Dilarang mencari advisory/CVE plugin target sebelum hipotesis di-freeze. Jangan pernah mengubah file di `engagements/<slug>/source/`.

### 2. PILIH & STAGE 1 TARGET BERISIKO TINGGI (BUKAN VENDOR ENTERPRISE `adv=0`)
Cari target yang punya peluang bug logika nyata (bukan `adv=0` dari Awesome Motive / Brainstorm Force / Really Simple Plugins):
1. Jalankan script scout cepat lewat `bash` memakai `sf.intake.wp_org` + `sf.intake.wordfence`:
   - Query fitur berisiko tinggi: `"file manager"`, `"download manager"`, `"csv import"`, `"export users"`, `"backup"`, `"user profile"`, `"form builder"`, `"invoice pdf"`, `"membership"`, `"login otp"`.
   - Syarat: **`2,000 <= active_installs <= 80,000`**, **`1 <= adv <= 10`** (plugin aktif non-vendor-raksasa yang kompleksitas PHP prosedural/legacy-nya tinggi), standalone (`Requires Plugins` kosong), belum pernah diaudit di `engagements/`.
   - Prioritaskan plugin dengan skor tertinggi dari kombinasi: `wp_ajax_nopriv_*`, `wp_ajax_*`, `register_rest_route`, `init`/`template_redirect` param reader, serta sink nyata (`move_uploaded_file`, `wp_handle_upload`, `file_put_contents`, `readfile`, `file_get_contents`, `unlink`, `wp_delete_file`, `ZipArchive`, `unserialize`, `update_option`, `wp_set_auth_cookie`, `wp_update_user`, `set_role`).
2. Pilih **1 plugin terbaik** `<slug>`, lalu jalankan:
   - `python -m sf.cli target <slug>`
   - `python -m sf.cli stage <slug>`
   (Verifikasi `"ok": true` dan `"activated": true`).
3. **WARM-STATE LAB SEEDING (WAJIB sebelum probe):**
   - Cek apakah plugin punya shortcode, Gutenberg block, custom registration, atau opsi yang harus aktif agar endpoint berjalan (`wp option list` / `grep add_shortcode`).
   - Lewat `docker compose -f lab/docker-compose.yml exec -T wp wp ... --allow-root` (TANPA mengubah kode plugin!), buat 1 post/page publik yang memuat shortcode plugin (jika ada) supaya frontend/nonce/AJAX-nya benar-benar hidup di `http://127.0.0.1:8088`.

### 3. AUDIT MENDALAM TANPA SHORTCUT (TARGET COVERAGE TINGGI)
1. Buat `todo` OMP per modul/folder fitur di `engagements/<slug>/source/<slug>` (abaikan `vendor/`, `vendor_prefixed/`, `freemius/`, `action-scheduler/`).
2. Fan out **4 subagent kecil paralel (`task`)**:
   - `@wp-hook-mapper`: petakan SEMUA entrypoint + seluruh `wp_create_nonce` / `wp_localize_script` yang merender nonce ke halaman publik atau dashboard user biasa (`/wp-admin/profile.php`, frontend shortcode page, `admin-ajax.php`).
   - `@wp-auth-hunter`: telusuri seluruh alur auth, token compare, `authenticate`, `wp_set_auth_cookie`, profile/registration `role` update, `wp_update_user`.
   - `@wp-file-hunter`: telusuri seluruh alur upload/download/export/import/delete/include/unserialize.
   - `@wp-options-hunter`: telusuri seluruh `update_option` / `update_site_option` / `$wpdb->options`, terutama nonce yang bocor + missing `current_user_can('manage_options')`, atau loop setting key dinamis.
3. **WAJIB DEEP FOLLOW-UP WAVE 2:**
   - JANGAN berhenti hanya karena Wave 1 menyebut "guarded"! Jika subagent baru membaca sebagian kecil file, kirim task lanjutan untuk membaca **file-file fitur sekunder, legacy handler, integration bridge, cron/webhook, dan multi-step state machine** hingga minimal mayoritas file fitur non-vendor benar-benar terperiksa.
   - Cari **logic flaw & edge-case**, misalnya:
     - `wp_verify_nonce` / `check_ajax_referer` ADA, nonce-nya BOCOR ke subscriber/frontend, tapi TIDAK ADA `current_user_can('manage_options')`!
     - `is_admin()` dipakai sebagai security check (padahal `is_admin()` bernilai `true` pada `admin-ajax.php` / `admin-post.php` untuk `subscriber` maupun `unauthenticated`!).
     - `current_user_can()` dicek dengan typo/filter atau hanya di `admin_menu` UI, bukan di handler `admin_init` / `wp_ajax_*` / REST!
     - Path traversal (`../`) sebelum `basename()`, race condition, type juggling (`==` bukan `hash_equals`), atau deserialization (`unserialize` / Phar).

### 4. ATURAN PROBE KETAT (DILARANG PROBE DUMMY!)
- **JANGAN** membuat spec probe dengan token/signature acak (`deadbeef`, `AAAA...`) pada jalur yang sudah jelas memakai `hash_equals` / Ed25519 / HMAC valid yang tidak bocor! Itu membuang token.
- Hanya tulis `engagements/<slug>/evidence/<HYP-ID>.spec.json` dan jalankan `python -m sf.cli oracle probe ...` jika secara statis **call-chain benar-benar masuk akal bisa ditembus** oleh `unauthenticated` atau `subscriber`.
- Catatan evaluator: jika probe gagal menembus (`violated: false`, `signals: []`), itu berarti proteksi endpoint bekerja (`NO_VIOLATION_SIGNAL`), bukan berarti kelas kerentanan ditolak.
- Jika `violated: true` dan `wordfence_eligibility.eligible: true` (serta bukan sekadar diagnostic/cosmetic counter):
  1. Verifikasi counterfactual control & replay konsistensi.
  2. Panggil `@wp-skeptic` untuk mencoba membantah dengan bukti primer.
  3. Hanya jika `@wp-skeptic` mengonfirmasi `CONFIRMED`, jalankan `python -m sf.cli oracle promote ...` dengan flag `--project`, `--title`, `--severity`, `--root-cause`, `--skeptic-model`, `--skeptic-notes`, lalu keluarkan **PoC curl/HTTP lengkap, root cause `file:line`, dan path dossier**.
- Jika seluruh file fitur non-vendor sudah benar-benar tuntas diperiksa dan memang bersih, laporkan `NO_ELIGIBLE_WORDFENCE_BUG_FOUND` beserta daftar file/handler yang sudah dibaca penuh dan terbukti aman.
