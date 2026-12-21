Audit antrean 4 plugin WordPress ini secara BERURUTAN (#2 -> #3 -> #4 -> #5) untuk Wordfence Holiday Slow-Down (Dec 15 - Jan 15) menggunakan arsitektur parallel subagent kecil. BERHENTI SEGERA dan laporkan lengkap begitu 1 plugin terbukti menghasilkan temuan `eligible: true`! Jika suatu plugin bersih, ringkas boundary yang aman lalu otomatis rotasi ke plugin berikutnya hingga selesai di #5.

### DAFTAR ANTREAN ROTASI (`targets_holiday_queue.txt`)
1. **Plugin #2 (SUDAH AKTIF DI DOCKER):** `surecontact` (v1.6.2, 10k installs, 82 entrypoints / 50 REST routes / 38 update_option)
2. **Plugin #3:** `ayecode-connect` (v2.0.3, 10k installs, 25 entrypoints / 83 update_option / auth / file ops)
3. **Plugin #4:** `simplybook` (v3.5.1, 30k installs, 12 entrypoints / 57 update_option — Official GitHub mirror: `https://github.com/Really-Simple-Plugins/simplybook` — boleh baca struktur source/README non-advisory bila membantu, JANGAN pernah buka advisory/CVE)
4. **Plugin #5:** `sugar-calendar-lite` (v3.19.0, 10k installs, 149 entrypoints / 9 nopriv / 35 ajax / 9 REST / 74 update_option / 19 file ops)

### GUARDLIST KETAT (AUTO-REJECT DI LUAR INI)
- **Aktor penyerang VALID HANYA:** `unauthenticated` (`PR:N`) atau `subscriber` / `customer` (`PR:L`). LANGSUNG BUANG semua bug yang butuh `contributor`, `author`, `editor`, `shop_manager`, `administrator`, `manage_options`, atau `UI:R` CSRF saja.
- **Kelas kerentanan VALID HANYA 6 ini:**
  1. Arbitrary PHP File Upload atau Arbitrary File Read
  2. Arbitrary PHP File Deletion
  3. Arbitrary Options Update (bisa takeover site seperti `users_can_register`, `default_role`, SSO/secret, admin email, bukan sekadar notice/timestamp)
  4. Remote Code Execution (RCE / PHP Object Injection / LFI -> RCE)
  5. Authentication Bypass to Admin
  6. Privilege Escalation to Admin
- **JANGAN** kejar XSS, SSRF, Open Redirect, IDOR baca posting/form biasa, atau notice dismissal.
- **BLIND DISCOVERY:** Jangan pernah search Wordfence/CVE database sebelum hipotesis selesai di-freeze. Jangan ubah 1 byte pun di `engagements/<slug>/source/`.

### PROTOKOL EKSEKUSI PER PLUGIN (WAJIB IKUTI)
Pertama, buat `todo` list OMP untuk melacak `#2 surecontact`, `#3 ayecode-connect`, `#4 simplybook`, `#5 sugar-calendar-lite`.

Untuk plugin aktif `<slug>` (mulai langsung dari `surecontact` karena sudah terpasang dan aktif di `http://127.0.0.1:8088`):
1. **Context & Atlas:** Baca `engagements/<slug>/slices/attack_surface_atlas.json` dan `engagements/<slug>/slices/slice_report.json` (plus daftar file non-vendor di `engagements/<slug>/source/<slug>`).
2. **Parallel Fan-Out 4 Small Subagents (jalankan paralel via `task`):**
   - `@wp-hook-mapper`: petakan semua `wp_ajax_nopriv_*`, `wp_ajax_*`, REST `register_rest_route` non-admin, `init`/`template_redirect`/`admin_init` readers, dan semua `wp_create_nonce` yang bocor ke frontend/subscriber di `engagements/<slug>/source/<slug>`.
   - `@wp-auth-hunter`: telusuri full call chain untuk Auth Bypass to Admin & Privilege Escalation (`wp_set_auth_cookie`, `wp_set_current_user`, `wp_signon`, `authenticate` filter, SSO/token/signature verification, `wp_update_user`, `set_role`, `wp_capabilities`) yang reachable dari unauth/subscriber.
   - `@wp-file-hunter`: telusuri full call chain untuk Arbitrary PHP File Upload / Read / Deletion / RCE / LFI / Unserialize (`move_uploaded_file`, `wp_handle_upload`, `file_put_contents`, `ZipArchive`, `readfile`, `file_get_contents`, `unlink`, `wp_delete_file`, `include`/`require`, `unserialize`) yang reachable dari unauth/subscriber.
   - `@wp-options-hunter`: telusuri full call chain untuk Arbitrary Options Update / bulk settings overwrite (`update_option`, `update_site_option`, `$wpdb->options`) — termasuk cek apakah ada `wp_ajax_*` atau REST route tanpa `manage_options` atau nonce bocor ke subscriber.
3. **Wajib Uji Live (`sf oracle probe`):**
   - Untuk SETIAP kandidat lead yang paling masuk akal secara dataflow/authz (minimal 1 probe jika ada jalur testable), tulis file spec JSON di `engagements/<slug>/evidence/<HYP-ID>.spec.json` memakai fixture lab (`http://127.0.0.1:8088`, canary file `wp-content/sf-runtime/sf_lfi_canary.txt` / `sf_marker.txt`, opsi `sf_canary_option`, atau mutasi state/role subscriber -> admin), lalu jalankan:
     `python -m sf.cli oracle probe engagements/<slug>/evidence/<HYP-ID>.spec.json`
   - Periksa ketat bahwa JSON output menunjukkan `"violated": true` DAN `"wordfence_eligibility": {"eligible": true, ...}` serta `counterfactual_control` bersih (tidak bocor / gagal di kontrol negatif sesuai ekspektasi).
4. **Validasi Independen & Promosi (Hanya Jika `eligible: true`):**
   - Jika `oracle probe` berhasil dengan `violated: true` dan `eligible: true`: panggil `@wp-skeptic` (via `task`) untuk mencoba mematahkan klaim dengan bukti primer (capability checks, global filters, early bailout, false-positive guard).
   - Hanya jika `@wp-skeptic` mengonfirmasi `CONFIRMED`, jalankan:
     `python -m sf.cli oracle promote engagements/<slug>/evidence/<HYP-ID>.spec.json --project <slug> --title "<Judul Kerentanan>" --severity HIGH --root-cause "<file:line ringkas>" --skeptic-model "wp-skeptic (mimo)" --skeptic-notes "<ringkasan verifikasi skeptic>"`
     (gunakan `--severity CRITICAL` jika unauthenticated RCE / Auth Bypass to Admin / File Upload RCE).
   - Verifikasi `report_emitted: true` dan `assert_plugin_unmodified: true`. Lalu **STOP TOTAL** (tandai sisa plugin sebagai skipped) dan tampilkan root cause, file:line, actor minimum, exact curl/HTTP PoC, CVSS v3.1, dan path dossier-nya!
5. **Rotasi Otomatis Jika Plugin Bersih (`0` Temuan Valid):**
   - Jika setelah seluruh 4 subagent + deep follow-up + probe lead selesai dan hasilnya `NO_ELIGIBLE_WORDFENCE_BUG_FOUND` (JANGAN memaksakan bug/XSS/Author/admin toggle!):
     - Tandai plugin tersebut `completed` di `todo` OMP dan catat ringkas endpoint/guard mana saja yang terverifikasi aman.
     - Segera rotasi ke plugin berikutnya `<next_slug>` di antrean dengan menjalankan DUA perintah berurutan:
       1) `python -m sf.cli target <next_slug>`
       2) `python -m sf.cli stage <next_slug>`
     - Pastikan `stage` mengembalikan `"ok": true` dan `"activated": true`, lalu lanjutkan Langkah 1-4 untuk `<next_slug>`!
   - Jika sampai plugin #5 (`sugar-calendar-lite`) semua bersih, tutup sesi secara jujur dengan ringkasan boundary aman untuk keempat plugin (`#2 surecontact`, `#3 ayecode-connect`, `#4 simplybook`, `#5 sugar-calendar-lite`).

Mulai sekarang dari **Plugin #2 (`surecontact`)**.
