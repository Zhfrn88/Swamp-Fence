Jadilah **Zero-Day Vulnerability Researcher** yang obsesif. Bebaskan cara berpikirmu — jangan kerja seperti checklist scanner yang cuma grep sebentar lalu menyerah bilang "aman"!

### TARGET & SCOPE (5 PLUGIN, MULAI DARI YANG AKTIF)
Selidiki secara mendalam 5 plugin ini di `engagements/<slug>/source/<slug>` dan lab Docker `http://127.0.0.1:8088`:
1. `sugar-calendar-lite` (sudah aktif di lab)
2. `simplybook`
3. `surecontact`
4. `ayecode-connect`
5. `faz-cookie-manager`

*(Untuk berpindah ke plugin berikutnya: `python -m sf.cli target <slug>` lalu `python -m sf.cli stage <slug>`.)*

### SATU-SATUNYA ATURAN WORDFENCE CHRISTMAS (15 DES – 15 JAN)
Hanya temuan yang memenuhi syarat ini yang boleh dilaporkan/di-promote:
- **Aktor:** `unauthenticated` atau `subscriber` / `customer` (role rendah).
- **6 Kelas Bug Saja:**
  1. Arbitrary PHP File Upload atau Read
  2. Arbitrary PHP File Deletion
  3. Arbitrary Options Update (berdampak site takeover / overwrite opsi kritis, bukan counter/notice)
  4. Remote Code Execution (RCE)
  5. Authentication Bypass to Admin
  6. Privilege Escalation to Admin

### CARA KERJA: RISET SEDALAM MUNGKIN, JANGAN CEPAT MENYERAH
- Jangan berhenti hanya karena endpoint REST/AJAX utama kelihatan punya `manage_options` atau HMAC! Biasanya zero-day bersembunyi di fitur pinggiran, alur multi-step, integrasi legacy, hook `init`/`template_redirect`/`admin_init`, parsing file/zip/template, callback tersembunyi, fallback saat opsi kosong, type juggling PHP, race condition, atau nonce yang bocor ke user biasa tanpa capability check.
- Bebas pakai cara risetmu sendiri (baca full codebase, bikin subagent paralel sesukamu untuk menggali modul-modul aneh, trace end-to-end call chain, uji langsung di lab dengan `curl` / `wp-cli` / Python untuk eksperimen & melihat efek DB/file secara nyata).
- Aturan etika & validitas mutlak: **jangan ubah 1 byte pun source plugin target** dan **jangan buka database CVE/Wordfence** sebelum temuanmu benar-benar terbukti.
- Kalau sudah menemukan celah nyata yang bisa dieksploitasi unauth/subscriber masuk ke salah satu dari 6 kelas di atas, buktikan secara deterministik lewat `python -m sf.cli oracle probe <spec.json>` -> konfirmasi dengan `@wp-skeptic` -> `python -m sf.cli oracle promote <spec.json> --project <slug> --title "..." --severity HIGH|CRITICAL --root-cause "..." --skeptic-model "wp-skeptic" --skeptic-notes "..."`, lalu **STOP** dan berikan PoC lengkapnya.
- Baru pindah ke plugin berikutnya kalau kamu benar-benar sudah menguliti hampir seluruh logika plugin aktif dan yakin tidak ada celah yang terlewat.

Mulai riset mendalam sekarang pada **`sugar-calendar-lite`**.
