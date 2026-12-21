"""Zero-token WordPress.org harvester & full-scope risk scorer for 40 quiet targets (1K-30K, adv<=1).

Expanded scope (all Wordfence vulnerability classes — submit non-Holiday bugs after Jan 15):
- Prefers rarely-audited plugins (adv_count == 0 first, max adv_count == 1)
- Scores BOTH Holiday High-Threat sinks (file ops, dynamic options, RCE/deser, auth/role)
  AND standard Wordfence high-hit-rate sinks (SQLi interpolation, SSRF, XSS unescaped input,
  wp_ajax_nopriv, open REST __return_true, unprotected AJAX/REST).
"""

from __future__ import annotations

import io
import json
import re
import sqlite3
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
WF_DB = REPO_ROOT / "cache" / "wordfence_index.sqlite3"
OUT_JSON = REPO_ROOT / "targets_full_40.json"
OUT_TXT = REPO_ROOT / "targets_full_40.txt"

SKIP_SLUGS = frozenset(
    {
        "surecontact",
        "ayecode-connect",
        "simplybook",
        "sugar-calendar-lite",
        "faz-cookie-manager",
        "backuply",
        "user-registration",
        "gutenverse-form",
        "import-users-from-csv-with-meta",
        "popup-builder-block",
        "simple-history",
        "members",
        "wp-carousel-free",
        "loginpress",
        "nextend-facebook-connect",
        "user-menus",
        "folders",
        "eps-301-redirects",
        "calliope-media-import-export",
        "wpo365-msgraphmailer",
    }
)

QUERIES = [
    "directory listing",
    "classifieds",
    "event calendar booking",
    "appointment scheduler",
    "coupon deals",
    "calculator quote",
    "testimonials reviews",
    "contact form submit",
    "survey poll quiz",
    "job board resume",
    "real estate property",
    "restaurant menu order",
    "faq accordion tabs",
    "gallery slider carousel",
    "document pdf library",
    "invoice receipt billing",
    "inventory stock manager",
    "membership directory",
    "newsletter subscriber",
    "shortcode generator",
    "table grid data",
    "import export csv",
    "custom post meta",
    "wishlist favorite",
    "donation crowdfunding",
    "store locator map",
    "staff team directory",
    "portfolio showcase",
    "redirect 404 log",
    "audit log activity",
    "backup migrate clone",
    "webhook api sync",
]

VENDOR_MARKERS = (
    "/vendor/",
    "/node_modules/",
    "/freemius/",
    "/action-scheduler/",
    "/composer/",
    "/tests/",
    "/phpunit/",
    "/languages/",
    "/dist/",
    "/build/",
)

PATTERNS = {
    "nopriv": re.compile(r"add_action\s*\(\s*['\"]wp_ajax_nopriv_"),
    "ajax": re.compile(r"add_action\s*\(\s*['\"]wp_ajax_"),
    "rest_open": re.compile(r"register_rest_route\s*\([^;]{0,500}__return_true", re.DOTALL),
    "rest": re.compile(r"\bregister_rest_route\s*\("),
    "sqli_raw": re.compile(r"\$wpdb->(?:query|get_results|get_row|get_var|get_col)\s*\(\s*[\"'][^\"']*\$"),
    "ssrf": re.compile(r"\b(?:wp_remote_get|wp_remote_post|wp_safe_remote_get|curl_exec)\s*\(\s*\$"),
    "xss_raw": re.compile(r"\becho\s+(?:stripslashes\s*\(\s*)?\$_(?:GET|POST|REQUEST)\["),
    "file_write": re.compile(r"\b(?:move_uploaded_file|wp_handle_upload|file_put_contents|fwrite|extractTo)\s*\("),
    "file_del_read": re.compile(r"\b(?:unlink|wp_delete_file|readfile|file_get_contents)\s*\("),
    "opt_dyn": re.compile(r"\b(?:update_option|update_site_option|add_option|delete_option)\s*\(\s*\$"),
    "deser_rce": re.compile(r"\b(?:unserialize|eval|system|exec|shell_exec|passthru|proc_open|call_user_func_array)\s*\("),
    "auth_role": re.compile(r"\b(?:wp_set_auth_cookie|wp_set_current_user|wp_update_user|set_role|add_cap|update_user_meta)\s*\("),
    "nonce_check": re.compile(r"\b(?:check_ajax_referer|wp_verify_nonce|check_admin_referer)\s*\("),
    "cap_check": re.compile(r"\bcurrent_user_can\s*\("),
}


def load_adv_counts() -> dict[str, int]:
    counts: dict[str, int] = {}
    if not WF_DB.is_file():
        return counts
    con = sqlite3.connect(WF_DB)
    try:
        for slug, cnt in con.execute("SELECT slug, COUNT(*) FROM advisories GROUP BY slug"):
            if slug:
                counts[str(slug).lower()] = int(cnt)
    finally:
        con.close()
    return counts


def discover_candidates(adv_counts: dict[str, int]) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for q in QUERIES:
        url = (
            "https://api.wordpress.org/plugins/info/1.2/?action=query_plugins"
            f"&request[search]={urllib.parse.quote(q)}"
            "&request[per_page]=30"
            "&request[fields][active_installs]=1"
            "&request[fields][last_updated]=1"
            "&request[fields][download_link]=1"
            "&request[fields][sections]=0"
            "&request[fields][description]=0"
        )
        req = urllib.request.Request(url, headers={"User-Agent": "SwampFence-Research/1.0"})
        try:
            data = json.loads(urllib.request.urlopen(req, timeout=20).read().decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            print(f"[query-err] {q}: {exc}", flush=True)
            continue
        for p in data.get("plugins") or []:
            slug = str(p.get("slug") or "").strip().lower()
            inst = int(p.get("active_installs") or 0)
            dl = str(p.get("download_link") or "").strip()
            if not slug or slug in SKIP_SLUGS or not dl:
                continue
            if not (1000 <= inst < 30000):
                continue
            adv = adv_counts.get(slug, 0)
            # Prioritize ultra-quiet plugins (adv == 0 or 1)!
            if adv > 1:
                continue
            if slug not in seen:
                seen[slug] = {
                    "slug": slug,
                    "version": str(p.get("version") or ""),
                    "active_installs": inst,
                    "last_updated": str(p.get("last_updated") or "")[:10],
                    "adv_count": adv,
                    "download_link": dl,
                    "query": q,
                }
    out = list(seen.values())
    # Sort: adv==0 first, slightly older last_updated (less actively hardened/maintained!), smaller installs ok
    out.sort(key=lambda c: (c["adv_count"], c["last_updated"] > "2026-10-01", -c["active_installs"]))
    return out


def score_zip_bytes(raw: bytes) -> dict[str, Any] | None:
    counts = {k: 0 for k in PATTERNS}
    php_files = 0
    loc = 0
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile:
        return None
    for info in zf.infolist():
        name = "/" + info.filename.replace("\\", "/").lower()
        if not name.endswith(".php") or any(m in name for m in VENDOR_MARKERS):
            continue
        if info.file_size > 512_000:
            continue
        php_files += 1
        try:
            text = zf.read(info).decode("utf-8", errors="ignore")
        except Exception:  # noqa: BLE001
            continue
        loc += text.count("\n") + 1
        for k, pat in PATTERNS.items():
            counts[k] += len(pat.findall(text))
    if php_files < 3 or php_files > 180:
        return None
    entrypoints = counts["nopriv"] + counts["ajax"] + counts["rest"]
    if entrypoints == 0:
        return None

    # Full-scope score: heavily rewards RARE/UNDER-GUARDED plugins with raw SQLi, raw echo XSS,
    # unauth AJAX/REST, dynamic options, SSRF, file ops, and deserialization!
    risk = (
        counts["sqli_raw"] * 14.0
        + counts["xss_raw"] * 12.0
        + counts["rest_open"] * 14.0
        + counts["nopriv"] * 9.0
        + counts["file_write"] * 7.0
        + counts["opt_dyn"] * 8.0
        + counts["deser_rce"] * 6.0
        + counts["ssrf"] * 6.0
        + counts["auth_role"] * 5.0
        + counts["file_del_read"] * 3.0
        + counts["ajax"] * 2.0
        + counts["rest"] * 2.0
    )
    if risk < 15.0:
        return None
    # Huge multiplier when guard density (current_user_can + nonce checks) is LOW vs entrypoints!
    defenses = counts["cap_check"] + counts["nonce_check"]
    def_ratio = defenses / max(1, entrypoints)
    if def_ratio < 0.5:
        mult = 1.6
    elif def_ratio < 1.2:
        mult = 1.2
    elif def_ratio < 2.5:
        mult = 0.9
    else:
        mult = 0.65
    # Compact plugins (3-60 PHP) get fast 100% coverage in 10-25 minutes.
    size_bonus = 1.15 if php_files <= 55 else 1.0
    score = risk * mult * size_bonus
    return {"php_files": php_files, "loc": loc, "counts": counts, "def_ratio": round(def_ratio, 2), "score": round(score, 1)}


def main() -> None:
    adv_counts = load_adv_counts()
    cands = discover_candidates(adv_counts)
    print(f"Discovered {len(cands)} quiet candidates (1K<=installs<30K, adv<=1). Scoring up to 140...", flush=True)
    scored: list[dict[str, Any]] = []
    for i, c in enumerate(cands[:140], 1):
        try:
            req = urllib.request.Request(c["download_link"], headers={"User-Agent": "SwampFence-Research/1.0"})
            raw = urllib.request.urlopen(req, timeout=20).read()
            if len(raw) > 20_000_000:
                continue
        except Exception as exc:  # noqa: BLE001
            print(f"  [{i:3d}] {c['slug']:34s} DL_ERR: {exc}", flush=True)
            continue
        metrics = score_zip_bytes(raw)
        if not metrics:
            continue
        item = {k: v for k, v in c.items() if k != "download_link"}
        item.update(metrics)
        scored.append(item)
        ct = metrics["counts"]
        print(
            f"  [{i:3d}] {c['slug']:34s} inst={c['active_installs']:5d} adv={c['adv_count']} "
            f"php={metrics['php_files']:3d} def={metrics['def_ratio']:4.2f} score={metrics['score']:6.1f} "
            f"(sqli={ct['sqli_raw']} xss={ct['xss_raw']} np={ct['nopriv']} ro={ct['rest_open']} ssrf={ct['ssrf']} fw={ct['file_write']} od={ct['opt_dyn']})",
            flush=True,
        )
    scored.sort(key=lambda x: (-x["score"], x["adv_count"], x["def_ratio"]))
    top40 = scored[:40]
    OUT_JSON.write_text(json.dumps(top40, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = [
        "# Swamp Fence Full-Scope Batch (40 quiet plugins, 1K<=installs<30K, adv<=1)",
        "# All Wordfence bug classes active (non-Holiday bugs held cleanly until Jan 15).",
    ]
    for idx, t in enumerate(top40, 1):
        ct = t["counts"]
        lines.append(
            f"{t['slug']:38s} # #{idx:2d} | v{t['version']:10s} | {t['active_installs']:6d} inst | adv={t['adv_count']} | "
            f"upd={t['last_updated']} | php={t['php_files']:3d} | def={t['def_ratio']:4.2f} | score={t['score']:6.1f} | "
            f"sqli={ct['sqli_raw']} xss={ct['xss_raw']} np={ct['nopriv']} ro={ct['rest_open']} ssrf={ct['ssrf']} fw={ct['file_write']} od={ct['opt_dyn']}"
        )
    OUT_TXT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nSaved TOP {len(top40)} targets -> {OUT_JSON.name} & {OUT_TXT.name}", flush=True)


if __name__ == "__main__":
    main()
