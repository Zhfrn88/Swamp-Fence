"""Zero-token WordPress.org harvester & static risk scorer for 25 Holiday Slow-Down targets.

Strict policy:
- 1,000 <= active_installs < 30,000 (low-competition sweet spot)
- Advisory COUNT ONLY from local cache/wordfence_index.sqlite3 (NO titles/descriptions — Blind Discovery intact!)
- Scores real high-threat Holiday sinks (wp_ajax_nopriv, open REST, file upload/write/delete, unserialize,
  eval/dynamic call, auth/role mutation, dynamic update_option) inside first-party PHP files.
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
OUT_JSON = REPO_ROOT / "targets_holiday_25.json"
OUT_TXT = REPO_ROOT / "targets_holiday_25.txt"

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
    }
)

QUERIES = [
    "import export csv",
    "file upload manager",
    "backup restore migrate",
    "oauth sso login",
    "user registration profile",
    "custom role capability",
    "custom code snippets",
    "form builder submit",
    "webhook automation",
    "booking appointment",
    "membership access",
    "pdf generator invoice",
    "database manager tool",
    "redirect manager",
    "woocommerce import export",
]

VENDOR_MARKERS = ("/vendor/", "/node_modules/", "/freemius/", "/action-scheduler/", "/composer/", "/tests/", "/phpunit/", "/languages/", "/dist/", "/build/")

PATTERNS = {
    "nopriv": re.compile(r"add_action\s*\(\s*['\"]wp_ajax_nopriv_"),
    "ajax": re.compile(r"add_action\s*\(\s*['\"]wp_ajax_"),
    "rest_open": re.compile(r"register_rest_route\s*\([^;]{0,500}__return_true", re.DOTALL),
    "rest": re.compile(r"\bregister_rest_route\s*\("),
    "file_write": re.compile(r"\b(?:move_uploaded_file|wp_handle_upload|file_put_contents|fwrite|extractTo)\s*\("),
    "file_del_read": re.compile(r"\b(?:unlink|wp_delete_file|readfile|file_get_contents)\s*\("),
    "opt_dyn": re.compile(r"\b(?:update_option|update_site_option|add_option|delete_option)\s*\(\s*\$"),
    "opt_write": re.compile(r"\b(?:update_option|update_site_option)\s*\("),
    "deser_rce": re.compile(r"\b(?:unserialize|eval|system|exec|shell_exec|passthru|proc_open|call_user_func_array)\s*\("),
    "auth_role": re.compile(r"\b(?:wp_set_auth_cookie|wp_set_current_user|wp_update_user|set_role|add_cap|update_user_meta)\s*\("),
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
            "&request[per_page]=25"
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
            if adv > 2:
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
    # Prefer recently updated, low-advisory plugins in the 1K-30K sweet spot.
    out = list(seen.values())
    out.sort(key=lambda c: (c["adv_count"], c["last_updated"] < "2026-06-01", -c["active_installs"]))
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
    if php_files < 4 or php_files > 260:
        return None
    # High-signal Holiday surface score: rewards unauth/REST/file/deser/auth/dynamic-option density
    # relative to defensive current_user_can density.
    risk = (
        counts["nopriv"] * 8.0
        + counts["rest_open"] * 12.0
        + counts["ajax"] * 2.5
        + counts["rest"] * 2.0
        + counts["file_write"] * 6.0
        + counts["file_del_read"] * 3.0
        + counts["opt_dyn"] * 7.0
        + counts["opt_write"] * 1.0
        + counts["deser_rce"] * 5.0
        + counts["auth_role"] * 5.0
    )
    if counts["nopriv"] + counts["rest_open"] + counts["ajax"] + counts["rest"] == 0:
        return None
    # Slightly reward plugins where dangerous sinks outpace explicit current_user_can checks.
    guard_ratio = counts["cap_check"] / max(1, counts["nopriv"] + counts["ajax"] + counts["rest"])
    score = risk * (1.25 if guard_ratio < 0.8 else (1.0 if guard_ratio < 1.5 else 0.78))
    return {"php_files": php_files, "loc": loc, "counts": counts, "score": round(score, 1)}


def main() -> None:
    adv_counts = load_adv_counts()
    cands = discover_candidates(adv_counts)
    print(f"Discovered {len(cands)} fresh candidates (1K<=installs<30K, adv<=2). Triage-scoring top 65...", flush=True)
    scored: list[dict[str, Any]] = []
    for i, c in enumerate(cands[:65], 1):
        try:
            req = urllib.request.Request(c["download_link"], headers={"User-Agent": "SwampFence-Research/1.0"})
            raw = urllib.request.urlopen(req, timeout=25).read()
            if len(raw) > 25_000_000:
                continue
        except Exception as exc:  # noqa: BLE001
            print(f"  [{i:2d}] {c['slug']:36s} DL_ERR: {exc}", flush=True)
            continue
        metrics = score_zip_bytes(raw)
        if not metrics:
            continue
        item = {k: v for k, v in c.items() if k != "download_link"}
        item.update(metrics)
        scored.append(item)
        ct = metrics["counts"]
        print(
            f"  [{i:2d}] {c['slug']:36s} inst={c['active_installs']:5d} adv={c['adv_count']} "
            f"php={metrics['php_files']:3d} score={metrics['score']:6.1f} "
            f"(nopriv={ct['nopriv']}, rest_open={ct['rest_open']}, fw={ct['file_write']}, odyn={ct['opt_dyn']}, rce={ct['deser_rce']}, auth={ct['auth_role']})",
            flush=True,
        )
    scored.sort(key=lambda x: (-x["score"], x["adv_count"], -x["active_installs"]))
    top25 = scored[:25]
    OUT_JSON.write_text(json.dumps(top25, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = [
        "# Swamp Fence Holiday Slow-Down Batch (25 plugins, 1K<=installs<30K, adv<=2)",
        "# Ranked by zero-token static High-Threat surface score (Blind Discovery intact).",
    ]
    for idx, t in enumerate(top25, 1):
        ct = t["counts"]
        lines.append(
            f"{t['slug']:38s} # #{idx:2d} | v{t['version']:10s} | {t['active_installs']:6d} inst | adv={t['adv_count']} | "
            f"php={t['php_files']:3d} | score={t['score']:6.1f} | nopriv={ct['nopriv']} rest_open={ct['rest_open']} fw={ct['file_write']} odyn={ct['opt_dyn']} rce={ct['deser_rce']} auth={ct['auth_role']}"
        )
    OUT_TXT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nSaved TOP {len(top25)} targets -> {OUT_JSON.name} & {OUT_TXT.name}", flush=True)


if __name__ == "__main__":
    main()
