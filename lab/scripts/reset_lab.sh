#!/usr/bin/env bash
set -euo pipefail

SNAP_NAME="${1:-active}"
CLEAR_TRACES="${2:-keep}"

if [[ ! "${SNAP_NAME}" =~ ^[A-Za-z0-9_-]{1,48}$ ]]; then
  echo '{"ok":false,"error":"invalid snapshot name"}'
  exit 1
fi

WP_ROOT="/var/www/html"
RUNTIME_DIR="${WP_ROOT}/wp-content/sf-runtime"
SNAPSHOT_DIR="/sf-snapshots"
SQL_IN="${SNAPSHOT_DIR}/${SNAP_NAME}.sql"
UPLOADS_IN="${SNAPSHOT_DIR}/uploads_${SNAP_NAME}"
FILES_LIST="${SNAPSHOT_DIR}/files_${SNAP_NAME}.txt"

if [ ! -f "${SQL_IN}" ]; then
  echo "{\"ok\":false,\"error\":\"snapshot not found: ${SNAP_NAME}\"}"
  exit 1
fi

START_MS="$(php -r 'echo (int) round(microtime(true) * 1000);')"

mysql \
  --host=db \
  --port=3306 \
  --user="${WORDPRESS_DB_USER}" \
  --password="${WORDPRESS_DB_PASSWORD}" \
  "${WORDPRESS_DB_NAME}" < "${SQL_IN}"

mkdir -p "${WP_ROOT}/wp-content/uploads"
if [ -d "${UPLOADS_IN}" ]; then
  rsync -a --delete "${UPLOADS_IN}/" "${WP_ROOT}/wp-content/uploads/"
fi
chown -R www-data:www-data "${WP_ROOT}/wp-content/uploads"

# Purge any rogue files created outside uploads under wp-content during prior probe
REMOVED_ROGUE=0
if [ -f "${FILES_LIST}" ]; then
  CURRENT_LIST="$(mktemp)"
  find "${WP_ROOT}/wp-content" \
    -mindepth 1 \
    \( -path "${WP_ROOT}/wp-content/sf-runtime" -o -path "${WP_ROOT}/wp-content/sf-runtime/*" \
       -o -path "${WP_ROOT}/wp-content/mu-plugins" -o -path "${WP_ROOT}/wp-content/mu-plugins/*" \
       -o -path "${WP_ROOT}/wp-content/uploads" -o -path "${WP_ROOT}/wp-content/uploads/*" \) -prune \
    -o -print | sort > "${CURRENT_LIST}"

  while IFS= read -r rogue_path; do
    if [ -n "${rogue_path}" ] && [ -e "${rogue_path}" ]; then
      rm -rf "${rogue_path}"
      REMOVED_ROGUE=$((REMOVED_ROGUE + 1))
    fi
  done < <(comm -13 "${FILES_LIST}" "${CURRENT_LIST}")
  rm -f "${CURRENT_LIST}"
fi

# Truncate error logs so per-probe diagnostics are isolated
: > "${RUNTIME_DIR}/wp-debug.log" 2>/dev/null || true
: > "${RUNTIME_DIR}/php-errors.log" 2>/dev/null || true

if [ "${CLEAR_TRACES}" = "clear" ]; then
  rm -f "${RUNTIME_DIR}/traces/"*.json 2>/dev/null || true
fi

END_MS="$(php -r 'echo (int) round(microtime(true) * 1000);')"
ELAPSED=$((END_MS - START_MS))

echo "{\"ok\":true,\"snapshot\":\"${SNAP_NAME}\",\"removed_rogue_files\":${REMOVED_ROGUE},\"elapsed_ms\":${ELAPSED}}"
