#!/usr/bin/env bash
set -euo pipefail

SNAP_NAME="${1:-active}"
if [[ ! "${SNAP_NAME}" =~ ^[A-Za-z0-9_-]{1,48}$ ]]; then
  echo '{"ok":false,"error":"invalid snapshot name"}'
  exit 1
fi

WP_ROOT="/var/www/html"
SNAPSHOT_DIR="/sf-snapshots"
SQL_OUT="${SNAPSHOT_DIR}/${SNAP_NAME}.sql"
UPLOADS_OUT="${SNAPSHOT_DIR}/uploads_${SNAP_NAME}"
FILES_LIST="${SNAPSHOT_DIR}/files_${SNAP_NAME}.txt"

START_MS="$(php -r 'echo (int) round(microtime(true) * 1000);')"

mkdir -p "${UPLOADS_OUT}" "${WP_ROOT}/wp-content/uploads"

mysqldump \
  --host=db \
  --port=3306 \
  --user="${WORDPRESS_DB_USER}" \
  --password="${WORDPRESS_DB_PASSWORD}" \
  --single-transaction \
  --quick \
  --add-drop-table \
  "${WORDPRESS_DB_NAME}" > "${SQL_OUT}.tmp"
mv "${SQL_OUT}.tmp" "${SQL_OUT}"

rsync -a --delete "${WP_ROOT}/wp-content/uploads/" "${UPLOADS_OUT}/"

# Record canonical file inventory under wp-content (excluding sf-runtime, mu-plugins, uploads)
find "${WP_ROOT}/wp-content" \
  -mindepth 1 \
  \( -path "${WP_ROOT}/wp-content/sf-runtime" -o -path "${WP_ROOT}/wp-content/sf-runtime/*" \
     -o -path "${WP_ROOT}/wp-content/mu-plugins" -o -path "${WP_ROOT}/wp-content/mu-plugins/*" \
     -o -path "${WP_ROOT}/wp-content/uploads" -o -path "${WP_ROOT}/wp-content/uploads/*" \) -prune \
  -o -print | sort > "${FILES_LIST}.tmp"
mv "${FILES_LIST}.tmp" "${FILES_LIST}"

END_MS="$(php -r 'echo (int) round(microtime(true) * 1000);')"
ELAPSED=$((END_MS - START_MS))
SHA256="$(sha256sum "${SQL_OUT}" | awk '{print $1}')"

echo "{\"ok\":true,\"snapshot\":\"${SNAP_NAME}\",\"sql_sha256\":\"${SHA256}\",\"elapsed_ms\":${ELAPSED}}"
