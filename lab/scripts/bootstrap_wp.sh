#!/usr/bin/env bash
set -euo pipefail

WP_ROOT="/var/www/html"
RUNTIME_DIR="${WP_ROOT}/wp-content/sf-runtime"
SNAPSHOT_DIR="/sf-snapshots"
PORT="${SF_WP_PORT:-8088}"
SITE_URL="http://127.0.0.1:${PORT}"

mkdir -p "${RUNTIME_DIR}/traces" "${RUNTIME_DIR}/state" "${SNAPSHOT_DIR}/uploads_core_baseline" "${SNAPSHOT_DIR}/uploads_active"

wp_cmd() {
  wp --path="${WP_ROOT}" --allow-root "$@"
}

# Wait until wp-config.php exists and MariaDB accepts queries
for i in $(seq 1 30); do
  if [ -f "${WP_ROOT}/wp-config.php" ] && wp_cmd db check >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

if ! [ -f "${WP_ROOT}/wp-config.php" ]; then
  echo '{"ok":false,"error":"wp-config.php not ready"}'
  exit 1
fi

gen_pw() {
  php -r 'echo bin2hex(random_bytes(12));'
}

ADMIN_PW="$(gen_pw)"
EDITOR_PW="$(gen_pw)"
AUTHOR_PW="$(gen_pw)"
CONTRIB_PW="$(gen_pw)"
SUB_PW="$(gen_pw)"

if ! wp_cmd core is-installed >/dev/null 2>&1; then
  wp_cmd core install \
    --url="${SITE_URL}" \
    --title="Swamp Fence Deterministic Lab" \
    --admin_user="sf_admin" \
    --admin_password="${ADMIN_PW}" \
    --admin_email="sf_admin@lab.invalid" \
    --skip-email >/dev/null
else
  wp_cmd option update siteurl "${SITE_URL}" >/dev/null
  wp_cmd option update home "${SITE_URL}" >/dev/null
  wp_cmd user update sf_admin --user_pass="${ADMIN_PW}" >/dev/null
fi

# Remove default noise plugins so baseline telemetry is pristine
wp_cmd plugin delete hello akismet >/dev/null 2>&1 || true

# Ensure deterministic permalink structure + Apache .htaccess rules for REST API (/wp-json/)
wp_cmd rewrite structure '/%postname%/' --hard >/dev/null
wp_cmd rewrite flush --hard >/dev/null

cat > "${WP_ROOT}/.htaccess" <<'HTEOF'
# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
HTEOF

ensure_actor() {
  local login="$1"
  local email="$2"
  local role="$3"
  local pass="$4"
  if wp_cmd user get "${login}" --field=ID >/dev/null 2>&1; then
    wp_cmd user update "${login}" --role="${role}" --user_pass="${pass}" --user_email="${email}" >/dev/null
  else
    wp_cmd user create "${login}" "${email}" --role="${role}" --user_pass="${pass}" >/dev/null
  fi
}

ensure_actor "sf_editor"  "sf_editor@lab.invalid"  "editor"      "${EDITOR_PW}"
ensure_actor "sf_author"  "sf_author@lab.invalid"  "author"      "${AUTHOR_PW}"
ensure_actor "sf_contrib" "sf_contrib@lab.invalid" "contributor" "${CONTRIB_PW}"
ensure_actor "sf_sub"     "sf_sub@lab.invalid"     "subscriber"  "${SUB_PW}"

ADMIN_ID="$(wp_cmd user get sf_admin --field=ID)"
EDITOR_ID="$(wp_cmd user get sf_editor --field=ID)"
AUTHOR_ID="$(wp_cmd user get sf_author --field=ID)"
CONTRIB_ID="$(wp_cmd user get sf_contrib --field=ID)"
SUB_ID="$(wp_cmd user get sf_sub --field=ID)"

# Deterministic baseline fixtures for authorization & state-mutation oracles
wp_cmd option update sf_canary_option "baseline_immutable_v1" >/dev/null
wp_cmd option update users_can_register 0 >/dev/null
wp_cmd option update default_role "subscriber" >/dev/null

EXISTING_PRIV="$(wp_cmd post list --post_type=post --post_status=private --name=sf-admin-private-fixture --field=ID)"
if [ -z "${EXISTING_PRIV}" ]; then
  PRIV_POST_ID="$(wp_cmd post create \
    --post_type=post \
    --post_status=private \
    --post_author="${ADMIN_ID}" \
    --post_name="sf-admin-private-fixture" \
    --post_title="SF Admin Private Fixture" \
    --post_content="CONFIDENTIAL_MARKER_ADMIN_ONLY_9F4A" \
    --porcelain)"
else
  PRIV_POST_ID="${EXISTING_PRIV}"
fi
wp_cmd post meta update "${PRIV_POST_ID}" sf_private_token "ADMIN_META_GUARD_7C2E" >/dev/null

EXISTING_SUB_POST="$(wp_cmd post list --post_type=post --post_status=draft --name=sf-sub-draft-fixture --field=ID)"
if [ -z "${EXISTING_SUB_POST}" ]; then
  SUB_POST_ID="$(wp_cmd post create \
    --post_type=post \
    --post_status=draft \
    --post_author="${SUB_ID}" \
    --post_name="sf-sub-draft-fixture" \
    --post_title="SF Subscriber Draft Fixture" \
    --post_content="SUBSCRIBER_OWNED_RECORD" \
    --porcelain)"
else
  SUB_POST_ID="${EXISTING_SUB_POST}"
fi

mkdir -p "${WP_ROOT}/wp-content/uploads"
chown -R www-data:www-data "${WP_ROOT}/wp-content/uploads" "${WP_ROOT}/.htaccess"

# Write standardized actor registry atomically to runtime dir (gitignored)
ACTORS_TMP="${RUNTIME_DIR}/actors.json.tmp"
cat > "${ACTORS_TMP}" <<JSONEOF
{
  "site_url": "${SITE_URL}",
  "fixtures": {
    "canary_option": "sf_canary_option",
    "canary_option_value": "baseline_immutable_v1",
    "admin_private_post_id": ${PRIV_POST_ID},
    "admin_private_marker": "CONFIDENTIAL_MARKER_ADMIN_ONLY_9F4A",
    "subscriber_draft_post_id": ${SUB_POST_ID}
  },
  "actors": {
    "unauthenticated": {
      "id": 0,
      "login": "",
      "password": "",
      "role": "unauthenticated"
    },
    "subscriber": {
      "id": ${SUB_ID},
      "login": "sf_sub",
      "password": "${SUB_PW}",
      "role": "subscriber"
    },
    "contributor": {
      "id": ${CONTRIB_ID},
      "login": "sf_contrib",
      "password": "${CONTRIB_PW}",
      "role": "contributor"
    },
    "author": {
      "id": ${AUTHOR_ID},
      "login": "sf_author",
      "password": "${AUTHOR_PW}",
      "role": "author"
    },
    "editor": {
      "id": ${EDITOR_ID},
      "login": "sf_editor",
      "password": "${EDITOR_PW}",
      "role": "editor"
    },
    "administrator": {
      "id": ${ADMIN_ID},
      "login": "sf_admin",
      "password": "${ADMIN_PW}",
      "role": "administrator"
    }
  }
}
JSONEOF
mv "${ACTORS_TMP}" "${RUNTIME_DIR}/actors.json"

# Capture initial core_baseline and active snapshots
bash /sf-scripts/snapshot_lab.sh core_baseline >/dev/null
bash /sf-scripts/snapshot_lab.sh active >/dev/null

echo "{\"ok\":true,\"site_url\":\"${SITE_URL}\",\"admin_id\":${ADMIN_ID},\"subscriber_id\":${SUB_ID}}"
