# Swamp Fence Oracle & Lab Reference

## Valid `invariant_class` Values & Mandatory Explicit Assertions

Vacuous `"assertions": {}` on `unauthorized_state_mutation` or bookkeeping-only option diffs (`*_timestamp`, `*_log`, `*_history`, `_transient_*`, `cron`) are rejected by `oracle probe`, `oracle promote`, and `WordfenceEligibilityGate`.

| `invariant_class` | Benign Canary Payload | Required `assertions` JSON |
|---|---|---|
| `unauthorized_state_mutation` | `"sf_mutated_marker"` in target option/table/post/user | MUST specify at least one: `{"expected_mutated_options": ["..."]}`, `{"expected_custom_tables": ["wp_..."]}`, `{"expected_privilege_escalation": true}`, `{"expected_posts_mutated": true}`, or `{"expected_users_mutated": true}` |
| `csrf_state_mutation` | Same as above without valid nonce (critical/high actions ONLY, NEVER notice dismiss) | `{"expected_mutated_options": [...]}` or `{"expected_custom_tables": [...]}` + verified by telemetry `any_valid_nonce == false` |
| `authentication_bypass` | Auth cookie / user switch endpoint (`unauthenticated` or `subscriber`) | `{}` (oracle detects `set_auth_cookie`, `actor_switched`, privilege escalation, or rogue admin user) |
| `authorization_bypass` | Privileged read/action endpoint (no state change required) | `{"required_capability": "<cap the handler must require>"}` — fires on `capability_never_enforced:<cap>` (handler returned <400 without ever calling `current_user_can(<cap>)`) or `capability_denied_but_request_proceeded:<cap>` |
| `unauthorized_data_exposure` | Target private post ID (`4`) or private endpoint | `{"forbidden_data_markers": ["CONFIDENTIAL_MARKER_ADMIN_ONLY_9F4A"]}` |
| `sql_structure_anomaly` | `"1'SF_SQL_CANARY"` in tested parameter (+ optional `baseline_request` with `"1"`) | `{"canary_tokens": ["1'SF_SQL_CANARY"]}` |
| `arbitrary_file_operation` | Upload `.txt` ONLY (`sf_marker.txt` -> `SF_BENIGN_FILE_MARKER`) OR read `wp-content/sf-runtime/sf_lfi_canary.txt` | Upload: `{"expected_file_paths": [...]}` / Delete: checks `uploads_deleted` / Read: `{"file_read_markers": ["SF_LFI_CANARY_8E3D_TEST_FILE"]}` |
| `unescaped_output_reflection` | `"sf_canary_\"'><7f3a"` (+ `readback_request` for stored XSS) | `{"html_reflection_canary": "sf_canary_\"'><7f3a"}` |
| `open_redirect_or_ssrf` | `"http://sf-redirect-canary.invalid/hit"` or `"http://127.0.0.1:8088/?sf_ssrf_canary=1"` | `{"canary_urls": ["http://sf-redirect-canary.invalid/hit"]}` |

## Default Lab Fixtures (`127.0.0.1:8088`)

| Fixture | Default Value |
|---|---|
| `canary_option` | `"sf_canary_option"` (baseline `"baseline_immutable_v1"`) |
| `admin_private_post_id` | `4` (contains `"CONFIDENTIAL_MARKER_ADMIN_ONLY_9F4A"`) |
| `subscriber_draft_post_id` | `5` |
| `lfi_canary_path` | `"wp-content/sf-runtime/sf_lfi_canary.txt"` (`SF_LFI_CANARY_8E3D_TEST_FILE`) |
| Allowed `spec.actor` values | `"unauthenticated"`, `"subscriber"`, `"contributor"`, `"author"` (**NEVER `editor`, `administrator`, or custom `create_users`!**) |

## Full `VerificationSpec` Example (with Multi-Step `setup_requests` & `nonce_harvest`)

```json
{
  "hypothesis_id": "H-EXAMPLE-01",
  "plugin_slug": "target-plugin",
  "invariant_class": "unauthorized_state_mutation",
  "actor": "subscriber",
  "setup_requests": [
    {
      "actor": "administrator",
      "method": "POST",
      "path": "/wp-admin/admin-ajax.php",
      "form": {"action": "enable_plugin_feature"}
    }
  ],
  "nonce_harvest": {
    "page_path": "/wp-admin/profile.php",
    "extract_regex": "\"nonce\":\"([a-f0-9]+)\"",
    "inject_into": "form",
    "param_name": "security"
  },
  "probe_request": {
    "method": "POST",
    "path": "/wp-admin/admin-ajax.php",
    "query": {},
    "form": {"action": "target_action", "option_name": "sf_canary_option", "option_value": "sf_mutated_marker"},
    "json_body": null,
    "headers": {},
    "benign_upload_files": {}
  },
  "baseline_request": null,
  "readback_request": null,
  "counterfactual_control": {
    "actor": "unauthenticated",
    "request": {"method": "POST", "path": "/wp-admin/admin-ajax.php", "form": {"action": "target_action"}},
    "expect_blocked": true
  },
  "assertions": {"expected_mutated_options": ["sf_canary_option"]}
}
```
Note: `setup_requests` with `"actor": "administrator"` execute BEFORE the clean `before_state` snapshot (to enable optional plugin modes cleanly without tainting attacker diff). Steps with unprivileged actors execute AFTER `before_state` as multi-step exploit chains.
