# Command & Options Reference

Global options (`-e/--email`, `-s/--service-account`, `--config-dir`, `--quiet`, etc.) can be placed **before or after** any subcommand:

```bash
gyb -e you@gmail.com backup
gyb backup -e you@gmail.com   # equivalent
```

Subcommand-specific options (`-f/--folder`, `-q/--search`, `--cleanup`, `--report`, etc.) must appear **after** the subcommand. Run `gyb <command> --help` for inline help on any command.

---

## Backup & Restore

| Command | Description | Key Options |
| :--- | :--- | :--- |
| `gyb backup` | Incrementally back up Gmail messages and refresh labels | `-f/--folder` (`--local-folder`), `-q/--search` *(default: `-is:chat`)*, `--spam-trash`, `--fast-incremental`, `--max-streams` (`--batch-size`) `1..1000` *(default: `16`)*, `--memory-limit MB`, `--report PATH`, `--no-report` |
| `gyb restore` | Restore a GYB backup folder into Gmail | `-f/--folder`, `--label-restored LABEL` *(repeatable)*, `--label-prefix PREFIX`, `--strip-labels`, `--vault`, `--no-resume` (`--noresume`), `--dedupe`, `--cleanup`, `--cleanup-date YYYY-MM-DD`, `--cleanup-from ADDR`, `--extra-reserved-labels LABEL` *(repeatable)*, `--extra-system-labels LABEL` *(repeatable)*, `--max-streams` (`--batch-size`) `1..1000` *(default: `8`)*, `--memory-limit MB`, `--import-mode auto\|json\|multipart\|resumable` *(default: `auto`)*, `--upload-compression auto\|on\|off` (`-z/--compress-uploads`, `--no-compress-uploads`), `--read-only`, `--report PATH`, `--no-report` |
| `gyb restore-mbox` | Restore `.mbox`, `.mbx`, and `.eml` files (Google Takeout, Google Vault, GAM audit exports, or standard MBOX/EML) | Same options as `gyb restore` |
| `gyb restore-group` | Restore a GYB backup or MBOX/EML folder into a Google Workspace Group archive | `-e GROUP_EMAIL`, `--use-admin ADMIN_EMAIL`, `-f/--folder`, `--no-resume`, `--cleanup`, `--cleanup-date`, `--cleanup-from`, `--subject-prefix PREFIX`, `--read-only`, `--report PATH`, `--no-report` |

---

## Mailbox Inspection & Purge

| Command | Description | Key Options |
| :--- | :--- | :--- |
| `gyb count` | Count matching messages and print `<email>,<count>` *(turn off Conversation View in Gmail and search `-is:chat` to compare)* | `-q/--search` *(default: `-is:chat`)*, `--spam-trash` |
| `gyb estimate` | Estimate total size of matching messages not yet in `--folder` *(strictly read-only; never creates or modifies `--folder`)* | `-f/--folder`, `-q/--search`, `--spam-trash`, `--max-streams` (`--batch-size`) `1..1000` *(default: `20`)*, `--read-only` |
| `gyb quota` | Display Google account storage quota and per-service breakdown | *(global options only)* |
| `gyb purge` | **DANGEROUS:** Permanently deletes matching messages (including Spam and Trash) with no recovery from Gmail. Always back up first and preview with `--dry-run`. | `-q/--search` *(default: `-is:chat`)*, `--batch-size 1..1000` *(default: `1000`)*, `--dry-run`, `-y/--yes` *(required in non-interactive scripts)* |

---

## Labels

| Command | Legacy Alias | Description | Key Options |
| :--- | :--- | :--- | :--- |
| `gyb labels list` | `gyb print-labels` | List system labels followed by user labels | `--json` |
| `gyb labels create LABELS...` | `gyb create-label` | Create one or more user labels (automatically creates missing parent labels like `a/b/c`) | Positional `LABELS...`, `--label` / `--label-restored` *(repeatable)* |
| `gyb labels purge` | `gyb purge-labels` | **DANGEROUS:** Deletes user labels matching a regular expression (messages are kept, system labels are never deleted) | `--pattern` / `-q` / `--search` *(default: `.*`)*, `--dry-run`, `-y/--yes` |

---

## Storage Maintenance

| Command | Description | Key Options |
| :--- | :--- | :--- |
| `gyb reindex` | Reconcile `.eml` files on disk with `msg-db.sqlite`, backfill missing metadata, and index untracked `.eml` files | `-f/--folder`, `--verify-hashes`, `--prune-missing` |
| `gyb upgrade-db` | Inspect or upgrade a GYB 1.x `msg-db.sqlite` database to v2.0 format | `-f/--folder`, `--dry-run`, `--keep-backup / --no-keep-backup` *(default: `--keep-backup`)* |
| `gyb export-mbox` | Offline read-only export from a GYB backup folder to `.mbox` *(not recommended unless MBOX format is required)* | `-f/--folder`, `-o/--output PATH`, `--label LABEL` *(repeatable)*, `--after YYYY-MM-DD`, `--before YYYY-MM-DD`, `--max-size-mb N`, `--overwrite` (`--force`), `--report PATH`, `--no-report` |

---

## Authentication & Project Setup

| Command | Legacy Alias | Description | Key Options |
| :--- | :--- | :--- | :--- |
| `gyb auth login` | — | Sign in with browser OAuth (or `--headless` paste-back) and save token (`0600`) | `--headless`, `--scopes [backup\|restore\|modify\|full]` *(default: `modify`)*, `--groups / --no-groups`, `--quota / --no-quota`, `--force` |
| `gyb auth revoke` | `gyb revoke` | Revoke stored OAuth token and delete local token files *(does not apply to `--service-account`)* | *(global options only)* |
| `gyb auth check-service-account` | `gyb check-service-account` | Verify Google Workspace Domain-Wide Delegation across required scopes | `--service-account-email`, `--readonly` |
| `gyb auth status` | — | Show active config directory, GCP project ID, login token status, service account mode, and legacy file hints | `-e/--email` *(optional)* |
| `gyb project create` | `gyb create-project` | Create (or reuse via `--project-id`) a Google Cloud project, enable APIs, create a keyless service account, and save `config.toml` + `client_secrets.json` | `--project-id`, `--force`, `--headless` |
| `gyb project delete` | `gyb delete-projects` | Delete matching GYB Google Cloud projects | `--filter` / `-q` / `--search` (`current`, `gyb`, `all`, or project ID), `-y/--yes`, `--headless` |

---

## Global Options & Environment Variables

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `-e`, `--email` | `GYB_EMAIL` | — | Target Gmail user or Workspace Group email address |
| `-s`, `--service-account` | — | `false` | Use service account / Application Default Credentials (`--auth-mode adc`) |
| `--auth-mode` | — | `auto` | `auto`, `oauth` (browser sign-in), or `adc` (service account) |
| `--service-account-email` | `GYB_SERVICE_ACCOUNT_EMAIL` | *(auto-detected or `config.toml`)* | Service account email to impersonate for Domain-Wide Delegation |
| `--use-admin` | — | — | Google Workspace super admin email (used with `restore-group`) |
| `--config-dir`, `--config-folder` | `GYB_CONFIG_DIR` | OS-native dir | Directory for `client_secrets.json`, `config.toml`, and `tokens/` |
| `--tls-min-version` | — | `TLSv1_3` | Minimum TLS version (`TLSv1_2` or `TLSv1_3`) |
| `--tls-max-version` | — | *(none)* | Maximum TLS version (`TLSv1_2` or `TLSv1_3`) |
| `--ca-file` | `SSL_CERT_FILE` | Bundled CAs | Custom Certificate Authority PEM bundle |
| `--no-http2` | `MODERN_HTTPLIB2_ENABLE_HTTP2=0` | HTTP/2 on | Disable parallel HTTP/2 and use sequential HTTP/1.1 |
| `--no-update-check` | `GYB_NO_UPDATE_CHECK=1` | Enabled | Skip the startup release update check |
| `--headless` | — | `false` | Don't launch a browser during OAuth; print URL and prompt for code/redirect URL |
| `--readonly-scope` | — | `false` | Restrict service account auth to `gmail.readonly` and block write commands (also `[auth].adc_readonly = true` in `config.toml`) |
| `--network-storage` | — | `false` | Enable NAS/SMB/NFS/cloud-folder-safe database locking and file I/O retries |
| `--log-file PATH` | — | — | Write diagnostic logs (with secrets and tokens automatically redacted) to `PATH` |
| `--debug` | — | `false` | Verbose debugging and API request details |
| `--quiet` | — | `false` | Suppress progress output, update notices, and automatic HTML reports (unless `--report PATH` is given) |
| `--version` | — | — | Show GYB version, Python/TLS stack, and live Gmail TLS check (add `--no-probe` to skip network check) |
| `--short-version` | — | — | Print bare version number (e.g. `2.2026.1229.2118`) |

---

## Configuration Files & Advanced Controls

All optional files live in your GYB config directory (see [Installation & Setup](installation.md#5-where-gyb-stores-configuration)):

- **`config.toml`** — Stores `[project]` defaults (`project_id`, `service_account_email`, `service_account_client_id`) and `[auth]` settings (`adc_readonly = true`).
- **`nobrowser.txt`** — Empty sentinel file that forces `--headless` OAuth mode automatically.
- **`noupdatecheck.txt`** — Empty sentinel file that disables startup update checks.
- **`extra-args.txt`** — Optional INI file with an `[extra-args]` section to append extra query parameters to Google API requests.
- **`<api>-<version>.json`** — Optional local copy of a Google API discovery document (e.g. `gmail-v1.json`) for offline/restricted environments.
- **HTML reports** — Controlled by `--report PATH`, `--no-report`, `GYB_NO_REPORT=1`, or `--quiet`.
- **Proxies** — Standard `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, and `NO_PROXY` environment variables.
- **Enterprise mTLS** — Set `GOOGLE_API_CLIENT_CERTIFICATE` and `GOOGLE_API_CLIENT_PRIVATE_KEY` to use mutual TLS endpoints (`*.mtls.googleapis.com`).

---

## Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Success |
| `1` | General or Google API error |
| `2` | Invalid command syntax or unknown option |
| `3` | Configuration error, legacy 1.x CLI syntax, missing folder, or failed `check-service-account` check |
| `4` | Network/TLS transport error, corrupt/unsupported database schema, or `Ctrl-C` cancellation |
| `5` | Account mismatch (backup belongs to a different email) or existing `client_secrets.json` guard |
| `6` | Legacy `oauth2service.json` found without Application Default Credentials configured |
| `7` | Partial failure (one or more messages failed permanently, or `reindex --verify-hashes` found mismatches) |
| `8` | Local filesystem or database storage error |
| `9` | Authentication error (missing credentials, read/write scope conflict, or unauthorized token) |
| `14` | Missing `client_secrets.json` |
| `18` | Token refresh failure |
