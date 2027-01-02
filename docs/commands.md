# Command & Options Reference

This document is the **authoritative reference** for every GYB 2 command, flag, alias, environment variable, configuration file, and exit code.

### Argument Order Rules

- **Global options** (`--email`, `--service-account`, `--config-dir`, `--quiet`, etc.) may appear **before or after** any subcommand:
  ```bash
  gyb --email you@gmail.com backup
  gyb backup --email you@gmail.com   # equivalent
  ```
- **Subcommand options** (`--folder`, `--search`, `--cleanup`, `--report`, etc.) must appear **after** the subcommand.
- Pass `--help` (or `-h`) to `gyb` or any subcommand for inline help.

---

## Top-Level Version Flags

These flags run on `gyb` directly without a subcommand:

| Flag | Description |
| :--- | :--- |
| `--version` | Print GYB version, Python runtime, TLS stack, and a live HTTPS TLS check against Gmail, then exit |
| `--no-probe` | Skip the live network TLS check when used with `--version` |
| `--short-version` | Print only the bare GYB version string (for example `2.2026.1229.2140`) and exit |
| `--help`, `-h` | Show help message and exit |

---

## Global Options

Accepted before or after any subcommand:

| Flag | Type / Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `--email`, `-e` | `EMAIL` | `GYB_EMAIL` | Target Gmail user or Google Workspace Group email address |
| `--service-account`, `-s` | Flag | `false` | Authenticate via Application Default Credentials / service account (sets `--auth-mode adc`) |
| `--auth-mode` | `auto` \| `oauth` \| `adc` | `auto` | Choose automatic detection, browser OAuth (`oauth`), or service account (`adc`) |
| `--service-account-email` | `EMAIL` | `GYB_SERVICE_ACCOUNT_EMAIL` or `config.toml` | Service account email to impersonate for keyless Domain-Wide Delegation |
| `--use-admin` | `EMAIL` | — | Google Workspace super admin email to authenticate as (used by `restore-group` and `auth revoke`) |
| `--config-dir`, `--config-folder` | `DIR` | See [Config Directory](#config-directory-resolution-order) | Directory for `client_secrets.json`, `config.toml`, and `tokens/` |
| `--tls-min-version` | `TLSv1_2` \| `TLSv1_3` | `TLSv1_3` | Minimum TLS protocol version |
| `--tls-max-version` | `TLSv1_2` \| `TLSv1_3` | *(none)* | Maximum TLS protocol version |
| `--ca-file` | `FILE` | `SSL_CERT_FILE` or bundled CAs | Custom Certificate Authority PEM bundle |
| `--no-http2` | Flag | `false` | Disable parallel HTTP/2 and use sequential single-connection HTTP/1.1 |
| `--ipv4` | Flag | `false` | Connect exclusively over IPv4 (disables IPv6 resolution) |
| `--ipv6` | Flag | `false` | Connect exclusively over IPv6 (disables IPv4 resolution) |
| `--no-update-check` | Flag | `false` | Skip the startup release update check |
| `--headless` | Flag | `false` | Do not launch a browser during OAuth; print the sign-in URL and prompt for redirect URL or code |
| `--readonly-scope` | Flag | `false` | Restrict service-account Gmail access to `gmail.readonly` and block write/destructive commands |
| `--network-storage` | Flag | `false` | Use NAS/SMB/NFS/cloud-drive-safe SQLite locking (`DELETE` journal, 30s timeout) and retryable `.eml` I/O |
| `--gmail-quota-per-minute-per-user`, `--gmail-quota-per-minute` | `UNITS` \| `unlimited` | `6000` | Per-user Gmail API quota (`Units per minute per user` in GCP Console: `6000` default, `unlimited` for grandfathered pre-May-2026 projects, or custom integer `>=60`; see [Checking Your Project's Gmail API Quota](#checking-your-projects-gmail-api-quota)) |
| `--log-file` | `FILE` | — | Write diagnostic logs (with tokens, cookies, and secrets redacted) to `FILE` |
| `--debug` | Flag | `false` | Enable verbose debug logging and API request/response details |
| `--quiet` | Flag | `false` | Suppress progress output, update notices, and automatic HTML reports (unless `--report` is given) |

---

## Report Options

Shared by `backup`, `restore`, `restore-mbox`, `restore-group`, and `export-mbox`:

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--report PATH` | Auto-named file in current directory | Write HTML run report to this absolute or relative file path, or inside this directory path (overrides `--quiet` and `GYB_NO_REPORT`) |
| `--no-report` | `false` | Disable HTML run report generation (mutually exclusive with `--report`) |

---

## Backup & Restore

### `gyb backup`
Incrementally back up Gmail messages into `.eml` files and refresh stored labels.

| Option | Type / Range | Default | Description |
| :--- | :--- | :--- | :--- |
| `--folder`, `-f`, `--local-folder` | `DIR` | `GYB-GMail-Backup-<email>` | Local backup folder |
| `--search`, `-q` | `QUERY` | `-is:chat` | Gmail search query selecting messages to back up |
| `--spam-trash` | Flag | `false` | Include messages from Spam and Trash |
| `--fast-incremental` | Flag | `false` | Skip refreshing labels on already-backed-up messages |
| `--batch-size` | `1..1000` | `16` | Maximum concurrent transfers (`1` under `--no-http2`) |
| `--memory-limit` | `MB` (`>=0`) | `0` *(8 MiB cap)* | In-flight raw message memory cap in MiB |
| `--report`, `--no-report` | — | Enabled | See [Report Options](#report-options) |

### `gyb restore` & `gyb restore-mbox`
- `gyb restore`: Restore a GYB backup folder (`msg-db.sqlite` + `.eml` files) into Gmail.
- `gyb restore-mbox`: Recursively restore `.mbox`, `.mbx`, and `.eml` files (Google Takeout with 79-language `X-Gmail-Labels`, Google Vault XML/CSV metadata, GAM audit exports, or standard MBOX/EML).

Both commands share the same options:

| Option | Type / Range | Default | Description |
| :--- | :--- | :--- | :--- |
| `--folder`, `-f`, `--local-folder` | `PATH` | `GYB-GMail-Backup-<email>` | Source backup or MBOX/EML folder |
| `--label-restored` | `LABEL` *(repeatable)* | — | Apply an additional label to every restored message |
| `--label-prefix` | `PREFIX` | — | Prefix all restored labels with `<PREFIX>/` (mutually exclusive with `--strip-labels`) |
| `--strip-labels` | Flag | `false` | Do not restore original labels (mutually exclusive with `--label-prefix`) |
| `--vault` | Flag | `false` | Import as deleted so messages are hidden from Gmail and visible only in Google Vault |
| `--no-resume`, `--noresume` | Flag | `false` | Reset restore progress tracking and re-import all messages from scratch |
| `--trust-v1-resume` | Flag | `false` | Trust unverified GYB 1.x `-restored.sqlite` entries instead of re-verifying them |
| `--dedupe` | Flag | `false` | Check target mailbox by `Message-ID` before importing and skip messages already present |
| `--cleanup` | Flag | `false` | Repair malformed/missing `Message-ID`, `Date`, `From`, NUL bytes, and `>32 KB` headers in memory |
| `--cleanup-date` | `DATE` | Current local time | Fallback RFC 2822 `Date` header value for `--cleanup` |
| `--cleanup-from` | `ADDR` | `GYB Restore <gyb-restore@gyb-restore.local>` | Fallback `From` header value for `--cleanup` |
| `--extra-reserved-labels` | `LABEL` *(repeatable)* | — | Additional reserved label names to prefix with `_` |
| `--extra-system-labels` | `LABEL` *(repeatable)* | — | Additional Gmail system label names to pass through directly |
| `--batch-size` | `1..1000` | `12` | Maximum concurrent uploads (`1` under `--no-http2`) |
| `--memory-limit` | `MB` (`>=0`) | `0` *(32 MiB cap)* | In-flight restore memory cap in MiB |
| `--import-mode` | `auto` \| `json` \| `multipart` \| `resumable` | `auto` | Upload framing (`auto`: `<1 MiB` JSON, `1–8 MiB` multipart, `>=8 MiB` resumable) |
| `--upload-compression` | `auto` \| `on` \| `off` | `auto` | Request body gzip compression (`auto` adapts to size and link speed) |
| `--compress-uploads`, `-z` | Flag | `false` | Shorthand for `--upload-compression on` |
| `--no-compress-uploads` | Flag | `false` | Shorthand for `--upload-compression off` |
| `--read-only` | Flag | `false` | Open source folder strictly read-only (stores resume DB in config dir) |
| `--skip-hash-check` | Flag | `false` | Skip SHA-256 checksum verification of `.eml` files during restore |
| `--report`, `--no-report` | — | Enabled | See [Report Options](#report-options) |

### `gyb restore-group`
Restore a GYB backup folder or MBOX/EML folder into a Google Workspace Group archive (`--email GROUP_EMAIL` + `--use-admin SUPER_ADMIN_EMAIL`; 25 MB per-message Google limit).

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--folder`, `-f`, `--local-folder` | `PATH` | `GYB-GMail-Backup-<email>` | Source GYB backup or MBOX/EML folder |
| `--no-resume`, `--noresume` | Flag | `false` | Reset restore progress tracking and re-upload all messages |
| `--trust-v1-resume` | Flag | `false` | Trust unverified GYB 1.x `-restored.sqlite` entries instead of re-uploading them |
| `--cleanup` | Flag | `false` | Repair malformed/missing headers before uploading |
| `--cleanup-date` | `DATE` | Current local time | Fallback `Date` header for `--cleanup` |
| `--cleanup-from` | `ADDR` | `GYB Restore <gyb-restore@gyb-restore.local>` | Fallback `From` header for `--cleanup` |
| `--subject-prefix` | `PREFIX` | — | Prepend `PREFIX` to each uploaded message's `Subject` header in memory |
| `--read-only` | Flag | `false` | Open source folder strictly read-only (stores resume DB in config dir) |
| `--skip-hash-check` | Flag | `false` | Skip SHA-256 checksum verification of `.eml` files during restore |
| `--report`, `--no-report` | — | Enabled | See [Report Options](#report-options) |

---

## Mailbox Inspection & Purge

### `gyb count`
Count matching Gmail messages and print `<email>,<count>`.

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--search`, `-q` | `QUERY` | `-is:chat` | Gmail search query selecting messages to count |
| `--spam-trash` | Flag | `false` | Include Spam and Trash |

### `gyb estimate`
Estimate total size of matching messages not yet in `--folder` (always read-only; never creates or modifies `--folder`).

| Option | Type / Range | Default | Description |
| :--- | :--- | :--- | :--- |
| `--folder`, `-f`, `--local-folder` | `DIR` | `GYB-GMail-Backup-<email>` | Existing backup directory to inspect read-only |
| `--search`, `-q` | `QUERY` | `-is:chat` | Gmail search query selecting messages to estimate |
| `--spam-trash` | Flag | `false` | Include Spam and Trash |
| `--batch-size` | `1..1000` | `20` | Maximum concurrent metadata requests |
| `--read-only` | Flag | `true` | Accepted for symmetry (read-only is always enforced) |

### `gyb quota`
Display Google account storage quota and per-service breakdown (uses global options only).

### `gyb purge`
> **DANGEROUS:** Permanently deletes matching Gmail messages (always includes Spam and Trash) with no recovery from Gmail. Back up first and preview with `--dry-run`.

| Option | Type / Range | Default | Description |
| :--- | :--- | :--- | :--- |
| `--search`, `-q` | `QUERY` | `-is:chat` | Gmail search query selecting messages to delete |
| `--batch-size` | `1..1000` | `1000` | Message IDs per `batchDelete` API call |
| `--dry-run` | Flag | `false` | Count matching messages without deleting |
| `--yes`, `-y` | Flag | `false` | Skip interactive confirmation (required in non-interactive scripts) |

---

## Labels

### `gyb labels list` *(alias: `gyb print-labels`)*
List system labels followed by user labels.

| Option | Default | Description |
| :--- | :--- | :--- |
| `--json` | `false` | Output labels as a JSON array |

### `gyb labels create [LABELS...]` *(alias: `gyb create-label`)*
Create one or more user labels idempotently (including missing parent paths such as `a/b/c`).

| Argument / Option | Type | Description |
| :--- | :--- | :--- |
| `LABELS...` | Positional *(0 or more)* | Label names to create |
| `--label`, `--label-restored` | `LABEL` *(repeatable)* | Label name to create (alias for positional arguments) |

### `gyb labels purge` *(alias: `gyb purge-labels`)*
> **DANGEROUS:** Deletes matching user labels (messages are preserved; system labels are never deleted).

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--pattern`, `--search`, `-q` | `REGEX` | `.*` | Regular expression matched against user label names |
| `--dry-run` | Flag | `false` | Preview matching labels without deleting |
| `--yes`, `-y` | Flag | `false` | Skip interactive confirmation (required in non-interactive scripts) |

---

## Storage Maintenance

### `gyb reindex`
Reconcile `.eml` files on disk with `msg-db.sqlite`, backfill missing metadata, and index untracked `.eml` files.

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--folder`, `-f`, `--local-folder` | `DIR` | `GYB-GMail-Backup-<email>` *(if `--email` set)* | Local backup folder |
| `--verify-hashes` | Flag | `false` | Recompute SHA-256 hashes of `.eml` files and report mismatches (exits `7` on mismatch) |
| `--prune-missing` | Flag | `false` | Remove database rows whose `.eml` file no longer exists on disk |

### `gyb upgrade-db`
Inspect or explicitly upgrade a GYB 1.x `msg-db.sqlite` database to GYB 2 format.

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--folder`, `-f`, `--local-folder` | `DIR` | `GYB-GMail-Backup-<email>` *(if `--email` set)* | Local backup folder |
| `--dry-run` | Flag | `false` | Inspect schema and integrity without modifying disk |
| `--keep-backup` / `--no-keep-backup` | Flag | `--keep-backup` | Keep or remove the verified `msg-db.sqlite.v1.bak` snapshot after upgrading |

### `gyb export-mbox`
Offline read-only export from a GYB backup folder to Takeout-compatible `.mbox` *(not recommended unless MBOX format is strictly required)*.

| Option | Type / Range | Default | Description |
| :--- | :--- | :--- | :--- |
| `--folder`, `-f`, `--local-folder` | `DIR` | `GYB-GMail-Backup-<email>` *(if `--email` set)* | Source GYB backup directory (opened read-only) |
| `--output`, `-o` | `FILE` **[required]** | — | Output `.mbox` path (or base path when `--max-size-mb` splits files) |
| `--label` | `LABEL` *(repeatable)* | — | Export only messages matching any listed label |
| `--after` | `YYYY-MM-DD` | — | Export only messages dated on or after date (UTC) |
| `--before` | `YYYY-MM-DD` | — | Export only messages dated on or before date (UTC) |
| `--max-size-mb` | `MiB` (`>=0`) | `0` *(single file)* | Split output into numbered files (`out-001.mbox`, `out-002.mbox`, ...) |
| `--overwrite`, `--force` | Flag | `false` | Overwrite existing output `.mbox` file(s) |
| `--skip-hash-check` | Flag | `false` | Skip SHA-256 checksum verification of `.eml` files during export |
| `--report`, `--no-report` | — | Enabled | See [Report Options](#report-options) |

---

## Authentication & Project Setup

### `gyb auth login`
Run browser OAuth sign-in (or `--headless` paste-back) and save `<config-dir>/tokens/<email>.json` (`0600`).

| Option | Type / Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `--scopes` | `backup` \| `restore` \| `modify` \| `full` | `modify` | OAuth scope preset to request |
| `--groups` / `--no-groups` | Flag | `--no-groups` | Include Google Groups Migration scope (`apps.groups.migration`) |
| `--quota` / `--no-quota` | Flag | `--quota` | Include Drive AppData scope (`drive.appdata`) for `gyb quota` |
| `--force` | Flag | `false` | Re-authenticate even if a valid stored token exists |

### `gyb auth revoke` *(alias: `gyb revoke`)*
Revoke a stored user OAuth token and delete local token & legacy `.cfg` files (uses global options; not applicable with `--service-account`).

### `gyb auth check-service-account` *(alias: `gyb check-service-account`)*
Verify Google Workspace Domain-Wide Delegation for `--email EMAIL` across required scopes.

| Option | Default | Description |
| :--- | :--- | :--- |
| `--readonly` | `false` | Verify read-only DwD scopes (`gmail.readonly`, `drive.appdata`, `userinfo.email`) and confirm `https://mail.google.com/` is **not** authorized |

### `gyb auth status`
Display active config directory, GCP project ID, OAuth token state, ADC/service-account mode, and legacy file diagnostics (`--email` optional).

### `gyb project create` *(alias: `gyb create-project`)*
Create (or reuse) a Google Cloud project, enable required APIs, configure a keyless service account, auto-detect Gmail API quota via Cloud Quotas API, revoke the temporary `cloud-platform` access token, and save `config.toml` + `client_secrets.json`.

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--project-id` | `ID` | *(auto-generated)* | Reuse and configure an existing GCP project ID |
| `--force` | Flag | `false` | Overwrite an existing `client_secrets.json` |

### `gyb project delete` *(alias: `gyb delete-projects`)*
Delete matching GYB Google Cloud projects via Cloud Resource Manager (revoking the temporary `cloud-platform` access token upon completion).

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--filter`, `--search`, `-q` | `current` \| `gyb` \| `all` \| `<project-id>` | `current` | Which projects to delete (`gyb` matches `gyb-*`, including legacy `gyb-project-*`) |
| `--yes`, `-y` | Flag | `false` | Skip interactive confirmation |

### `gyb project get-quota` *(alias: `gyb get-quota`)*
Query Google's Cloud Quotas API (`cloudquotas.googleapis.com/v1`) for your project's Gmail API per-user quota (`Units per minute per user`) using an online-only `cloud-platform` access token (no refresh token created; access token is immediately revoked after the lookup) and save `gmail_quota_per_minute_per_user` to `config.toml`.

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- :--- |
| `--project-id` | `ID` | *(active project)* | GCP project ID to inspect (defaults to `config.toml` or `client_secrets.json`) |
| `--no-save` | Flag | `false` | Print detected quota values without updating `config.toml` |

---

## Diagnostics

### `gyb diagnose`
Run non-destructive environment, proxy, DNS (IPv4/IPv6), TLS/ALPN, certificate-issuer, and concurrent HTTP/2 multiplexing diagnostics. If any probe stalls past `--timeout`, captures live Python thread stacks and HTTP/2 connection-pool state automatically. When `--email` is supplied and credentials already exist, also runs a non-interactive read-only Gmail API stream check.

| Option | Type / Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `--output`, `-o` | `FILE` | — | Save the redacted diagnostic report text to `FILE` |
| `--streams`, `--batch-size` | `1..1000` | `16` | Number of concurrent HTTP/2 streams to test |
| `--timeout` | `SECONDS` (`>=0.5`) | `15.0` | Per-probe timeout in seconds before capturing a stall stack dump |

---

## Shell Tab Completion

The Windows `.exe` installer and `install-gyb.sh` (macOS & Linux) automatically configure shell tab completion for subcommands, flags, enum values, paths, and saved `--email` accounts. You can also manage or print completion scripts manually with `gyb completion`:

### `gyb completion install`
Automatically install static completion scripts and guarded profile hooks.

| Option | Type / Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `--shell` | `auto` \| `bash` \| `zsh` \| `fish` \| `powershell` \| `pwsh` | `auto` | Target shell(s) to configure |
| `--scope` | `user` \| `machine` | `user` | Current user profile (`user`) or system-wide Windows PowerShell profile (`machine`) |
| `--install-dir` | `DIR` | *(binary dir)* | Directory for `gyb-completion.ps1` when `--scope machine` is used |

### `gyb completion uninstall`
Remove GYB completion profile hooks and generated script files.

| Option | Type / Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `--scope` | `user` \| `machine` | `user` | Profile scope to clean up |

### `gyb completion {bash|zsh|fish|powershell}`
Print the standalone completion script to standard output (`gyb completion bash`, `gyb completion zsh`, `gyb completion fish`, or `gyb completion powershell`).

---

## Environment Variables

| Variable | Effect |
| :--- | :--- |
| `GYB_EMAIL` | Default value for `--email` (`-e`) |
| `GYB_SERVICE_ACCOUNT_EMAIL` | Default value for `--service-account-email` |
| `GYB_CONFIG_DIR` | Override config directory (overridden by `--config-dir`) |
| `GYB_GMAIL_QUOTA_PER_MINUTE_PER_USER` | Default value for `--gmail-quota-per-minute-per-user` (overrides `config.toml`; for example `unlimited` on grandfathered projects or a custom integer; legacy `GYB_GMAIL_QUOTA_PER_MINUTE` also accepted) |
| `GYB_NO_REPORT` | Set to `1` / `true` / `yes` / `on` to disable automatic HTML reports (overridden by `--report PATH`) |
| `GYB_NO_UPDATE_CHECK` | Set to `1` / `true` / `yes` / `on` to disable startup release checks |
| `GYB_STALL_TIMEOUT` | Seconds without stream completions before emitting a diagnostic thread/HTTP2 pool snapshot to `--debug` / `--log-file` (default `30`; `0` disables) |
| `GOOGLE_APPLICATION_CREDENTIALS` | Path to a Google Cloud ADC JSON file (keyless external account / WIF config or service account JSON key) |
| `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES` | Set to `1` when using executable-sourced Workload Identity Federation (`--executable-command`) |
| `SSL_CERT_FILE` | Default path for `--ca-file` custom CA certificate PEM bundle |
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY` | Standard proxy routing configuration |
| `MODERN_HTTPLIB2_ENABLE_HTTP2`, `HTTPLIB2_ENABLE_HTTP2` | Set to `0` / `false` / `no` / `off` to disable HTTP/2 (same as `--no-http2`) |
| `MODERN_HTTPLIB2_TLS_GROUPS` | Override TLS key-exchange groups (for example `X25519:P-256`) |
| `GOOGLE_API_CLIENT_CERTIFICATE`, `GOOGLE_API_CLIENT_PRIVATE_KEY` | Enable enterprise mutual TLS (mTLS) client certificate auth and route to `*.mtls.googleapis.com` |
| `XDG_CONFIG_HOME` | Base config directory on Linux/macOS (GYB uses `$XDG_CONFIG_HOME/gyb`, default `~/.config/gyb`) |
| `APPDATA` | Base config directory on Windows (GYB uses `%APPDATA%\gyb`) |
| `SSH_TTY`, `SSH_CONNECTION`, `SSH_CLIENT`, `DISPLAY`, `WAYLAND_DISPLAY` | Automatically enable headless OAuth mode on SSH sessions or Linux machines without a GUI display |

---

## Configuration & Control Files

### Config Directory Resolution Order

1. `--config-dir` / `--config-folder`
2. `GYB_CONFIG_DIR`
3. **Portable pre-built binary directory:** If running a compiled GYB binary and its directory already contains `client_secrets.json`, `config.toml`, `noupdatecheck.txt`, `nobrowser.txt`, `extra-args.txt`, or `*.cfg`, GYB uses that directory.
4. **OS-native default:** `~/.config/gyb` (macOS/Linux) or `%APPDATA%\gyb` (Windows).

### Files Inside the Config Directory

| File | Purpose |
| :--- | :--- |
| `config.toml` | Stores `[project]` (`project_id`, `service_account_email`, `service_account_client_id`, `gmail_quota_per_minute_per_user`), `[auth]` (`adc_readonly = true`), and `[progress]` (`metrics`, `mode`, `interval_seconds`) |
| `client_secrets.json` | OAuth Desktop Client credentials for browser sign-in |
| `tokens/<email>.json` | Saved user OAuth token (`0600` permissions; legacy `<email>.cfg` auto-imports here) |
| `nobrowser.txt` | Sentinel file that enables `--headless` OAuth mode automatically |
| `noupdatecheck.txt` | Sentinel file that disables startup update checks |
| `extra-args.txt` | Optional INI file with `[extra-args]` section whose case-sensitive key/value pairs are appended to Google API requests |
| `<api>-<version>.json` | Optional offline Google API discovery document fallback (for example `gmail-v1.json`) |

### Customizing Progress Output (`[progress]` in `config.toml`)

`gyb project create` and `gyb get-quota` write a commented `[progress]` section into `<config-dir>/config.toml` that you can edit anytime:

```toml
[progress]
# Metrics shown in progress lines (order preserved; [] hides stats).
# Available: rate_1s, rate_1m, rate_30m, rate_1h, rate_total, eta, eta_time
metrics = ["rate_1m", "rate_30m", "eta"]
# Line update mode: auto (\r on TTY, newline in cron/pipes), inline, or newline
mode = "auto"
# Minimum seconds between progress updates (0 = every message; e.g. 60 for cron logs)
interval_seconds = 0
```

- **`metrics`:** Any subset of `rate_1s` (`1.5/s`), `rate_1m` (`1m: 90/min`), `rate_30m` (`30m: 92/min`), `rate_1h` (`1h: 91/min`), `rate_total` (`avg: 95/min`), `eta` (`~3d 10h left`), and `eta_time` (`done ~Sun 14:30`). Set `metrics = []` to hide stats.
- **`mode`:** `auto` uses `\r` in interactive terminals and newlines when piped/cron; set `newline` to never emit `\r`, or `inline` to force `\r`.
- **`interval_seconds`:** Set e.g. `60` (with `mode = "newline"`) for clean periodic progress lines in cron logs; the final line is always flushed.

### Checking Your Project's Gmail API Quota

GYB paces Gmail API requests using Google's documented per-method quota weights (see the **[Gmail API Quota Reference](https://developers.google.com/workspace/gmail/api/reference/quota)**: `60` units for raw `messages.get`, `20` for minimal `messages.get`, `25` for `messages.import`, `50` for `messages.batchDelete`, and `5` for `messages.list`).

By default, GYB assumes **`Units per minute per user` = `6,000`** (Google's standard limit on Cloud projects created after May 2026). Projects created before May 2026 show **`Units per minute per user` = `Unlimited`** — note that these legacy projects are **not** actually unlimited; Google displays `Unlimited` on that row only to exempt them from the newer `6,000`/minute cap while still enforcing the legacy `15,000` units/minute limit (`5` units per `messages.get`):

1. **Automatic (recommended):** Run `gyb get-quota --email <gcp-admin-email>` (or `gyb project get-quota`). GYB authenticates once online with `cloud-platform` scope, reads your project's exact Gmail API quota from Google's Cloud Quotas API, immediately revokes the temporary access token, and saves `gmail_quota_per_minute_per_user` to `<config-dir>/config.toml`. *(This also runs automatically during `gyb project create`.)*
2. **Manual check in Google Cloud Console:**
   - Open **[Google Cloud Console — Gmail API Quotas](https://console.cloud.google.com/apis/api/gmail.googleapis.com/quotas)** and select your GYB Cloud project at the top.
   - Check the **Value** column on the **`Units per minute per user`** row *(ignore the `Previous quota` rows, which display `15,000` even on brand-new projects)*.
3. Configure GYB to match (in priority order: CLI flag → environment variable → `config.toml` → `6000` default):
   - **If `Units per minute per user` is `6,000`:** No configuration needed (GYB's default).
   - **If `Units per minute per user` is `Unlimited` (grandfathered project, capped at `15,000` legacy units/min):** Persist `"unlimited"` in `<config-dir>/config.toml`:
     ```toml
     [project]
     project_id = "gyb-abcd"
     gmail_quota_per_minute_per_user = "unlimited"
     ```
     *(Or set `GYB_GMAIL_QUOTA_PER_MINUTE_PER_USER=unlimited` or pass `--gmail-quota-per-minute-per-user unlimited`.)*
   - **If `Units per minute per user` is another number** *(custom Google quota increase or deliberate self-throttling)*: Set that integer (`>= 60`), for example `gmail_quota_per_minute_per_user = 20000` or `gmail_quota_per_minute_per_user = 3000`.
4. Run `gyb auth status` to verify the active `Gmail Per-User Quota` setting.

---

## Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success |
| `1` | General error or unhandled Google API error |
| `2` | CLI argument or syntax error (unknown option, invalid range, missing required option) |
| `3` | Configuration error, legacy 1.x CLI syntax, missing folder, or failed `check-service-account` DwD verification |
| `4` | Network/TLS transport error, unsupported/corrupt backup database schema, or `Ctrl-C` interruption |
| `5` | Account mismatch (backup folder belongs to a different email), existing `client_secrets.json` guard, or invalid revoke mode |
| `7` | Partial failure (one or more messages failed/skipped permanently, or SHA-256 checksum mismatches were detected during `restore`, `export-mbox`, or `reindex --verify-hashes`) |
| `8` | Local storage, database lock contention, SQLite, or filesystem error |
| `9` | Authentication error (missing ADC, read-only vs. read/write DwD scope conflict, or unauthorized OAuth token) |
| `14` | Missing or unreadable `client_secrets.json` |
| `18` | OAuth or ADC token refresh failure |
