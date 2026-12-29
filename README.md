# Got Your Back (GYB) 2.0

**Got Your Back (GYB)** is a command-line tool for backing up, restoring, inspecting, and migrating Gmail mailboxes and Google Workspace Groups over HTTPS using the Gmail, Groups Migration, and Drive APIs.

> **Upgrading from GYB 1.9x?** See [MIGRATING.md](MIGRATING.md) for the side-by-side command table, automatic non-destructive SQLite v1.9x → v2.0 upgrade guide, and `oauth2service.json` → keyless ADC migration instructions.

---

## Highlights in GYB 2.0

- **Modern Subcommand CLI (`click`):** Intuitive subcommands (`gyb backup`, `gyb restore`, `gyb labels list`, `gyb auth login`, `gyb project create`) with legacy top-level aliases (`print-labels`, `create-label`, `purge-labels`, `revoke`, `check-service-account`, `create-project`, `delete-projects`) and global flags accepted before or after any subcommand.
- **Keyless Service Accounts & Modern OAuth 2.0:**
  - **Workspace Admins:** Native Google **Application Default Credentials (ADC)** + keyless IAM `signJwt` Domain-Wide Delegation (works with `gcloud` service-account impersonation, GitHub Actions OIDC Workload Identity Federation, GCE/Cloud Run metadata, or `GOOGLE_APPLICATION_CREDENTIALS`). Static JSON keys are never created by `gyb project create`.
  - **3-Legged OAuth (3LO):** Mandatory S256 PKCE, `127.0.0.1` loopback callback with `--headless` paste-back fallback, direct Google OAuth URLs, least-privilege scopes per command, and automatic non-destructive import of legacy `<email>.cfg` files.
- **BoringSSL & HTTP/2 Transport (`modern-httplib2`):** Multiplexed HTTP/2 with automatic HTTP/1.1 fallback, TLS 1.3 default minimum, bundled Google + Let's Encrypt `cacerts.pem`, enterprise mTLS, and standalone release binaries built on `jay0lee/python-boringssl-latest` with zero external OpenSSL shared libraries.
- **Adaptive Rate Limiting & HTTP/2 Multistreaming:** Zero-thread monotonic AIMD rate limiter with equal-jitter backoff and burst-coalesced throttle recovery over concurrent HTTP/2 streams (with automatic sequential HTTP/1.1 fallback under `--no-http2`), so throttled or transient `429`/`5xx` requests are retried individually and never silently dropped.
- **Reliable WAL SQLite Storage (v200):** Atomic `.eml` writes in `YYYY/MM/DD/<id>.eml`, strict v200 SQLite schema with SHA-256 integrity hashing (`gyb reindex --verify-hashes`), automatic `.v1.bak` snapshotting on 1.9x upgrades, and `--read-only` support for immutable media.

---

## Installation

### Pre-Built Standalone Binaries (Recommended)

Download the latest archive or installer for your platform from the [GitHub Releases](https://github.com/GAM-team/got-your-back/releases) page:

- **Linux:** `gyb-<version>-linux-{x86_64,aarch64}-glibc*.tar.xz` (or `-legacy.tar.xz` staticx build for older glibc systems)
- **macOS (Apple Silicon, macOS 15 Sequoia or newer):** `gyb-<version>-macos-aarch64.tar.xz` (signed & Apple notarized; use Python source on older macOS releases)
- **Windows:** `gyb-<version>-windows-{x86_64,arm64}.exe` (signed Inno Setup installer) or `.zip`

Or run the Linux / macOS installer script:

```bash
bash <(curl -s -S -L https://raw.githubusercontent.com/GAM-team/got-your-back/main/install-gyb.sh)
# Upgrade an existing binary installation without re-running setup:
bash <(curl -s -S -L https://raw.githubusercontent.com/GAM-team/got-your-back/main/install-gyb.sh) -l
```

Verify your installation and TLS stack:

```bash
gyb --version
```

### Installing from Source with `uv` (Python 3.11–3.14)

GYB 2.0 requires **Python 3.11+** and uses [`uv`](https://docs.astral.sh/uv/) with a locked dependency tree and a 14-day dependency soak policy (`uv.lock`).

```bash
git clone https://github.com/GAM-team/got-your-back.git
cd got-your-back

# Run directly in the locked project environment
uv sync --locked
uv run gyb --version

# Or install globally as a uv tool
uv tool install .
gyb --version
```

---

## Quickstart

### Option 1: Personal Gmail or Single User (3-Legged OAuth with S256 PKCE)

1. **Create a Google Cloud project and OAuth client** (one-time setup):
   ```bash
   gyb project create -e you@gmail.com
   ```
   This enables the required APIs (`gmail`, `groupsmigration`, `drive`, `iap`, `vault`, `iamcredentials`) and guides you through saving `client_secrets.json` in your GYB config directory.

2. **Authenticate your mailbox** (or let your first command prompt automatically):
   ```bash
   gyb auth login -e you@gmail.com
   # On a headless/SSH machine:
   gyb auth login -e you@gmail.com --headless
   ```

3. **Back up your mailbox** (defaults to `./GYB-GMail-Backup-you@gmail.com`):
   ```bash
   gyb backup -e you@gmail.com
   ```

4. **Restore into the same or another mailbox:**
   ```bash
   gyb restore -e you@gmail.com -f ./GYB-GMail-Backup-you@gmail.com
   ```

### Option 2: Google Workspace Admin (Keyless ADC / Service Account Impersonation / WIF)

GYB 2.0 supports Domain-Wide Delegation without downloading static service account JSON private keys. For local workstation impersonation, install the [Google Cloud CLI (`gcloud`)](https://cloud.google.com/sdk/docs/install).

1. **Bootstrap a GCP project with a keyless service account:**
   ```bash
   gyb project create -e admin@yourdomain.com
   ```
   GYB creates the service account, grants your admin account `roles/iam.serviceAccountTokenCreator` (no JSON key file created), and saves `project_id`, `service_account_email`, and `service_account_client_id` to `config.toml`.

2. **Configure Application Default Credentials (choose one):**
   - **Local workstation (recommended — keyless impersonation):**
     ```bash
     gcloud auth application-default login \
       --impersonate-service-account=gyb-sa@<your-project-id>.iam.gserviceaccount.com
     ```
   - **GitHub Actions / CI (keyless OIDC Workload Identity Federation):**
     Use `google-github-actions/auth@v3` with `workload_identity_provider`, `service_account`, `create_credentials_file: true`, and `export_environment_variables: true`.
   - **GCE / Cloud Run / GKE:** Attach the service account directly to the workload; GYB auto-detects `.service_account_email` from metadata credentials.
   - **User ADC without `--impersonate-service-account`:** Run `gcloud auth application-default login` and pass `--service-account-email <sa@...>` (or set `GYB_SERVICE_ACCOUNT_EMAIL` / `[project].service_account_email` in `config.toml`).
   - **Existing service account JSON key file:** Set `GOOGLE_APPLICATION_CREDENTIALS=/path/to/key.json`.

3. **Authorize and verify Domain-Wide Delegation:**
   ```bash
   gyb check-service-account -e user@yourdomain.com -s
   ```
   If any scope is not yet authorized, GYB prints a pre-populated Google Workspace Admin Console URL (`admin.google.com/ac/owl/domainwidedelegation?...`) with the Client ID and required scopes filled in. After clicking **Authorize** in the Admin Console, re-run `gyb check-service-account` until it reports `All scopes passed!`.

4. **Run backup, restore, or group migration commands with `-s` (`--service-account`):**
   ```bash
   gyb backup -e user@yourdomain.com -s
   gyb restore -e target@yourdomain.com -s -f ./GYB-GMail-Backup-user@yourdomain.com
   gyb restore-group -e team@yourdomain.com --use-admin admin@yourdomain.com -s -f ./GYB-GMail-Backup-user@yourdomain.com
   ```

---

## Command Reference

Global options can be placed **before or after** any subcommand (e.g., `gyb -e u@d -s backup` and `gyb backup -e u@d -s` are equivalent).

### Backup & Restore

| Command | Description | Key Options |
| :--- | :--- | :--- |
| `gyb backup` | Incrementally back up Gmail messages and refresh labels | `-f/--folder` (`--local-folder`), `-q/--search` *(default: `-is:chat`)*, `--spam-trash`, `--fast-incremental`, `--max-streams` (`--batch-size`) `1..1000` *(default: `16`)*, `--memory-limit MB`, `--report PATH`, `--no-report` |
| `gyb restore` | Restore a GYB SQLite + `.eml` backup into Gmail | `-f/--folder`, `--label-restored LABEL` *(repeatable)*, `--label-prefix PREFIX`, `--strip-labels`, `--vault`, `--no-resume` (`--noresume`), `--dedupe`, `--cleanup` *(repairs Date/From/Message-ID, NUL bytes, and `>32 KB` headers)*, `--cleanup-date`, `--cleanup-from`, `--extra-reserved-labels` *(repeatable)*, `--extra-system-labels` *(repeatable)*, `--max-streams` (`--batch-size`) `1..1000` *(default: `8`)*, `--memory-limit MB`, `--import-mode auto\|json\|multipart\|resumable` *(default: `auto`)*, `--upload-compression auto\|on\|off` (`-z/--compress-uploads`, `--no-compress-uploads`), `--read-only`, `--report PATH`, `--no-report` |
| `gyb restore-mbox` | Restore `.mbox`, `.mbx`, or `.eml` files (Google Takeout with 79-language `X-Gmail-Labels`, Google Vault XML/CSV metadata + `^DELETED`/`^OPENED`, or standard mbox) | Same options as `gyb restore` |
| `gyb restore-group` | Restore a GYB SQLite backup or mbox/eml folder into a Google Workspace Group archive | `-e GROUP_EMAIL`, `--use-admin ADMIN_EMAIL`, `-f/--folder`, `--no-resume`, `--cleanup`, `--cleanup-date`, `--cleanup-from`, `--subject-prefix PREFIX`, `--read-only`, `--report PATH`, `--no-report` |

### Mailbox Inspection & Purge

| Command | Description | Key Options |
| :--- | :--- | :--- |
| `gyb count` | Count matching messages and print `<email>,<count>` | `-q/--search` *(default: `-is:chat`)*, `--spam-trash` |
| `gyb estimate` | Estimate byte size of matching messages not yet in `--folder` (strictly read-only; never creates or mutates `--folder`) | `-f/--folder`, `-q/--search`, `--spam-trash`, `--max-streams` (`--batch-size`) `1..1000` *(default: `20`)*, `--read-only` |
| `gyb quota` | Show Google account storage quota and per-service breakdown | *(global options only)* |
| `gyb purge` | Permanently delete matching messages via `messages.batchDelete` (always includes Spam & Trash) | `-q/--search` *(default: `-is:chat`)*, `--batch-size 1..1000` *(default: `1000`)*, `--dry-run`, `-y/--yes` *(required when non-interactive)* |

### Labels

| Command | Top-Level Alias | Description | Key Options |
| :--- | :--- | :--- | :--- |
| `gyb labels list` | `gyb print-labels` | List system labels (sorted) followed by user labels (sorted) | `--json` |
| `gyb labels create LABELS...` | `gyb create-label` | Create one or more user labels idempotently (including missing parent paths like `a/b/c`) | Positional `LABELS...`, `--label` / `--label-restored` *(repeatable)* |
| `gyb labels purge` | `gyb purge-labels` | Delete user labels matching a regex (system labels are never deleted) | `--pattern` / `-q` / `--search` *(default: `.*`)*, `--dry-run`, `-y/--yes` |

### Storage Maintenance

| Command | Description | Key Options |
| :--- | :--- | :--- |
| `gyb reindex` | Reconcile `.eml` files on disk with `msg-db.sqlite`, backfill missing metadata (`rfc822_msgid`, `size_bytes`, `sha256`, `gmail_id`), and index untracked `.eml` files | `-f/--folder`, `--verify-hashes`, `--prune-missing` |
| `gyb upgrade-db` | Explicitly inspect or upgrade a GYB 1.9x `msg-db.sqlite` (v3–v6) to v200 | `-f/--folder`, `--dry-run`, `--keep-backup / --no-keep-backup` *(default: `--keep-backup`)* |
| `gyb export-mbox` | Offline read-only export from a GYB backup to Takeout-compatible `.mbox` *(not recommended unless MBOX format is strictly required)* | `-f/--folder`, `-o/--output PATH`, `--label LABEL` *(repeatable)*, `--after YYYY-MM-DD`, `--before YYYY-MM-DD`, `--max-size-mb N`, `--overwrite` (`--force`), `--report PATH`, `--no-report` |

### Authentication & GCP Project Setup

| Command | Top-Level Alias | Description | Key Options |
| :--- | :--- | :--- | :--- |
| `gyb auth login` | — | Run 3LO S256 PKCE OAuth login and save token JSON (`0600`) | `--headless`, `--scopes [backup\|restore\|modify\|full]` *(default: `modify`)*, `--groups / --no-groups`, `--quota / --no-quota`, `--force` |
| `gyb auth revoke` | `gyb revoke` | Revoke stored 3LO OAuth token and remove local token & legacy `.cfg` files | *(global options only)* |
| `gyb auth check-service-account` | `gyb check-service-account` | Verify Workspace Domain-Wide Delegation for `--email` across all required scopes | `--service-account-email`, `--readonly` |
| `gyb auth status` | — | Display active config dir, 3LO token state, ADC mode, and legacy file migration diagnostics | `-e/--email` *(optional)* |
| `gyb project create` | `gyb create-project` | Create (or reuse via `--project-id`) a GCP project, enable required APIs, configure a keyless service account, and save `config.toml` + `client_secrets.json` | `--project-id`, `--force`, `--headless` |
| `gyb project delete` | `gyb delete-projects` | Delete matching GYB GCP projects via Cloud Resource Manager | `--filter` / `-q` / `--search` (`current`, `gyb`, `all`, or project ID), `-y/--yes`, `--headless` |

---

## Global Options, Environment Variables & Hidden Controls

### Global CLI Flags

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `-e`, `--email` | `GYB_EMAIL` | — | Gmail user or Workspace Group email address |
| `-s`, `--service-account` | — | `false` | Use ADC / service account auth (shorthand for `--auth-mode adc`) |
| `--auth-mode` | — | `auto` | `auto`, `oauth` (3LO), or `adc` (service account) |
| `--service-account-email` | `GYB_SERVICE_ACCOUNT_EMAIL` | *(auto-detected or `config.toml`)* | Service account email for keyless IAM `signJwt` DwD |
| `--use-admin` | — | — | Workspace admin email to authenticate as (used by `restore-group`) |
| `--config-dir`, `--config-folder` | `GYB_CONFIG_DIR` | OS-native dir | Directory for config, `client_secrets.json`, `config.toml`, and `tokens/` |
| `--tls-min-version` | — | `TLSv1_3` | Minimum TLS version (`TLSv1_2` or `TLSv1_3`) |
| `--tls-max-version` | — | *(none)* | Maximum TLS version (`TLSv1_2` or `TLSv1_3`) |
| `--ca-file` | `SSL_CERT_FILE` | Bundled `cacerts.pem` | Custom CA certificate bundle PEM file |
| `--no-http2` | `MODERN_HTTPLIB2_ENABLE_HTTP2=0` | HTTP/2 enabled | Disable HTTP/2 multistreaming and fall back to sequential single-connection HTTP/1.1 |
| `--no-update-check` | `GYB_NO_UPDATE_CHECK=1` | Enabled | Skip the non-blocking 2-second release check |
| `--headless` | — | `false` | Disable browser launch during OAuth, print the full URL, and prompt for redirect URL or code |
| `--readonly-scope` | — | `false` | Restrict ADC/service account Gmail scope to `gmail.readonly` (also configurable via `[auth].adc_readonly = true` in `config.toml`; refuses write/destructive commands) |
| `--network-storage` | — | `false` | Use NAS/SMB/NFS/cloud-safe SQLite journaling (`DELETE`, 30s timeout) and retryable `.eml` I/O |
| `--log-file` | — | — | Write structured diagnostic logs (with tokens/secrets redacted) to a file |
| `--debug` | — | `false` | Enable verbose debug output and API pretty-printing |
| `--quiet` | — | `false` | Suppress progress output, update check notices, and automatic HTML report files (unless `--report PATH` is explicitly passed) |
| `--version` | — | — | Print GYB, Python, `modern-httplib2`, TLS backend, and live Gmail TLS probe (add `--no-probe` to skip network probe) |
| `--short-version` | — | — | Print the bare version string (e.g., `2.2026.1229.1930`) |

### Config Directory & Hidden Control Files

Default config directory resolution order:
1. `--config-dir` / `--config-folder`
2. `GYB_CONFIG_DIR`
3. **Portable frozen binary fallback:** If running a compiled binary and the executable directory contains `client_secrets.json`, `config.toml`, `noupdatecheck.txt`, `oauth2service.json`, `nobrowser.txt`, `extra-args.txt`, or `*.cfg`, GYB uses that directory.
4. **OS-native default:**
   - Linux / macOS: `$XDG_CONFIG_HOME/gyb` or `~/.config/gyb`
   - Windows: `%APPDATA%\gyb`

Supported files and environment controls:
- **`config.toml`:** Persists `[project]` defaults (`project_id`, `service_account_email`, `service_account_client_id`) and `[auth]` defaults (`adc_readonly = true`).
- **HTML Run Reports (`--report PATH`, `--no-report`, `GYB_NO_REPORT=1`):** `backup`, `restore`, `restore-mbox`, `restore-group`, and `export-mbox` write a self-contained HTML5 summary report by default and print its full resolved path. Pass `--report PATH` (an absolute or relative file path, or a directory path) to choose where it is saved, or disable reports with `--no-report`, `GYB_NO_REPORT=1`, or `--quiet` (when `--report` is omitted).
- **`extra-args.txt`:** Optional INI file with an `[extra-args]` section whose case-sensitive key/value pairs are appended to Google API requests.
- **`<api>-<version>.json`:** Offline Google API discovery document fallback (e.g., `gmail-v1.json`) in the config directory.
- **`nobrowser.txt`:** Sentinel file in the config directory (or beside a frozen binary) that forces headless OAuth URL paste-back mode.
- **`noupdatecheck.txt`:** Sentinel file in the config directory (or beside a frozen binary) that disables startup release checks.
- **Enterprise mTLS:** Set `GOOGLE_API_CLIENT_CERTIFICATE` and `GOOGLE_API_CLIENT_PRIVATE_KEY` to bind a client certificate and route API calls to `*.mtls.googleapis.com`.
- **Proxies & TLS Groups:** Standard `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, and `NO_PROXY` environment variables, plus `MODERN_HTTPLIB2_TLS_GROUPS` (e.g., `X25519:P-256`).

---

## Troubleshooting & Exit Codes

### Deterministic Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Success |
| `1` | General / Google API error |
| `2` | CLI syntax / argument parsing error (unknown flag, missing required option) |
| `3` | Configuration error, legacy 1.9x CLI syntax, missing folder, or failed `check-service-account` DwD check |
| `4` | Network/TLS transport error, unsupported/corrupt DB schema, or `Ctrl-C` interruption |
| `5` | Account mismatch (backup belongs to another email), existing `client_secrets.json` guard, or invalid revoke mode |
| `6` | Legacy `oauth2service.json` detected without ADC configured (prints migration commands) |
| `7` | Partial failure (one or more messages failed/skipped, or `reindex --verify-hashes` found hash mismatches) |
| `8` | Local storage / SQLite / filesystem error |
| `9` | Authentication error (missing ADC or unauthorized 3LO token) |
| `14` | Missing `client_secrets.json` |
| `18` | OAuth / ADC token refresh failure |

### Common Checks

- **Inspect your active auth & config setup:**
  ```bash
  gyb auth status -e user@yourdomain.com
  ```
- **Verify TLS version, cipher, and BoringSSL runtime:**
  ```bash
  gyb --version
  ```
- **Corporate proxy or firewall interfering with HTTP/2 or TLS 1.3:**
  ```bash
  gyb --no-http2 --tls-min-version TLSv1_2 --ca-file /path/to/corp-ca.pem count -e user@yourdomain.com
  ```
- **Restore from read-only media (NAS snapshot, read-only mount, archived 1.9x backup):**
  ```bash
  gyb restore -e user@yourdomain.com -f /mnt/readonly-backup --read-only
  ```

---

## Community & License

- **Source & Issues:** [github.com/GAM-team/got-your-back](https://github.com/GAM-team/got-your-back)
- **Mailing List / Discussion Group:** [groups.google.com/group/got-your-back](https://groups.google.com/group/got-your-back)
- **License:** [Apache-2.0](LICENSE)
- **Author:** Jay Lee (`jay0lee@gmail.com`) and the GAM-team contributors.
