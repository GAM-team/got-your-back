# Migrating from GYB 1.97 / 1.98 to GYB 2.0

GYB 2.0 is a clean, modular Python 3.11+ rewrite of Got Your Back. It preserves your existing `.eml` backup files, automatically and non-destructively upgrades 1.9x SQLite databases and 3LO `.cfg` tokens, and modernizes the CLI, TLS/HTTP/2 transport, rate limiting, and keyless Google Cloud authentication.

---

## At a Glance: What Changed

| Area | GYB 1.97 / 1.98 | GYB 2.0 | Automatic Migration? |
| :--- | :--- | :--- | :---: |
| **CLI syntax** | `gyb --email u@d --action <name>` | `gyb <subcommand> -e u@d` *(with legacy top-level aliases)* | Update scripts (see table below) |
| **SQLite backup DB** | `msg-db.sqlite` schema v3–v6 (`user_version = 0`) | WAL-mode strict v200 (`PRAGMA user_version = 200`) | **Yes** — creates verified `msg-db.sqlite.v1.bak` first, or use `--read-only` |
| **Restore resume DB** | `<target>-restored.sqlite` v1 | Strict v200 resume schema | **Yes** — auto-imported automatically |
| **Service account auth** | Auto-loads `oauth2service.json` from config dir | Google ADC (keyless `gcloud` impersonation / WIF / `GOOGLE_APPLICATION_CREDENTIALS`) | Actionable migration prompt printed if `oauth2service.json` is found |
| **3LO OAuth tokens** | `<email>.cfg` in exe/config dir | `<config-dir>/tokens/<email>.json` (`0600`) with S256 PKCE | **Yes** — non-destructively auto-imported on first run |
| **Default config dir** | Directory containing `gyb` executable | `~/.config/gyb` (Linux/macOS) or `%APPDATA%\gyb` (Windows) | **Yes** — frozen binaries auto-detect portable files beside the executable |
| **Retired actions** | `--action backup-chat`, `--action split-mbox` | Removed | See [Retired Commands](#retired-commands) |

---

## 1. Side-by-Side CLI Command & Flag Mapping

Global flags (`-e/--email`, `-s/--service-account`, `--config-dir`, `--tls-min-version`, `--ca-file`, `--no-http2`, `--headless`, `--readonly-scope`, `--network-storage`, `--log-file`, `--debug`, `--quiet`, etc.) can appear **before or after** the subcommand. Subcommand-specific flags (`-f/--folder`/`--local-folder`, `-q/--search`, `--fast-incremental`, `--memory-limit`, `--batch-size`/`--max-streams`, `--no-resume`, `--cleanup`, `--report`, etc.) **must appear after the subcommand**.

### Action → Subcommand Mapping

| GYB 1.97 / 1.98 Command | GYB 2.0 Command | Notes & Aliases |
| :--- | :--- | :--- |
| `gyb --email u@d` *(implicit backup)* | `gyb backup -e u@d` | Explicit `backup` subcommand required; passing flags without a subcommand exits `3` with migration guidance (bare `gyb` prints help) |
| `gyb --email u@d --action backup` | `gyb backup -e u@d` | `--local-folder` still works as an alias for `-f/--folder` (after `backup`) |
| `gyb --email u@d --action restore` | `gyb restore -e u@d` | `--noresume` works as an alias for `--no-resume`; new `--dedupe` checks target mailbox by `Message-ID` |
| `gyb --email u@d --action restore-mbox --local-folder PATH` | `gyb restore-mbox -e u@d -f PATH` | Fixes 1.9x Vault CSV `Message-ID` truncation & list mutation bugs; 79-language Takeout labels |
| `gyb --email grp@d --action restore-group --use-admin a@d --local-folder PATH` | `gyb restore-group -e grp@d --use-admin a@d -f PATH` | Auto-detects GYB SQLite backup vs mbox/eml source; new `--subject-prefix` |
| `gyb --email u@d --action count` | `gyb count -e u@d` | Output format `<email>,<count>` unchanged |
| `gyb --email u@d --action estimate` | `gyb estimate -e u@d` | Strictly read-only — never creates or modifies `--folder` or `msg-db.sqlite` |
| `gyb --email u@d --action quota` | `gyb quota -e u@d` | Uses `drive.appdata` scope; updated human-readable `Total Quota:` / `Aggregate Used:` output |
| `gyb --email u@d --action purge` | `gyb purge -e u@d --yes` | Prompts on interactive TTY; requires `-y/--yes` in non-TTY scripts; supports `--dry-run` |
| `gyb --email u@d --action print-labels` | `gyb labels list -e u@d` | Top-level alias `gyb print-labels`; supports new `--json` flag |
| `gyb --email u@d --action create-label --label-restored Foo/Bar` | `gyb labels create -e u@d Foo/Bar` | Top-level alias `gyb create-label`; accepts positional args or `--label` / `--label-restored` |
| `gyb --email u@d --action purge-labels --search "^tmp"` | `gyb labels purge -e u@d --pattern "^tmp" --yes` | Top-level alias `gyb purge-labels`; `-q/--search` accepted as alias for `--pattern`; supports `--dry-run` |
| `gyb --email u@d --action reindex --local-folder PATH` | `gyb reindex -f PATH` | Fixes 1.9x `no such column: rfc822_msgid` crash; adds `--verify-hashes` and `--prune-missing` |
| *(implicit DB upgrade)* | `gyb upgrade-db -f PATH` | New explicit DB inspector/upgrader (`--dry-run`, `--keep-backup/--no-keep-backup`) |
| *(new)* | `gyb export-mbox -f PATH -o out.mbox` | Offline read-only MBOX export (`--label`, `--after`, `--before`, `--max-size-mb`, `--overwrite`) |
| *(implicit 3LO OAuth prompt)* | `gyb auth login -e u@d` | New explicit login helper (`--headless`, `--scopes`, `--groups`, `--quota`, `--force`) |
| `gyb --email u@d --action revoke` | `gyb auth revoke -e u@d` | Top-level alias `gyb revoke`; immediate revocation with zero `sleep` delay |
| `gyb --email u@d --action check-service-account` | `gyb auth check-service-account -e u@d -s` | Top-level alias `gyb check-service-account`; supports `--readonly` for read-only DwD setups |
| *(new)* | `gyb auth status [-e u@d]` | Inspect active config dir, GCP Project ID, 3LO token, ADC source, and legacy file status |
| `gyb --email a@d --action create-project` | `gyb project create -e a@d` | Top-level alias `gyb create-project`; creates a **keyless** SA; supports `--project-id` reuse |
| `gyb --email a@d --action delete-projects` | `gyb project delete -e a@d --filter gyb --yes` | Top-level alias `gyb delete-projects`; `--filter` supports `current`, `gyb`, `all`, or a project ID |
| `gyb --action backup-chat` | *(Removed)* | See [Retired Commands](#retired-commands) |
| `gyb --action split-mbox` | *(Removed)* | See [Retired Commands](#retired-commands) |

### Common Flag Changes

| GYB 1.97 / 1.98 Flag | GYB 2.0 Flag | Backward-Compatible Alias / Notes |
| :--- | :--- | :--- |
| `--local-folder PATH` | `-f` / `--folder PATH` | **Yes** (`--local-folder` kept; must follow subcommand) |
| `--config-folder PATH` | `--config-dir PATH` | **Yes** (`--config-folder` kept) |
| `--noresume` | `--no-resume` | **Yes** (`--noresume` kept; must follow subcommand) |
| `--service-account` | `-s` / `--service-account` (or `--auth-mode adc`) | **Yes** |
| `--search QUERY` | `-q` / `--search QUERY` | **Yes** (must follow subcommand) |
| `--batch-size N` | `--max-streams N` | **Yes (semantics changed!)** — controls concurrent HTTP/2 streams (default `16` backup / `8` restore); avoid blindly passing `100` |
| `--label-restored X` | `--label-restored X` *(now repeatable)* | **Yes** |
| `--extra-reserved-labels A B` | `--extra-reserved-labels A --extra-reserved-labels B` | **Changed** — repeatable option instead of space-separated `nargs='+'` (same for `--extra-system-labels`) |
| `--purge` / destructive actions | Add `-y` / `--yes` in scripts (`--dry-run` to preview) | Prompts on TTY; **requires `-y`/`--yes` in non-TTY scripts** |
| `--action ...` | Positional subcommand | **No** — replace `--action X` with `gyb X` (GYB 2.0 prints migration guidance on `--action`) |

---

## 2. Automatic Non-Destructive SQLite Upgrade (`msg-db.sqlite` v1.9x → v2.0)

You do **not** need to re-download your existing GYB 1.9x backups. Your `.eml` files stay in place and are never moved or rewritten.

### What Happens Automatically

When a write-capable command (`gyb backup`, `gyb restore`, `gyb reindex`, or `gyb upgrade-db`) opens a GYB 1.9x `msg-db.sqlite` (`user_version == 0`, legacy `db_version` 3–6):

1. **Verified Snapshot Created First:** GYB uses SQLite's Online Backup API to create `msg-db.sqlite.v1.bak` (without overwriting an already-existing `.v1.bak`) and verifies the snapshot with `PRAGMA quick_check`.
2. **Single-Transaction In-Place Upgrade:** Inside `BEGIN IMMEDIATE ... COMMIT`, GYB migrates the database to schema `v200` (`PRAGMA user_version = 200`, WAL mode, `STRICT` tables):
   - Preserves `message_num` → `messages.id` 1:1.
   - `LEFT JOIN`s `messages` with `uids` so UID-less 1.9x rows (such as historic `baddate.eml` entries) are preserved with `gmail_id = NULL`.
   - Parses all 1.9x date formats (including fractional `.fff` timestamps, ISO-8601, RFC 2822, and Unix epochs) into canonical UTC `internal_date_ms`.
   - Normalizes Windows `\` separators in `message_filename` to POSIX `/` in `rel_path`.
   - Deduplicates and normalizes `labels` into `labels` + `message_labels`.
3. **Integrity Verification & Automatic Rollback:** GYB verifies message counts, label-pair counts, and `PRAGMA foreign_key_check` before committing. If anything fails mid-migration, GYB rolls back and automatically restores `msg-db.sqlite` from `msg-db.sqlite.v1.bak`.

### Inspecting or Upgrading Explicitly

Preview an upgrade without touching disk:

```bash
gyb upgrade-db -f ./GYB-GMail-Backup-user@example.com --dry-run
```

Upgrade explicitly (keeping `msg-db.sqlite.v1.bak` by default, or pass `--no-keep-backup` to delete the snapshot after verification):

```bash
gyb upgrade-db -f ./GYB-GMail-Backup-user@example.com
```

### Restoring or Estimating from Read-Only Media (`--read-only`)

If your 1.9x backup lives on a read-only mount, NAS snapshot, or immutable archive, pass `--read-only`:

```bash
gyb restore -e user@example.com -f /mnt/archive/GYB-GMail-Backup-user@example.com --read-only
gyb restore-group -e team@example.com --use-admin admin@example.com -f /mnt/archive/backup --read-only
gyb estimate -e user@example.com -f /mnt/archive/backup --read-only
```

In `--read-only` mode, GYB opens `msg-db.sqlite` with `mode=ro`, transparently reads either v3–v6 or v200 tables without modifying the source directory, and stores restore resume state (`<target>-restored.sqlite`) inside your GYB config directory instead of the backup folder.

### Restore Resume Databases

Existing 1.9x `<email>-restored.sqlite` progress databases are automatically upgraded to v200 on the next `restore`, `restore-mbox`, or `restore-group` run (pass `--no-resume` to start fresh).

---

## 3. Migrating Service Account Auth (`oauth2service.json` → ADC)

**Breaking Security Improvement:** GYB 2.0 **never** automatically reads `oauth2service.json` from its config directory or working directory. Static service account private keys on disk are discouraged; GYB 2.0 uses Google **Application Default Credentials (ADC)**.

If you run `gyb ... -s` without ADC configured and a legacy `oauth2service.json` is present, GYB exits with code `6` and prints copy-pasteable migration commands tailored to your OS and service account email.

### Path A: Keyless `gcloud` Service Account Impersonation (Recommended)

Eliminate your static JSON key file completely:

1. Ensure the IAM Credentials API (`iamcredentials.googleapis.com`) is enabled in your GCP project and grant your Google Cloud admin account `roles/iam.serviceAccountTokenCreator` on your GYB service account:
   ```bash
   gcloud services enable iamcredentials.googleapis.com --project=<YOUR_PROJECT_ID>
   gcloud iam service-accounts add-iam-policy-binding \
     <YOUR_SA_EMAIL> \
     --member="user:admin@yourdomain.com" \
     --role="roles/iam.serviceAccountTokenCreator"
   ```
2. Log in with keyless impersonation ADC:
   ```bash
   gcloud auth application-default login \
     --impersonate-service-account=<YOUR_SA_EMAIL>
   ```
3. Verify Domain-Wide Delegation:
   ```bash
   gyb check-service-account -e user@yourdomain.com -s
   ```
4. Once verified, you can safely delete the old static `oauth2service.json` key in GCP IAM and remove it from disk.

### Path B: Keyless CI/CD via Workload Identity Federation (WIF)

In GitHub Actions, replace encrypted static service account keys with `google-github-actions/auth@v3`:

```yaml
permissions:
  id-token: write
  contents: read

steps:
  - uses: google-github-actions/auth@v3
    with:
      workload_identity_provider: ${{ vars.GYB_WIF_PROVIDER }}
      service_account: ${{ vars.GYB_WIF_SERVICE_ACCOUNT }}
      create_credentials_file: true
      export_environment_variables: true

  - run: gyb backup -e user@yourdomain.com -s
```

GYB automatically detects `external_account` WIF credentials and signs Domain-Wide Delegation JWTs via IAM `signJwt`.

### Path C: Drop-In Compatibility with Existing `oauth2service.json`

If you need immediate drop-in compatibility while transitioning to keyless ADC, point `GOOGLE_APPLICATION_CREDENTIALS` at your existing key file:

- **Linux / macOS (bash/zsh):**
  ```bash
  export GOOGLE_APPLICATION_CREDENTIALS="/path/to/oauth2service.json"
  gyb check-service-account -e user@yourdomain.com -s
  ```
- **Windows (PowerShell):**
  ```powershell
  $env:GOOGLE_APPLICATION_CREDENTIALS="C:\path\to\oauth2service.json"
  gyb check-service-account -e user@yourdomain.com -s
  ```

---

## 4. 3-Legged OAuth (`<email>.cfg`) & New Config Directory Locations

### New OS-Native Config Directories

GYB 1.9x stored `client_secrets.json` and `<email>.cfg` directly beside `gyb.py` / `gyb.exe`. GYB 2.0 defaults to OS-native user configuration directories:

- **Linux / macOS:** `$XDG_CONFIG_HOME/gyb` (defaults to `~/.config/gyb`)
- **Windows:** `%APPDATA%\gyb`

**Portable Frozen Binary Compatibility:** If you drop a compiled GYB 2.0 binary into your existing GYB 1.9x folder that already contains `client_secrets.json`, `config.toml`, `noupdatecheck.txt`, `oauth2service.json`, `nobrowser.txt`, `extra-args.txt`, or `*.cfg`, GYB 2.0 automatically uses that folder as its config directory. You can also point explicitly at any directory with `--config-dir PATH` (or `GYB_CONFIG_DIR=PATH`).

### Non-Destructive `<email>.cfg` Auto-Import

When you run a 3LO command for `user@example.com` and `tokens/user@example.com.json` does not yet exist:

1. GYB 2.0 checks your active config directory for a legacy `user@example.com.cfg` file.
2. It imports the token non-destructively into `<config-dir>/tokens/user@example.com.json` with strict `0600` file permissions (leaving `user@example.com.cfg` untouched on disk) and refreshes it over `modern-httplib2`.
3. Inspect your migrated credentials at any time with:
   ```bash
   gyb auth status -e user@example.com
   ```

New interactive logins (`gyb auth login -e user@example.com`) always use S256 PKCE, direct Google OAuth URLs (the legacy `gyb-shortn.jaylee.us` URL shortener is no longer used), and least-privilege scopes for the requested operation.

---

## 5. Retired Commands

Two legacy 1.9x actions were intentionally retired in GYB 2.0:

- **`backup-chat`:** Legacy Hangouts/Google Talk `CHAT` records are deprecated in Gmail. GYB 2.0 `backup` skips `CHAT`/`CHATS` messages by default (`-q "-is:chat"`). **Existing backups containing historic `CHAT`/`CHATS` labels still restore cleanly** — `gyb restore` and `gyb restore-mbox` continue mapping `CHAT`/`CHATS` to `Chats_restored`.
- **`split-mbox`:** Removed from GYB 2.0. `gyb restore-mbox` natively streams arbitrarily large `.mbox` files without loading them into memory, and `gyb export-mbox --max-size-mb N` supports size-split offline exports directly from a GYB backup folder.

---

## 6. Other Behavioral Improvements & Operational Notes

- **HTML Run Reports & Cron Jobs (`--report PATH`, `--no-report`, `GYB_NO_REPORT=1`):** `backup`, `restore`, `restore-mbox`, `restore-group`, and `export-mbox` write an offline HTML5 run report by default (printing its full path). Unattended scripts using `--quiet` automatically skip HTML report creation unless `--report PATH` is explicitly passed; you can also disable reports globally with `GYB_NO_REPORT=1` or `--no-report`.
- **Non-Zero Exit Code `7` on Partial Failures (`PartialFailureError`):** Unlike GYB 1.9x (which printed per-message errors and exited `0`), GYB 2.0 exits `7` whenever any message fails or is skipped permanently (or when `reindex --verify-hashes` finds corruption), so wrapper scripts and monitoring can catch partial failures reliably.
- **NAS / SMB / NFS / Cloud-Synced Folders (`--network-storage`):** Because GYB 2.0 defaults to SQLite WAL mode on local disks, pass `--network-storage` when your backup folder resides on SMB/NFS shares, OneDrive, Google Drive, or Dropbox (switches SQLite to `DELETE` journaling with a 30s lock timeout and retryable `.eml` I/O).
- **Read-Only Service Account Mode (`--readonly-scope` / `[auth].adc_readonly = true`):** Workspace admins performing backup-only workflows can now restrict ADC/DwD scopes to `gmail.readonly` and verify with `gyb auth check-service-account --readonly`.
- **Interactive Confirmation on Destructive Commands:** `gyb purge`, `gyb labels purge`, and `gyb project delete` prompt for confirmation on an interactive terminal and require `-y` / `--yes` in non-TTY scripts (`--dry-run` previews deletions).
- **Zero-Delay Update Checks:** Startup update checks use a short 2-second timeout, never call `time.sleep()`, never fail a command on offline/SSL errors, and respect `noupdatecheck.txt`, `--no-update-check`, `GYB_NO_UPDATE_CHECK=1`, and `--quiet`.
- **No Silent Message Drops on `429`/`5xx`:** GYB 1.9x printed an error and dropped individual messages that failed inside a multipart `200 OK` Gmail batch response. GYB 2.0 replaces Google Multipart Batch API with HTTP/2 multistreaming (`--max-streams`, with `--batch-size` kept as an alias) and automatically retries throttled or transient per-message failures with adaptive AIMD pacing and dead-socket eviction on WiFi/network drops.
- **Vault & Takeout `restore-mbox` Fixes:** Fixes 1.9x bugs where Vault CSV `Message-ID` matching truncated the last character (`[1:-2]`) and where mutating label lists in place skipped adjacent labels, and adds `--dedupe` (`rfc822msgid:`), `--subject-prefix` on `restore-group`, and `--log-file` with secret redaction.
