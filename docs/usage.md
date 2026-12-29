# User Guide & Common Workflows

This guide covers everyday GYB 2.0 tasks — backing up, restoring, filtering with Gmail search, importing Google Takeout and Vault MBOX files, working with Google Workspace Groups, and reading HTML run reports.

For a full list of every command and option, see the [Command & Options Reference](commands.md).

---

## Performing a Backup

Start a full backup of a mailbox:

```bash
gyb backup -e you@gmail.com
```

By default, GYB saves messages to `./GYB-GMail-Backup-you@gmail.com` as individual `.eml` files organized by date (`YYYY/MM/DD/<id>.eml`) alongside a local index database (`msg-db.sqlite`).

To save to a different folder, pass `-f` / `--folder`:

```bash
gyb backup -e you@gmail.com -f "/path/to/My_Gmail_Backup"
```

### Incremental Backups

Running `gyb backup` against the same folder again only downloads **new** messages and updates any changed labels on messages already in your backup.

- **Skip label refreshes for maximum speed:**
  ```bash
  gyb backup -e you@gmail.com --fast-incremental
  ```
- **Include Spam and Trash** (skipped by default):
  ```bash
  gyb backup -e you@gmail.com --spam-trash
  ```

---

## Selective Backups with Gmail Search

GYB supports standard [Gmail search operators](https://support.google.com/mail/answer/7190) via `-q` / `--search` on `backup`, `estimate`, `count`, and `purge`.

### Examples

Back up only important or starred messages:

```bash
gyb backup -e you@gmail.com -q "is:important OR is:starred"
```

Estimate how much space PDF attachments take in your mailbox:

```bash
gyb estimate -e you@gmail.com -q "filename:PDF"
```

### Fast Daily + Full Weekly Schedule

For large mailboxes, run a fast daily backup covering recent mail and a complete backup once a week:

```bash
# Daily (only messages from the past 7 days):
gyb backup -e you@gmail.com -q "newer_than:7d"

# Weekly (complete backup + full label refresh):
gyb backup -e you@gmail.com
```

> **Note:** Even if you put `in:anywhere` in `-q`, Gmail's API does not return Spam or Trash unless you also pass `--spam-trash`.

---

## Performing a Restore

Restore a GYB backup folder back into Gmail:

```bash
gyb restore -e you@gmail.com -f ./GYB-GMail-Backup-you@gmail.com
```

- **Resuming interrupted restores:** GYB tracks restored messages per target account (`<email>-restored.sqlite`) and automatically picks up where it left off if a restore is interrupted. Pass `--no-resume` to start over from the beginning.
- **Restoring to the same account:** Gmail automatically deduplicates messages that are still in the mailbox, restoring only messages that were deleted since your backup.
- **Avoiding duplicates when restoring to a different account or from MBOX:** Pass `--dedupe` to check whether each message's `Message-ID` already exists in the target mailbox before uploading.

### Restoring to Another Account & Custom Labels

Restore `old@gmail.com`'s backup into `new@gmail.com` and tag every restored message with a label:

```bash
gyb restore -e new@gmail.com \
  -f ./GYB-GMail-Backup-old@gmail.com \
  --label-restored "Old Account"
```

Additional label controls:

- `--label-restored LABEL` *(repeatable)* — Add one or more extra labels to every restored message.
- `--label-prefix PREFIX` — Nest all original labels under a parent label (for example `--label-prefix "Archive"` turns `Projects/Q1` into `Archive/Projects/Q1`). Cannot be combined with `--strip-labels`.
- `--strip-labels` — Remove original labels and apply only labels given via `--label-restored`.

### Cleaning Up Problem Messages (`--cleanup`)

Older exports and third-party email clients sometimes contain malformed headers (`Date`, `From`, missing `Message-ID`, embedded NUL bytes, or headers over Gmail's 32 KB limit) that Gmail rejects. Pass `--cleanup` to repair common header issues on the fly during restore:

```bash
gyb restore -e you@gmail.com -f ./my-backup --cleanup
```

You can customize fallback values with `--cleanup-date YYYY-MM-DD` and `--cleanup-from "Sender <sender@example.com>"`.

---

## Restoring MBOX and EML Files (`restore-mbox`)

Use `gyb restore-mbox` to import `.mbox`, `.mbx`, and `.eml` files from:

- **Google Takeout** (automatically preserves Gmail labels across 79 languages via `X-Gmail-Labels`)
- **Google Vault exports** (reads accompanying XML or CSV metadata files, preserving labels and Vault deleted/opened status)
- **GAM Email Audit exports**
- **Individual `.eml` files** saved from Gmail, Thunderbird, Apple Mail, or other clients

Point `-f` / `--folder` at the directory containing your exported files — GYB scans all `.mbox`, `.mbx`, and `.eml` files recursively (including subdirectories) and streams arbitrarily large MBOX files without loading them into memory:

```bash
gyb restore-mbox -e you@gmail.com -f /path/to/takeout-folder --cleanup
```

All `gyb restore` options (`--label-restored`, `--label-prefix`, `--strip-labels`, `--dedupe`, `--vault`, `--no-resume`, `--report`) work with `restore-mbox`.

---

## Google Workspace Admin Workflows

Add `-s` (`--service-account`) to run commands against any user in your domain using Domain-Wide Delegation.

### Migrating Mail into a Google Group (`restore-group`)

Workspace admins can archive a GYB backup folder or MBOX/EML folder into a Google Group using the Groups Migration API:

```bash
gyb restore-group \
  -e archive-group@yourdomain.com \
  --use-admin admin@yourdomain.com \
  -s \
  -f ./GYB-GMail-Backup-user@yourdomain.com
```

Important things to know about `restore-group`:

- `--use-admin` must specify a **Google Workspace Super Administrator** (delegated admins cannot run Groups Migration).
- Group archiving must be enabled on the target Google Group.
- **Limits & metadata:** Gmail labels, stars, and read/unread status are not preserved in Google Groups, and the Groups Migration API has a **25 MB per-message size limit**.
- **No storage quota:** Google Groups do not count against user mailbox storage, making `restore-group` useful for offloading old mail from users nearing quota:
  1. Back up older messages under 25 MB:
     `gyb backup -e user@yourdomain.com -s -q "before:2022/01/01 smaller:25M"`
  2. Restore them to an archive group:
     `gyb restore-group -e user-archive@yourdomain.com --use-admin admin@yourdomain.com -s -f ./GYB-GMail-Backup-user@yourdomain.com`
  3. Optionally add a subject tag with `--subject-prefix "[Archive]"` for easier searching.
  4. Once verified, free mailbox space with `gyb purge -e user@yourdomain.com -s -q "before:2022/01/01 smaller:25M" --dry-run` (then `--yes`).
- GYB cannot back up messages out of a Google Group directly (Google does not provide a Groups backup API); use Google Takeout to export Group archives.

### Restoring Only to Google Vault (`--vault`)

Pass `--vault` on `restore` or `restore-mbox` to import messages in a deleted state so they are searchable in **Google Vault** without appearing in the user's visible Gmail inbox:

```bash
gyb restore-mbox -e user@yourdomain.com -s -f ./vault-export --vault
```

### Read-Only Service Accounts (`--readonly-scope`)

For backup-only automation where GYB should never have permission to modify or delete mail:

1. Create a **dedicated service account** in Google Cloud and authorize **only** the read-only scopes in Workspace Domain-Wide Delegation (`gmail.readonly`, `drive.appdata`, `userinfo.email` — **not** `https://mail.google.com/`).
2. Verify it with `gyb check-service-account -e user@yourdomain.com -s --readonly` (GYB warns and fails if the full read/write `https://mail.google.com/` scope is still present on that service account).
3. Pass `--readonly-scope` on commands or set `[auth]\nadc_readonly = true` in `config.toml`.

---

## HTML Run Reports

Every `backup`, `restore`, `restore-mbox`, `restore-group`, and `export-mbox` run generates a self-contained HTML report and prints its full path at the end of the run. Open it in any web browser to review:

- Summary statistics (processed, skipped, failed, elapsed time, throughput)
- Exact command and environment details
- A detailed table of any permanently failed messages, including exact file/message location, Google API error response, and likely cause (plus tips like `--cleanup`)

Sample reports:
- **Backup report (clean run):** [Live Preview](https://htmlpreview.github.io/?https://github.com/GAM-team/got-your-back/blob/main/docs/samples/sample-backup-report.html) · [HTML Source](samples/sample-backup-report.html)
- **Restore report (with diagnosed message failures):** [Live Preview](https://htmlpreview.github.io/?https://github.com/GAM-team/got-your-back/blob/main/docs/samples/sample-restore-report.html) · [HTML Source](samples/sample-restore-report.html)

Control report output:

- `--report PATH` — Save to a specific file path (e.g. `--report ./reports/alice.html`) or directory (e.g. `--report ./reports/`).
- `--no-report` or `GYB_NO_REPORT=1` — Skip creating an HTML report.
- `--quiet` — Automatically disables HTML reports unless `--report PATH` is also passed.

---

## Exporting a GYB Backup to MBOX

> **Note:** Exporting to MBOX is not recommended unless you specifically need MBOX format for another tool, as large MBOX files consume significant disk space and are slower to work with than GYB's native `.eml` folder format.

Export an existing GYB backup offline (no Google API calls) into Takeout-compatible `.mbox` format:

```bash
gyb export-mbox -f ./GYB-GMail-Backup-you@gmail.com -o ./export.mbox
```

Optional filters & splitting:

- `--label LABEL` *(repeatable)* — Export only messages matching specific labels.
- `--after YYYY-MM-DD` / `--before YYYY-MM-DD` — Filter by message date.
- `--max-size-mb N` — Split output into numbered files (`export-001.mbox`, `export-002.mbox`, ...).
- `--overwrite` — Replace an existing output file.

---

## Network Drives, Read-Only Media & Backup Verification

- **NAS, SMB, NFS, OneDrive, Dropbox, or Google Drive folders (`--network-storage`):**
  Pass `--network-storage` whenever your backup folder is stored on network or cloud-synced storage so GYB uses network-safe database locking and retryable file I/O:
  ```bash
  gyb backup -e you@gmail.com -f /mnt/nas/gmail-backup --network-storage
  ```
- **Read-only mounts or immutable snapshots (`--read-only`):**
  Restore or estimate directly from read-only media (even an un-upgraded GYB 1.x backup) without writing anything to the backup folder:
  ```bash
  gyb restore -e you@gmail.com -f /mnt/readonly-backup --read-only
  ```
- **Verify backup integrity (`gyb reindex`):**
  Reconcile `.eml` files on disk with `msg-db.sqlite` and optionally verify SHA-256 hashes of every stored message:
  ```bash
  gyb reindex -f ./GYB-GMail-Backup-you@gmail.com --verify-hashes
  ```
