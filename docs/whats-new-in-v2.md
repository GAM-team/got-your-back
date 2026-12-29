# What's New in GYB 2?

GYB 2 is a ground-up rewrite focused on speed, reliability, clearer output, and modern security — while keeping your existing backups and workflows moving forward smoothly.

Here are the biggest improvements, ranked by everyday impact:

---

## 1. Faster, More Reliable Transfers — No More Silent Message Drops

GYB 2 moves from legacy multipart batches to **parallel HTTP/2 transfers** paired with smart adaptive rate-limit recovery.

- **Higher throughput out of the box:** Multiple messages download or upload concurrently over a single connection, automatically adjusting speed when Google throttles requests.
- **No more silently dropped messages:** In GYB 1.x, a single throttled message inside a batch could fail and get skipped. GYB 2 retries each transient `429` or `5xx` error individually.
- **Resilient on flaky Wi-Fi and hotspots:** Stalled connections are reset and retried cleanly; if your internet drops completely, GYB exits transparently so you can re-run and pick up right where you left off.
- **Smart upload framing & compression:** Automatically picks the fastest upload path for small, medium, and large messages (with adaptive gzip compression).

See the [Command Reference](commands.md#backup--restore) for `--batch-size`, `--memory-limit`, and `--no-http2`, or [Troubleshooting](troubleshooting.md#network-proxy--firewall-issues) for proxy and firewall options.

---

## 2. Human-Readable HTML Run Reports

Every `backup`, `restore`, `restore-mbox`, `restore-group`, and `export-mbox` run now writes a self-contained **HTML5 summary report** and prints its full path when finished.

Open it in any browser to see:
- Run totals, throughput, timing, and the exact command and environment used
- Every permanently failed or skipped message — with its **exact file or MBOX location**, **Google's error response**, and a **plain-English diagnosis of the likely cause** (such as oversized `>32 KB` headers, blocked/EICAR attachments, duplicate `From` headers, or `>35 MB` size limits)

Check out live examples:
- [Sample Backup Report](https://htmlpreview.github.io/?https://github.com/GAM-team/got-your-back/blob/main/docs/samples/sample-backup-report.html)
- [Sample Restore Report (with diagnosed failures)](https://htmlpreview.github.io/?https://github.com/GAM-team/got-your-back/blob/main/docs/samples/sample-restore-report.html)

See [HTML Run Reports](usage.md#html-run-reports) and `--report` / `--no-report` / `--quiet` in the [Command Reference](commands.md#report-options).

---

## 3. Cleaner, Intuitive Command Syntax (with Safety Guardrails)

Commands now read naturally from left to right:

```bash
gyb backup --email you@gmail.com
gyb restore --email you@gmail.com --folder ./my-backup
gyb labels list --email you@gmail.com
```

- **Global flags work anywhere:** Put `--email`, `--service-account`, `--config-dir`, or `--quiet` before or after the subcommand.
- **Helpful migration hints:** Running old 1.x `--action` or flag-only syntax exits with a clear message showing the corrected GYB 2 command instead of failing cryptically.
- **Built-in safety on destructive actions:** `gyb purge`, `gyb labels purge`, and `gyb project delete` support `--dry-run` previews, prompt interactively before deleting, and require `--yes` in automated scripts.
- **Familiar aliases kept:** Top-level aliases like `print-labels`, `create-label`, `purge-labels`, `check-service-account`, and `revoke` still work.

For the quick 1.x → 2 cheat sheet, see [Migrating from GYB 1.x](migrating.md). For every command and flag, see the [Command Reference](commands.md).

---

## 4. Keyless Service Accounts & Safer Authentication Choices

GYB 2 removes the need to keep static `oauth2service.json` private key files on disk for Google Workspace backups:

- **Flexible Google Cloud authentication:** Use keyless `gcloud` service-account impersonation on workstations, OIDC Workload Identity Federation in CI/CD, automatic VM/Cloud Run metadata on Google Cloud — or point `GOOGLE_APPLICATION_CREDENTIALS` at an existing key file while migrating.
- **Dedicated read-only service accounts (`--readonly-scope`):** Lock backup-only automation to `gmail.readonly`, block all write commands locally, and verify with `gyb check-service-account --readonly` (which actively warns you if the full read/write `mail.google.com` scope is still granted to that service account).
- **Safer personal Gmail sign-in:** Direct Google browser sign-in with automatic headless/SSH paste-back mode (`--headless`), least-privilege scopes per command, and a new `gyb auth status` diagnostic command.
- **Safe Domain-Wide Delegation links:** GYB no longer emits Admin Console links that silently overwrite existing scopes on a configured Client ID.

See [Installation & Setup](installation.md#4-first-time-setup-google-workspace-admins) or [Migrating from GYB 1.x](migrating.md#3-workspace-service-accounts-oauth2servicejson).

---

## 5. Smarter Restores, Deduplication & Fixed Takeout / Vault Imports

Restoring messy real-world archives is dramatically smoother in GYB 2:

- **Target mailbox deduplication (`--dedupe`):** Checks the destination mailbox by `Message-ID` before uploading so re-runs without a local resume database don't create duplicates.
- **Expanded header repair (`--cleanup`):** Automatically fixes missing `Date`/`From`/`Message-ID`, embedded NUL bytes, and oversized `>32 KB` headers (like massive `Bcc:` lists) on the fly — without modifying your local `.eml` files.
- **Google Takeout & Vault fixes:** Accurate label mapping across **79 languages** (kept up to date automatically), fixed Vault CSV `Message-ID` matching and label handling, and streaming support for arbitrarily large `.mbox` files (no more `split-mbox`).
- **Workspace Group subject tagging (`--subject-prefix`):** Prefix subjects in memory during `gyb restore-group` (for example `[Archive]`) to make migrated archives easy to search.

See [Performing a Restore](usage.md#performing-a-restore) and [Restoring MBOX and EML Files](usage.md#restoring-mbox-and-eml-files-restore-mbox).

---

## 6. First-Class NAS / Network Storage & Read-Only Media Support

- **Network & cloud drives (`--network-storage`):** Safely store backups on SMB/NFS shares, NAS appliances, OneDrive, Dropbox, or Google Drive with network-friendly database locking and retryable file I/O.
- **Immutable / read-only backups (`--read-only`):** Restore or estimate directly from read-only mounts, archive snapshots, or un-upgraded GYB 1.x backups without writing anything to the backup folder (resume state is stored in your config folder instead).

See [Network Drives & Read-Only Media](usage.md#network-drives-read-only-media--backup-verification) and [Global Options](commands.md#global-options).

---

## 7. Offline MBOX Export & Backup Integrity Verification

- **Offline MBOX export (`gyb export-mbox`):** Export any GYB backup folder to Takeout-compatible `.mbox` completely offline — with `--label`, `--after`/`--before` date filters, and `--max-size-mb` file splitting.
- **SHA-256 integrity checks (`gyb reindex --verify-hashes`):** Verify every stored `.eml` file against its recorded checksum and reconcile untracked or missing files with `msg-db.sqlite`.

See [Storage Maintenance](commands.md#storage-maintenance) and [Exporting to MBOX](usage.md#exporting-a-gyb-backup-to-mbox).

---

## 8. Seamless Automatic Upgrades from GYB 1.x

Upgrading from GYB 1.9x requires zero re-downloading:

- **Existing `.eml` files stay untouched.**
- **Backup databases upgrade automatically** — GYB creates and verifies a `msg-db.sqlite.v1.bak` safety snapshot first (or run `gyb upgrade-db --dry-run` to preview).
- **Saved `<email>.cfg` OAuth tokens import automatically** into your new config directory without deleting the original `.cfg` file.
- **Portable binary folders still work** if you drop GYB 2 into an existing 1.x folder.

See the step-by-step checklist in [Migrating from GYB 1.x](migrating.md).

---

## 9. Modern Built-In Security, Official Attestations & Script-Ready Exit Codes

- **Modern TLS out of the box:** TLS 1.3 default minimum, bundled CA certificates, enterprise mTLS support, and standalone binaries with zero external OpenSSL library headaches.
- **Cryptographically verified releases:** GitHub build provenance attestations on Linux, macOS, and Windows, plus Apple notarization on macOS and Certum code signing on Windows ([Verifying Official Builds](verifying-builds.md)).
- **Better automation & diagnostics:** Deterministic exit codes including exit `7` on partial failures, `--log-file` with automatic secret/token redaction, and fast non-blocking update checks that never pause your scripts.

See [Exit Codes](commands.md#exit-codes) and [Environment Variables](commands.md#environment-variables) in the [Command Reference](commands.md).
