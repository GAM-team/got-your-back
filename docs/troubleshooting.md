# Troubleshooting

Start with these two quick diagnostic commands whenever something looks wrong:

```bash
gyb auth status --email you@yourdomain.com
gyb --version
```

If you need to share details on the [GYB Google Group](https://groups.google.com/g/got-your-back) or a GitHub issue, capture a redacted log file with:

```bash
gyb --debug --log-file gyb-debug.log <command> ...
```

*(OAuth tokens, authorization headers, and client secrets are automatically redacted from `--log-file` output.)*

---

## Common Authentication Errors

### `access_denied` or `unauthorized_client`

- **Service Account (`--service-account`):** One or more required API scopes are missing from Domain-Wide Delegation in Google Workspace Admin Console. Run:
  ```bash
  gyb check-service-account --email user@yourdomain.com --service-account
  ```
  and authorize the missing scope(s) shown in the output. Wait 1–2 minutes after saving changes in Admin Console for Google to propagate them.
- **Personal `@gmail.com` account:** If Google shows *"Access blocked: has not completed the Google verification process"*, open your Google Cloud project's **OAuth consent screen → Audience / Test users** and add your `@gmail.com` address as a test user.

### `invalid_request` (Suspended Accounts)

You cannot back up a suspended Google Workspace account with standard user OAuth sign-in. Workspace administrators can back up suspended accounts using a service account (`--service-account`).

### `invalid_grant` (Expired or Revoked Login Token)

Your saved OAuth token was revoked or expired (common on Google Cloud projects left in "Testing" mode after 7 days). Re-authenticate cleanly:

```bash
gyb auth login --email you@gmail.com --force
```

Or remove the old token first with `gyb auth revoke --email you@gmail.com`.

### No Application Default Credentials (ADC) Found (Exit Code `9`)

GYB 2 only uses Google Application Default Credentials (ADC) for `--service-account` and does not look for `oauth2service.json`. Switch to keyless `gcloud` impersonation (recommended) or export `GOOGLE_APPLICATION_CREDENTIALS=/path/to/key.json`. See [Migrating from GYB 1.x](migrating.md#3-workspace-service-accounts-oauth2servicejson).

### Read-Only Scope Conflict (`https://mail.google.com/` Still Active)

If you run `gyb check-service-account --readonly` or `gyb backup --service-account --readonly-scope` and GYB reports that `https://mail.google.com/` is authorized on your service account:

- GYB cannot guarantee read-only access while the full read/write `https://mail.google.com/` scope is granted to that service account.
- Either remove `--readonly` / `--readonly-scope` to keep using that full-access service account, **or** create a separate dedicated read-only service account authorized only for `gmail.readonly`, `drive.appdata`, and `userinfo.email`.

---

## Network, Proxy & Firewall Issues

### Corporate Proxy or TLS Inspection Firewall

If a corporate firewall or proxy interferes with HTTP/2, TLS 1.3, or replaces SSL certificates:

```bash
gyb --no-http2 --tls-min-version TLSv1_2 --ca-file /path/to/corp-ca.pem count --email user@yourdomain.com
```

GYB also respects standard `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, and `NO_PROXY` environment variables.

### Unstable Wi-Fi or Temporary Connection Drops

GYB automatically retries transient network drops, resets stalled connections, and backs off when Google throttles requests. If a connection stays completely offline, GYB fails transparently with a clear network error — simply re-run the same command once connectivity returns to resume from where you left off.

---

## Restore, Storage & Database Issues

### Some Messages Failed During Restore (Exit Code `7`)

GYB exits with code `7` when one or more messages could not be restored, and prints the full path to the **HTML Run Report**. Open that report in a browser to see the exact file/message location, Google's error response, and likely cause (see a [sample restore report](https://htmlpreview.github.io/?https://github.com/GAM-team/got-your-back/blob/main/docs/samples/sample-restore-report.html)).

For malformed headers (`Date`, `From`, missing `Message-ID`, NUL bytes, or headers exceeding Gmail's 32 KB limit), re-run with `--cleanup`:

```bash
gyb restore-mbox --email you@gmail.com --folder ./my-export --cleanup
```

### Database Locked or I/O Errors on NAS / SMB / Cloud Drives

When storing backups on SMB/NFS shares, NAS devices, OneDrive, Google Drive, or Dropbox, pass `--network-storage`:

```bash
gyb backup --email you@gmail.com --folder /mnt/nas/backup --network-storage
```

### Restoring from Read-Only Media

When restoring from a read-only mount, archive snapshot, or locked folder (including older GYB 1.x backups), pass `--read-only`:

```bash
gyb restore --email you@gmail.com --folder /mnt/readonly-backup --read-only
```

### Corrupt or Out-of-Sync Local Index

To rebuild or verify the relationship between `.eml` files on disk and `msg-db.sqlite`:

```bash
gyb reindex --folder ./GYB-GMail-Backup-you@gmail.com --verify-hashes
```
