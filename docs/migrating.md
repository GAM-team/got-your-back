# Migrating from GYB 1.x to GYB 2.0

## What You Need to Do

1. **Your existing backups & Gmail logins:** **Nothing.** Your `.eml` files stay untouched, backup databases upgrade automatically (after saving a `.v1.bak` safety copy), and saved `<email>.cfg` logins import automatically.
2. **Your commands & scripts:** Switch `--action <name>` to a subcommand (`gyb backup -e you@gmail.com`). Add `-y` to scripted `purge` commands.
3. **Workspace service accounts (`oauth2service.json`):** Switch to keyless `gcloud` sign-in (recommended), or point `GOOGLE_APPLICATION_CREDENTIALS` at your existing key file.

---

## 1. Update Your Commands

Put the action first as a subcommand. Put global flags (`-e`, `-s`, `--config-dir`) anywhere, and command-specific flags (`-f`, `-q`, `--cleanup`) **after** the subcommand.

| GYB 1.x | GYB 2.0 |
| :--- | :--- |
| `gyb --email u@d` | `gyb backup -e u@d` |
| `gyb --email u@d --action backup` | `gyb backup -e u@d` |
| `gyb --email u@d --action restore` | `gyb restore -e u@d` |
| `gyb --email u@d --action restore-mbox --local-folder DIR` | `gyb restore-mbox -e u@d -f DIR` |
| `gyb --email g@d --action restore-group --use-admin a@d` | `gyb restore-group -e g@d --use-admin a@d` |
| `gyb --email u@d --action count` | `gyb count -e u@d` |
| `gyb --email u@d --action estimate` | `gyb estimate -e u@d` |
| `gyb --email u@d --action quota` | `gyb quota -e u@d` |
| `gyb --email u@d --action purge` | `gyb purge -e u@d --yes` |
| `gyb --email u@d --action print-labels` | `gyb print-labels -e u@d` *(or `labels list`)* |
| `gyb --email u@d --action create-label --label-restored Foo` | `gyb create-label -e u@d Foo` |
| `gyb --email u@d --action purge-labels --search "^tmp"` | `gyb purge-labels -e u@d --pattern "^tmp" --yes` |
| `gyb --email u@d --action reindex --local-folder DIR` | `gyb reindex -f DIR` |
| `gyb --email u@d --action revoke` | `gyb revoke -e u@d` |
| `gyb --email u@d --action check-service-account` | `gyb check-service-account -e u@d -s` |
| `gyb --email a@d --action create-project` | `gyb create-project -e a@d` |
| `gyb --email a@d --action delete-projects --search gyb` | `gyb delete-projects -e a@d --filter gyb --yes` |

### Flag Changes to Watch For

- **Short flags still have aliases:** `--local-folder` (`-f`), `--config-folder` (`--config-dir`), and `--noresume` (`--no-resume`) all still work.
- **Confirmation on deletes:** `gyb purge`, `gyb purge-labels`, and `gyb delete-projects` prompt interactively and require `-y` / `--yes` in scripts (use `--dry-run` to preview first).
- **Repeatable label flags:** Pass `--extra-reserved-labels` and `--extra-system-labels` once per label (`--extra-reserved-labels A --extra-reserved-labels B`).
- **Concurrency (`--batch-size`):** Controls maximum parallel transfers (defaults: `16` for backup, `8` for restore). Remove old `--batch-size 100` overrides unless you specifically need them.

For every command, option, environment variable, and exit code, see the [Command & Options Reference](commands.md).

---

## 2. Existing Backups

You do **not** need to re-download anything.

- **Normal backup or restore:** Just point GYB 2.0 at your existing folder. It automatically saves a safety copy (`msg-db.sqlite.v1.bak`) and upgrades the index in place.
- **Upgrade ahead of time (optional):**
  ```bash
  gyb upgrade-db -f ./GYB-GMail-Backup-you@gmail.com --dry-run
  gyb upgrade-db -f ./GYB-GMail-Backup-you@gmail.com
  ```
- **Read-only drives or snapshots:** Add `--read-only` to `restore`, `restore-group`, or `estimate` to read a 1.x backup without modifying the folder.
- **NAS, SMB, NFS, or cloud-synced folders:** Add `--network-storage`.

---

## 3. Workspace Service Accounts (`oauth2service.json`)

For security, GYB 2.0 no longer auto-loads `oauth2service.json` from its folder. Choose one option:

### Option A: Switch to Keyless Sign-In (Recommended)

Eliminate the static JSON key file completely using the [Google Cloud CLI (`gcloud`)](https://cloud.google.com/sdk/docs/install):

1. Grant your admin account permission to impersonate your GYB service account:
   ```bash
   gcloud services enable iamcredentials.googleapis.com \
     --project=<YOUR_PROJECT_ID>

   gcloud iam service-accounts add-iam-policy-binding <YOUR_SA_EMAIL> \
     --member="user:admin@yourdomain.com" \
     --role="roles/iam.serviceAccountTokenCreator"
   ```
2. Sign in once:
   ```bash
   gcloud auth application-default login \
     --impersonate-service-account=<YOUR_SA_EMAIL>
   ```
3. Verify Domain-Wide Delegation, then delete your old `oauth2service.json` key:
   ```bash
   gyb check-service-account -e user@yourdomain.com -s
   ```

### Option B: Temporary Drop-In (Keep Existing Key File)

If you need to keep using your existing `oauth2service.json` while transitioning to keyless sign-in, set `GOOGLE_APPLICATION_CREDENTIALS`:

```bash
# macOS / Linux
export GOOGLE_APPLICATION_CREDENTIALS="/path/to/oauth2service.json"
gyb check-service-account -e user@yourdomain.com -s
```

```powershell
# Windows PowerShell
$env:GOOGLE_APPLICATION_CREDENTIALS="C:\path\to\oauth2service.json"
gyb check-service-account -e user@yourdomain.com -s
```

For CI/CD or Google Cloud VM setups, see the [Installation & Setup Guide](installation.md#4-first-time-setup-google-workspace-admins).

---

## 4. Config Folder & Saved Logins

- **New installs** store config in `~/.config/gyb` (macOS/Linux) or `%APPDATA%\gyb` (Windows).
- **Existing portable folders:** If you place the new `gyb` binary into your existing GYB 1.x folder alongside `client_secrets.json` or `*.cfg`, GYB keeps using that folder automatically (or pass `--config-dir PATH`).
- **Existing `<email>.cfg` tokens** are imported automatically on your first run without deleting the `.cfg` file. Check your status anytime with `gyb auth status -e you@gmail.com`.

---

## 5. Good-to-Know Changes

- **Partial failures now return exit code `7`:** Scripts can detect when one or more messages failed, and the printed HTML run report shows exactly which messages failed and why.
- **Automated scripts (`--quiet`):** `--quiet` disables progress output and automatic HTML reports (unless you explicitly pass `--report PATH`). You can also set `GYB_NO_REPORT=1` or pass `--no-report`.
- **Removed commands:** `backup-chat` (legacy Hangouts chats are retired; existing chat backups still restore cleanly) and `split-mbox` (no longer needed — `restore-mbox` handles large MBOX files directly, and `export-mbox --max-size-mb N` splits exports).
