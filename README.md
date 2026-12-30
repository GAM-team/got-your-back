# Got Your Back (GYB)

**Got Your Back (GYB)** is a free, open-source command-line tool for backing up, restoring, and migrating Gmail mailboxes and Google Workspace Groups.

GYB works with both personal `@gmail.com` accounts and Google Workspace domains, saving your messages locally as standard `.eml` files alongside a fast local index so you always own a portable copy of your mail.

> **Upgrading from GYB 1.x?** GYB 2 preserves your existing `.eml` files and automatically upgrades 1.x backup databases and login tokens. See the [Migration Guide](docs/migrating.md) for the updated command syntax and service account steps.

---

## Why GYB 2?

*(For the full tour, see **[What's New in GYB 2](docs/whats-new-in-v2.md)**.)*

- **Faster, more reliable backups and restores:** Uses parallel HTTP/2 connections and smart automatic rate-limit recovery to finish large mailboxes faster — and handles unreliable Wi-Fi or temporary Google errors without silently dropping messages.
- **Clear HTML run reports:** Every backup, restore, and export creates an easy-to-read HTML summary report showing totals, timing, and the exact location and likely cause of any message that could not be processed ([sample backup report](https://htmlpreview.github.io/?https://github.com/GAM-team/got-your-back/blob/main/docs/samples/sample-backup-report.html), [sample restore report](https://htmlpreview.github.io/?https://github.com/GAM-team/got-your-back/blob/main/docs/samples/sample-restore-report.html)).
- **Simpler, easier-to-remember commands:** Clean subcommands (`gyb backup`, `gyb restore`, `gyb estimate`, `gyb labels list`) with helpful error messages and safe confirmation prompts before deleting anything.
- **Flexible authentication choices:** Sign in with your web browser (or paste a code on headless/SSH servers) for personal Gmail, or choose modern keyless Google Cloud authentication for Google Workspace domain-wide backups — no static private key files required.
- **Modern network security:** Built-in up-to-date TLS encryption (TLS 1.3 by default), bundled certificate validation, and official signed & verified releases across Windows, macOS, and Linux.
- **Works where your backups live:** Supports incremental backups, Gmail search filters, Google Takeout and Google Vault MBOX imports, Google Workspace Group archives, read-only backup media, and NAS/network shares.

---

## Quick Install

### Windows

Download and run the signed installer (`gyb-<version>-windows-x86_64.exe` or `arm64.exe`) from the [GitHub Releases](https://github.com/GAM-team/got-your-back/releases) page.

### macOS & Linux

Open a terminal and run:

```bash
bash <(
  curl -s -S -L \
    https://raw.githubusercontent.com/GAM-team/got-your-back/main/install-gyb.sh
)
```

To upgrade an existing macOS or Linux install without re-running setup:

```bash
bash <(
  curl -s -S -L \
    https://raw.githubusercontent.com/GAM-team/got-your-back/main/install-gyb.sh
) -l
```

For manual archive installs, installing from Python source, and first-time account setup, see the **[Installation & Setup Guide](docs/installation.md)**.

---

## Quick Examples

```bash
# 1. Estimate mailbox size without creating any backup files
gyb estimate --email you@gmail.com

# 2. Back up your entire mailbox (saved to ./GYB-GMail-Backup-you@gmail.com)
gyb backup --email you@gmail.com

# 3. Back up only important or starred messages to a custom folder
gyb backup --email you@gmail.com \
  --search "is:important OR is:starred" \
  --folder ./important-mail

# 4. Restore a backup into the same or a different mailbox
gyb restore --email you@gmail.com --folder ./GYB-GMail-Backup-you@gmail.com

# 5. Google Workspace admin: back up a user mailbox with a service account
gyb backup --email user@yourdomain.com --service-account
```

---

## Documentation

| Guide | What You'll Find |
| :--- | :--- |
| **[What's New in GYB 2](docs/whats-new-in-v2.md)** | Top new features, performance & reliability wins, HTML reports, network storage, and security upgrades |
| **[Installation & Setup Guide](docs/installation.md)** | Windows, macOS, Linux, and Python installs; upgrading; first-time personal Gmail and Google Workspace Admin setup |
| **[Workspace Service Accounts](docs/workspace-service-accounts.md)** | Keyless options for Google Workspace admins: `gcloud`, GCP VMs, Workload Identity Federation, quick local-key OIDC WIF for cron servers, and static-key fallback |
| **[User Guide & Workflows](docs/usage.md)** | Backups, restores, Gmail search filters, Google Takeout & Vault MBOX restores, Workspace Groups, HTML reports, and NAS/network drives |
| **[Command & Options Reference](docs/commands.md)** | Complete source of truth for every subcommand, CLI flag, environment variable, config file, and exit code |
| **[Migrating from GYB 1.x](docs/migrating.md)** | Side-by-side 1.9x → 2 command table, automatic database & token upgrades, and service account migration |
| **[Troubleshooting](docs/troubleshooting.md)** | Fixing common authentication, proxy/firewall, storage, and restore errors |
| **[Verifying Official Builds](docs/verifying-builds.md)** | Confirming your GYB download is official using GitHub attestations, Apple notarization, and Windows code signatures |
| **[Contributing](docs/contributing.md)** | Developer setup, coding standards, and running the test suite |

---

## Community & Support

- **Questions & Discussion:** [GYB Google Group](https://groups.google.com/g/got-your-back)
- **Bug Reports & Releases:** [GitHub Repository](https://github.com/GAM-team/got-your-back)
- **License:** [Apache-2.0](LICENSE) — created by Jay Lee (`jay0lee@gmail.com`) and the GAM-team contributors.
