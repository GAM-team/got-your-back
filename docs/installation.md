# Installation & First-Time Setup

This guide covers installing GYB 2, upgrading from a previous version, and completing first-time setup for either personal Gmail or Google Workspace.

> **Upgrading from GYB 1.x?** Read [Migrating from GYB 1.x](migrating.md) as well — GYB 2 uses subcommand syntax and modern service account authentication, while automatically upgrading your existing 1.x backup folders and login tokens.

---

## 1. Install GYB

### Option A: Pre-Built Standalone Releases (Recommended)

Pre-built binaries include everything GYB needs — no separate Python installation required. Download the latest package from the [GitHub Releases](https://github.com/GAM-team/got-your-back/releases) page:

- **Windows:**
  - `gyb-<version>-windows-x86_64.exe` (standard Intel/AMD 64-bit) or `gyb-<version>-windows-arm64.exe` (Windows on ARM) — signed graphical installer that adds `gyb` to your `PATH`, enables PowerShell tab completion, and launches initial setup.
  - Portable `.zip` archives are also available if you prefer to extract GYB manually.
- **macOS (Apple Silicon, macOS 15 Sequoia or newer):**
  - `gyb-<version>-macos-aarch64.tar.xz` — signed and Apple notarized.
  - *(On older macOS versions or Intel Macs, install from Python source below.)*
- **Linux (`x86_64` and `aarch64`):**
  - `gyb-<version>-linux-<arch>-glibc*.tar.xz` for modern Linux distributions.
  - `gyb-<version>-linux-<arch>-legacy.tar.xz` (self-contained static build) for older Linux distributions.

#### Quick Install Script (macOS & Linux)

Open a terminal and run:

```bash
bash <(curl -s -S -L https://git.io/gyb-install)
```

This downloads the right archive for your OS and CPU architecture, extracts GYB to `~/bin/gyb`, adds `gyb` to your `PATH`, enables shell tab completion (`zsh`, `bash`, and `fish`), and walks you through initial setup.

#### Manual Archive Extraction & Tab Completion

If you downloaded a `.tar.xz` or `.zip` manually (or installed from Python source):

- **Windows:** Extract the `.zip` (for example to `C:\GYB`), add `C:\GYB` to your `PATH`, and run `gyb completion install` in PowerShell to enable tab completion *(if PowerShell blocks profile scripts on a fresh Windows install, run `Set-ExecutionPolicy RemoteSigned -Scope CurrentUser` once)*.
- **macOS / Linux:** Extract the archive (for example into `~/bin/gyb`), add it to `PATH`, and enable tab completion:
  ```bash
  echo 'export PATH="$PATH:$HOME/bin/gyb"' >> ~/.zshrc
  ~/bin/gyb/gyb completion install
  ```

### Option B: Install from Python Source (Python 3.11–3.14)

GYB 2 requires **Python 3.11 or newer** and uses [`uv`](https://docs.astral.sh/uv/) for reproducible installs:

```bash
git clone https://github.com/GAM-team/got-your-back.git
cd got-your-back

# Run inside the project virtual environment
uv sync --locked
uv run gyb --version

# Or install globally as a uv tool
uv tool install .
gyb --version
```

### Verify Your Installation

```bash
gyb --version
```

This prints your GYB version, Python runtime, and verifies secure TLS connectivity to Gmail. To confirm your binary is an official, unmodified release, see [Verifying Official Builds](verifying-builds.md).

---

## 2. Upgrading GYB

- **Windows:** Run the new `.exe` installer (it cleanly upgrades existing installs, including older `.msi` installs), or extract the new `.zip` over your existing GYB folder.
- **macOS & Linux (installer script):** Run with `-l` to update the binary without re-running project setup:
  ```bash
  bash <(curl -s -S -L https://git.io/gyb-install) -l
  ```
- **Python source:** Run `git pull && uv sync --locked` (or `uv tool upgrade gyb`).

Your existing settings, saved credentials, and backup folders are preserved across upgrades.

---

## 3. First-Time Setup: Personal Gmail or Single User

Personal Gmail accounts (and individual Google Workspace users authenticating as themselves) use standard browser-based Google OAuth sign-in.

### Step 1: Create Your Google Cloud Project & OAuth Client

Run:

```bash
gyb project create --email you@gmail.com
```

Follow the on-screen prompts. GYB creates a Google Cloud project, enables the required Google APIs, and opens the Google Cloud Console so you can create an OAuth Desktop Client and paste the **Client ID** and **Client Secret** back into GYB (saved as `client_secrets.json` in your GYB config folder).

> **Personal `@gmail.com` Accounts (External OAuth Consent):**
> On a new project, open **Google Auth Platform → Audience**, click **Get started** to configure your app (`External`), and add your own `@gmail.com` address under **Test users** so Google lets you sign in. You do **not** need to publish your app publicly.

### Step 2: Sign In and Verify Access

Sign in explicitly (or let your first GYB command prompt automatically):

```bash
gyb auth login --email you@gmail.com
```

On a remote server or SSH session without a local browser, pass `--headless`:

```bash
gyb auth login --email you@gmail.com --headless
```

GYB prints a direct Google sign-in URL and lets you paste the redirect URL or authorization code back into the terminal.

Run a quick read-only check to confirm everything works without downloading any mail yet:

```bash
gyb estimate --email you@gmail.com
```

> **Note on Gmail Quota vs. `gyb estimate`:** By default, `gyb estimate` checks your normal mailbox (`All Mail`) and skips Spam and Trash, even though Spam and Trash count toward Gmail's web quota display. Pass `--spam-trash` to include them.

---

## 4. First-Time Setup: Google Workspace Admins

Google Workspace administrators can back up and restore any user's mailbox (including suspended accounts) without needing user passwords by using a **Google Cloud Service Account** with **Domain-Wide Delegation (DwD)**.

### Step 1: Create a Project and Service Account

Run:

```bash
gyb project create --email admin@yourdomain.com
```

GYB creates a Google Cloud project, enables the required APIs, creates a service account (with **no static JSON key file** written to disk), grants your admin account permission to impersonate it, and saves the project & service account details to `config.toml`.

### Step 2: Choose How GYB Authenticates to Google Cloud

GYB 2 supports Google Cloud **Application Default Credentials (ADC)** so you can pick the right authentication method for interactive workstations vs. unattended backup servers:

- **Admin workstation (interactive):**
  ```bash
  gcloud auth application-default login \
    --impersonate-service-account=gyb-sa@<your-project-id>.iam.gserviceaccount.com
  ```
  *(Note: If your organization requires periodic `gcloud` re-authentication, don't use this on unattended cron servers — use one of the headless server options below instead.)*
- **Google Cloud VMs / Cloud Run / GKE:** Attach `gyb-sa@<your-project-id>.iam.gserviceaccount.com` directly to the VM or workload.
- **Unattended on-prem / cloud / CI servers (keyless):** Use Workload Identity Federation — including a **5-step local-key OIDC shortcut** for standalone servers without an enterprise IdP.
- **Last resort (static JSON key):** Export `GOOGLE_APPLICATION_CREDENTIALS="/secure/path/oauth2service.json"`.

See **[Workspace Service Accounts & Keyless Authentication](workspace-service-accounts.md)** for step-by-step instructions for every option.

### Step 3: Authorize and Verify Domain-Wide Delegation

Run:

```bash
gyb check-service-account --email user@yourdomain.com --service-account
```

If Domain-Wide Delegation is not yet authorized, GYB prints a Google Workspace Admin Console link (`https://admin.google.com/ac/owl/domainwidedelegation`) with your Client ID and required scopes ready to authorize:

- `https://mail.google.com/`
- `https://www.googleapis.com/auth/apps.groups.migration`
- `https://www.googleapis.com/auth/drive.appdata`
- `https://www.googleapis.com/auth/userinfo.email`

Click **Authorize** in the Admin Console, wait a minute or two for propagation, and re-run `gyb check-service-account --email user@yourdomain.com --service-account` until it prints `All scopes passed!`.

> **Security Warning:** Domain-Wide Delegation grants powerful access across your Workspace domain. Only run service-account commands on trusted machines. For backup-only environments that should never modify mail, create a **separate dedicated service account** authorized only for `https://www.googleapis.com/auth/gmail.readonly`, `drive.appdata`, and `userinfo.email`, and verify it with `gyb check-service-account --email user@yourdomain.com --service-account --readonly`.

### Step 4: Run Commands with `--service-account`

```bash
gyb backup --email user@yourdomain.com --service-account
```

---

## 5. Where GYB Stores Configuration

By default, GYB stores credentials and `config.toml` in `~/.config/gyb` (macOS & Linux) or `%APPDATA%\gyb` (Windows), and pre-built binaries automatically keep using an existing portable folder if config files are already beside the executable.

Run `gyb auth status --email you@gmail.com` to see the exact paths GYB is using. For the full resolution order, environment variables, and optional control files, see [Configuration & Control Files](commands.md#configuration--control-files).
