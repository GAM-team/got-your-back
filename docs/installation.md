# Installation & First-Time Setup

This guide covers installing GYB 2.0, upgrading from a previous version, and completing first-time setup for either personal Gmail or Google Workspace.

> **Upgrading from GYB 1.x?** Read [Migrating from GYB 1.x](../MIGRATING.md) as well — GYB 2.0 uses subcommand syntax and modern service account authentication, while automatically upgrading your existing 1.x backup folders and login tokens.

---

## 1. Install GYB

### Option A: Pre-Built Standalone Releases (Recommended)

Pre-built binaries include everything GYB needs — no separate Python installation required. Download the latest package from the [GitHub Releases](https://github.com/GAM-team/got-your-back/releases) page:

- **Windows:**
  - `gyb-<version>-windows-x86_64.exe` (standard Intel/AMD 64-bit) or `gyb-<version>-windows-arm64.exe` (Windows on ARM) — signed graphical installer that adds `gyb` to your `PATH` and launches initial setup.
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
bash <(
  curl -s -S -L \
    https://raw.githubusercontent.com/GAM-team/got-your-back/main/install-gyb.sh
)
```

This downloads the right archive for your OS and CPU architecture, extracts GYB to `~/bin/gyb`, adds a shell alias, and walks you through initial setup.

#### Manual Archive Extraction

If you downloaded a `.tar.xz` or `.zip` manually:

- **Windows:** Extract the `.zip` (for example to `C:\GYB`) and open Command Prompt or PowerShell in that folder.
- **macOS / Linux:** Extract the archive (for example into `~/bin/gyb`) and optionally add an alias to your shell profile (`~/.zshrc` or `~/.bashrc`):
  ```bash
  echo "alias gyb='~/bin/gyb/gyb'" >> ~/.zshrc
  ```

### Option B: Install from Python Source (Python 3.11–3.14)

GYB 2.0 requires **Python 3.11 or newer** and uses [`uv`](https://docs.astral.sh/uv/) for reproducible installs:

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
  bash <(
    curl -s -S -L \
      https://raw.githubusercontent.com/GAM-team/got-your-back/main/install-gyb.sh
  ) -l
  ```
- **Python source:** Run `git pull && uv sync --locked` (or `uv tool upgrade gyb`).

Your existing settings, saved credentials, and backup folders are preserved across upgrades.

---

## 3. First-Time Setup: Personal Gmail or Single User

Personal Gmail accounts (and individual Google Workspace users authenticating as themselves) use standard browser-based Google OAuth sign-in.

### Step 1: Create Your Google Cloud Project & OAuth Client

Run:

```bash
gyb project create -e you@gmail.com
```

Follow the on-screen prompts. GYB creates a Google Cloud project, enables the required Google APIs, and opens the Google Cloud Console so you can create an OAuth Desktop Client and paste the **Client ID** and **Client Secret** back into GYB (saved as `client_secrets.json` in your GYB config folder).

> **Personal `@gmail.com` Accounts (External OAuth Consent):**
> Google requires non-Workspace projects to be set to **External** user type, which starts in **Testing** mode. While in Testing mode, add your own `@gmail.com` address under **OAuth consent screen → Audience / Test users** so Google lets you sign in. You do **not** need to publish your app publicly.

### Step 2: Sign In and Verify Access

Sign in explicitly (or let your first GYB command prompt automatically):

```bash
gyb auth login -e you@gmail.com
```

On a remote server or SSH session without a local browser, pass `--headless`:

```bash
gyb auth login -e you@gmail.com --headless
```

GYB prints a direct Google sign-in URL and lets you paste the redirect URL or authorization code back into the terminal.

Run a quick read-only check to confirm everything works without downloading any mail yet:

```bash
gyb estimate -e you@gmail.com
```

> **Note on Gmail Quota vs. `gyb estimate`:** By default, `gyb estimate` checks your normal mailbox (`All Mail`) and skips Spam and Trash, even though Spam and Trash count toward Gmail's web quota display. Pass `--spam-trash` to include them.

---

## 4. First-Time Setup: Google Workspace Admins

Google Workspace administrators can back up and restore any user's mailbox (including suspended accounts) without needing user passwords by using a **Google Cloud Service Account** with **Domain-Wide Delegation (DwD)**.

### Step 1: Create a Project and Service Account

Run:

```bash
gyb project create -e admin@yourdomain.com
```

GYB creates a Google Cloud project, enables the required APIs, creates a service account (with **no static JSON key file** written to disk), grants your admin account permission to impersonate it, and saves the project & service account details to `config.toml`.

### Step 2: Choose How GYB Authenticates to Google Cloud

GYB 2.0 supports flexible Google Cloud **Application Default Credentials (ADC)** so you can pick the safest authentication option for your environment:

- **Local workstation (recommended — keyless):** Install the [Google Cloud CLI (`gcloud`)](https://cloud.google.com/sdk/docs/install) and sign in with service-account impersonation:
  ```bash
  gcloud auth application-default login \
    --impersonate-service-account=gyb-sa@<your-project-id>.iam.gserviceaccount.com
  ```
- **Automated CI/CD (keyless, e.g. GitHub Actions):** Use `google-github-actions/auth@v3` with Workload Identity Federation (`create_credentials_file: true`, `export_environment_variables: true`).
- **Google Cloud VMs / Cloud Run / GKE:** Attach the service account directly to your VM or workload; GYB detects it automatically.
- **Standard `gcloud` login without impersonation flag:** Run `gcloud auth application-default login` and pass `--service-account-email <sa@...>` (or let GYB read it from `config.toml`).
- **Existing service account JSON key file:** Point the standard environment variable at your key file:
  ```bash
  export GOOGLE_APPLICATION_CREDENTIALS="/path/to/oauth2service.json"
  ```

### Step 3: Authorize and Verify Domain-Wide Delegation

Run:

```bash
gyb check-service-account -e user@yourdomain.com -s
```

If Domain-Wide Delegation is not yet authorized, GYB prints a Google Workspace Admin Console link (`https://admin.google.com/ac/owl/domainwidedelegation`) with your Client ID and required scopes ready to authorize:

- `https://mail.google.com/`
- `https://www.googleapis.com/auth/apps.groups.migration`
- `https://www.googleapis.com/auth/drive.appdata`
- `https://www.googleapis.com/auth/userinfo.email`

Click **Authorize** in the Admin Console, wait a minute or two for propagation, and re-run `gyb check-service-account -e user@yourdomain.com -s` until it prints `All scopes passed!`.

> **Security Warning:** Domain-Wide Delegation grants powerful access across your Workspace domain. Only run service-account commands on trusted machines. For backup-only environments that should never modify mail, create a **separate dedicated service account** authorized only for `https://www.googleapis.com/auth/gmail.readonly`, `drive.appdata`, and `userinfo.email`, and verify it with `gyb check-service-account -e user@yourdomain.com -s --readonly`.

### Step 4: Run Commands with `-s`

```bash
gyb backup -e user@yourdomain.com -s
```

---

## 5. Where GYB Stores Configuration

GYB resolves your configuration directory in this order:

1. `--config-dir PATH` (or legacy `--config-folder PATH`)
2. `GYB_CONFIG_DIR` environment variable
3. **Portable binary folder:** If you run a pre-built GYB binary from a directory that already contains GYB config files (`client_secrets.json`, `config.toml`, `*.cfg`, `oauth2service.json`, `nobrowser.txt`, `noupdatecheck.txt`, or `extra-args.txt`), GYB uses that directory automatically.
4. **Default OS location:**
   - **macOS & Linux:** `~/.config/gyb` (or `$XDG_CONFIG_HOME/gyb`)
   - **Windows:** `%APPDATA%\gyb`

Run `gyb auth status -e you@gmail.com` at any time to see the exact config directory, active project, and login state GYB is using.
