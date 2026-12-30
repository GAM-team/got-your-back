# Google Workspace Service Account & Keyless Authentication Guide

Google Workspace administrators use a **Google Cloud Service Account** with **Domain-Wide Delegation (DwD)** to back up, restore, and inspect user mailboxes (including suspended accounts) without needing user passwords.

GYB 2 authenticates service accounts through standard Google Cloud **Application Default Credentials (ADC)**. Choose the option below that matches where GYB runs.

---

## Which Option Should You Use?

| Environment | Best Option | Keyless? | Unattended / Cron Safe? |
| :--- | :--- | :---: | :---: |
| **Admin laptop / interactive CLI** | [Option 1: `gcloud` Impersonation](#option-1-admin-workstation--gcloud-impersonation) | Yes | No *(subject to org `gcloud` re-auth policy)* |
| **Google Cloud VM / Cloud Run / GKE** | [Option 2: Attached Service Account](#option-2-google-cloud-vm--cloud-run--gke) | Yes | Yes |
| **AWS, Azure, GitHub Actions, Okta, K8s** | [Option 3: Native Workload Identity Federation](#option-3-cloud--ci--enterprise-idp-workload-identity-federation) | Yes | Yes |
| **Standalone Linux/macOS/Windows server (no IdP)** | [Option 4: Quick Local-Key OIDC WIF](#option-4-standalone-servers--quick-local-key-oidc-wif) | No GCP SA key | Yes *(works even when GCP blocks SA keys)* |
| **Legacy fallback (last resort)** | [Option 5: Static `oauth2service.json` Key](#option-5-last-resort--static-service-account-key-file) | No | Yes |

> **Why not use Option 1 (`gcloud` login) on a headless backup server?**
> Many Google Workspace organizations enforce Google Cloud session length policies (for example, requiring interactive browser re-authentication every 12 hours or 7 days). When that timer expires, scheduled cron jobs fail until a human signs in again. For unattended servers, use **Option 2**, **Option 3**, or **Option 4**.

---

## Prerequisite: Create Your Project & Service Account

If you haven't created a GYB Google Cloud project yet, run this once from an admin machine:

```bash
gyb project create --email admin@yourdomain.com
```

This creates your project (`gyb-xxxx`), enables the required APIs, creates `gyb-sa@gyb-xxxx.iam.gserviceaccount.com` (without generating any downloadable key), and saves your project settings to `config.toml`.

---

## Option 1: Admin Workstation — `gcloud` Impersonation

Best when an admin runs GYB interactively from their workstation.

1. Install the [Google Cloud CLI (`gcloud`)](https://cloud.google.com/sdk/docs/install) and sign in with service-account impersonation:
   ```bash
   gcloud auth application-default login \
     --impersonate-service-account=gyb-sa@<project-id>.iam.gserviceaccount.com
   ```
2. Verify Domain-Wide Delegation (see [Authorize Domain-Wide Delegation](#authorize-domain-wide-delegation) below):
   ```bash
   gyb check-service-account --email user@yourdomain.com --service-account
   ```

*(If you created your service account manually outside `gyb project create`, grant yourself `roles/iam.serviceAccountTokenCreator` on that service account first.)*

---

## Option 2: Google Cloud VM / Cloud Run / GKE

If your backup server runs on Google Cloud, you don't need **any** credential files or `gcloud` logins:

1. Attach `gyb-sa@<project-id>.iam.gserviceaccount.com` as the VM's or Cloud Run job's service account (with the `cloud-platform` access scope on Compute Engine).
2. Ensure the service account has `roles/iam.serviceAccountTokenCreator` on itself so it can sign Domain-Wide Delegation tokens (`gyb project create` sets this automatically):
   ```bash
   gcloud iam service-accounts add-iam-policy-binding \
     gyb-sa@<project-id>.iam.gserviceaccount.com \
     --member="serviceAccount:gyb-sa@<project-id>.iam.gserviceaccount.com" \
     --role="roles/iam.serviceAccountTokenCreator"
   ```
3. Run GYB directly — ADC discovers the attached service account automatically:
   ```bash
   gyb backup --email user@yourdomain.com --service-account
   ```

---

## Option 3: Cloud / CI / Enterprise IdP Workload Identity Federation

If GYB runs on **AWS** (EC2/ECS IAM role), **Azure** (Managed Identity), **GitHub Actions**, **GitLab CI**, **Kubernetes**, or behind **Okta / Entra ID / ADFS**, federate that platform's native identity to `gyb-sa@<project-id>.iam.gserviceaccount.com`:

- **GitHub Actions:** Use `google-github-actions/auth@v3` with `workload_identity_provider`, `service_account`, `create_credentials_file: true`, and `export_environment_variables: true`.
- **AWS / Azure / OIDC IdP:** Follow Google's [Workload Identity Federation guide](https://cloud.google.com/iam/docs/workload-identity-federation-with-other-clouds) to generate a credential config file with `gcloud iam workload-identity-pools create-cred-config`, point `GOOGLE_APPLICATION_CREDENTIALS` at that file, and ensure `gyb-sa` has `roles/iam.serviceAccountTokenCreator` on itself (as shown in Option 2).

---

## Option 4: Standalone Servers — Quick Local-Key OIDC WIF

Have an on-prem Linux/macOS/Windows backup server, NAS VM, or cron box **without** an enterprise OIDC provider — and don't want `gcloud` re-auth prompts or GCP service account keys?

Google Cloud Workload Identity Federation lets you upload a **single public key (`jwks.json`)** directly to a WIF OIDC provider. No public web server, no cloud bucket, and no external IdP required:

- **Works even when GCP Org Policy blocks service account key creation** (`iam.disableServiceAccountKeyCreation`).
- **Never prompts for `gcloud` re-authentication** — GYB mints short-lived 1-hour tokens locally on demand, even across multi-hour backups.
- **Instant cloud revocation** — disable or delete the WIF provider in GCP Console at any time.

### One-Time Setup (5 Steps)

#### 1. Generate a local RSA key and `jwks.json` on the backup server

```bash
mkdir -p "$HOME/.config/gyb/wif"
chmod 700 "$HOME/.config/gyb/wif"

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -out "$HOME/.config/gyb/wif/gyb-wif.key"
chmod 600 "$HOME/.config/gyb/wif/gyb-wif.key"

python3 - <<'PY'
import base64, json, os, subprocess
from pathlib import Path

wif_dir = Path.home() / ".config/gyb/wif"
mod = subprocess.check_output(
    ["openssl", "rsa", "-in", str(wif_dir / "gyb-wif.key"), "-pubout", "-modulus", "-noout"],
    text=True,
).strip().split("=", 1)[1]
n = base64.urlsafe_b64encode(bytes.fromhex(mod)).rstrip(b"=").decode("ascii")
jwks = {"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "gyb-key-1", "n": n, "e": "AQAB"}]}
(wif_dir / "jwks.json").write_text(json.dumps(jwks, indent=2) + "\n")
PY
```

*(The private key `gyb-wif.key` never leaves your backup server. Only `jwks.json` is uploaded to Google Cloud in Step 2.)*

#### 2. Create the Workload Identity Pool & OIDC Provider in Google Cloud

Run these `gcloud` commands from any admin machine (copying `jwks.json` over if `gcloud` isn't on the backup server):

```bash
PROJECT_ID="gyb-xxxx"   # Your GYB GCP project ID
SA_EMAIL="gyb-sa@${PROJECT_ID}.iam.gserviceaccount.com"
PROJECT_NUMBER=$(gcloud projects describe "$PROJECT_ID" --format="value(projectNumber)")

gcloud services enable iam.googleapis.com iamcredentials.googleapis.com sts.googleapis.com \
  --project="$PROJECT_ID"

gcloud iam workload-identity-pools create gyb-pool \
  --location="global" \
  --display-name="GYB Backup Pool" \
  --project="$PROJECT_ID"

gcloud iam workload-identity-pools providers create-oidc gyb-local \
  --location="global" \
  --workload-identity-pool="gyb-pool" \
  --issuer-uri="https://gyb-local.internal" \
  --jwk-json-path="$HOME/.config/gyb/wif/jwks.json" \
  --attribute-mapping="google.subject=assertion.sub" \
  --attribute-condition="assertion.sub == 'gyb-backup-host'" \
  --project="$PROJECT_ID"
```

#### 3. Allow the WIF identity to use your GYB service account

```bash
gcloud iam service-accounts add-iam-policy-binding "$SA_EMAIL" \
  --project="$PROJECT_ID" \
  --role="roles/iam.workloadIdentityUser" \
  --member="principal://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/gyb-pool/subject/gyb-backup-host"

gcloud iam service-accounts add-iam-policy-binding "$SA_EMAIL" \
  --project="$PROJECT_ID" \
  --role="roles/iam.serviceAccountTokenCreator" \
  --member="serviceAccount:${SA_EMAIL}"
```

#### 4. Create the local token signer script & WIF config file on the backup server

Create `$HOME/.config/gyb/wif/mint-jwt.sh` (`chmod 700`), which uses `openssl` to sign a 1-hour JWT whenever GYB requests credentials:

```bash
cat <<'EOF' > "$HOME/.config/gyb/wif/mint-jwt.sh"
#!/usr/bin/env bash
set -euo pipefail
KEY_FILE="$HOME/.config/gyb/wif/gyb-wif.key"
AUDIENCE="${GOOGLE_EXTERNAL_ACCOUNT_AUDIENCE}"
NOW=$(date +%s)
EXP=$((NOW + 3600))
b64url() { openssl base64 -e -A | tr '+/' '-_' | tr -d '='; }
HDR=$(printf '{"alg":"RS256","typ":"JWT","kid":"gyb-key-1"}' | b64url)
PAY=$(printf '{"iss":"https://gyb-local.internal","sub":"gyb-backup-host","aud":"%s","iat":%d,"exp":%d}' "$AUDIENCE" "$NOW" "$EXP" | b64url)
SIG=$(printf '%s.%s' "$HDR" "$PAY" | openssl dgst -sha256 -sign "$KEY_FILE" -binary | b64url)
printf '{"version":1,"success":true,"token_type":"urn:ietf:params:oauth:token-type:jwt","id_token":"%s.%s.%s","expiration_time":%d}\n' "$HDR" "$PAY" "$SIG" "$EXP"
EOF
chmod 700 "$HOME/.config/gyb/wif/mint-jwt.sh"
```

Generate `$HOME/.config/gyb/wif/wif-config.json`:

```bash
gcloud iam workload-identity-pools create-cred-config \
  "projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/gyb-pool/providers/gyb-local" \
  --service-account="$SA_EMAIL" \
  --executable-command="$HOME/.config/gyb/wif/mint-jwt.sh" \
  --output-file="$HOME/.config/gyb/wif/wif-config.json"
```

<details>
<summary><strong>Windows Server (PowerShell) equivalent for Step 4</strong></summary>

Save `C:\GYB\wif\mint-jwt.ps1` (after generating `gyb-wif.key` with OpenSSL or Git Bash) and pass `--executable-command="powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\GYB\wif\mint-jwt.ps1"` to `create-cred-config`:

```powershell
$ErrorActionPreference = "Stop"
$pem = Get-Content -Raw "C:\GYB\wif\gyb-wif.key"
$rsa = [System.Security.Cryptography.RSA]::Create()
$rsa.ImportFromPem($pem)
function ConvertTo-B64Url([byte[]]$b) { [Convert]::ToBase64String($b).TrimEnd('=').Replace('+','-').Replace('/','_') }
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$exp = $now + 3600
$hdr = ConvertTo-B64Url ([Text.Encoding]::UTF8.GetBytes('{"alg":"RS256","typ":"JWT","kid":"gyb-key-1"}'))
$payObj = @{ iss="https://gyb-local.internal"; sub="gyb-backup-host"; aud=$env:GOOGLE_EXTERNAL_ACCOUNT_AUDIENCE; iat=$now; exp=$exp } | ConvertTo-Json -Compress
$pay = ConvertTo-B64Url ([Text.Encoding]::UTF8.GetBytes($payObj))
$sig = ConvertTo-B64Url ($rsa.SignData([Text.Encoding]::ASCII.GetBytes("$hdr.$pay"), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1))
@{ version=1; success=$true; token_type="urn:ietf:params:oauth:token-type:jwt"; id_token="$hdr.$pay.$sig"; expiration_time=$exp } | ConvertTo-Json -Compress
```
</details>

#### 5. Test & schedule in `cron` / `systemd`

Set two environment variables whenever invoking `gyb`:

```bash
export GOOGLE_APPLICATION_CREDENTIALS="$HOME/.config/gyb/wif/wif-config.json"
export GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES="1"

gyb check-service-account --email user@yourdomain.com --service-account
```

To **revoke access immediately** from Google Cloud without touching the server, disable the provider:

```bash
gcloud iam workload-identity-pools providers update-oidc gyb-local \
  --location="global" --workload-identity-pool="gyb-pool" \
  --disabled --project="$PROJECT_ID"
```

---

## Option 5: Last Resort — Static Service Account Key File

Use a downloadable JSON service account key (`oauth2service.json`) **only** when Options 1–4 are not feasible and your organization permits user-managed service account keys.

> **Security Warning:** Static service account JSON keys do not expire automatically and grant full delegated mailbox access if leaked. Store the file outside your backup directory with `chmod 600` (or restricted Windows ACLs) and rotate it regularly.

GYB 2 never auto-discovers `oauth2service.json` from the working directory — point `GOOGLE_APPLICATION_CREDENTIALS` at the file explicitly:

```bash
# macOS / Linux
export GOOGLE_APPLICATION_CREDENTIALS="/secure/path/oauth2service.json"
gyb check-service-account --email user@yourdomain.com --service-account
```

```powershell
# Windows PowerShell
$env:GOOGLE_APPLICATION_CREDENTIALS="C:\secure\path\oauth2service.json"
gyb check-service-account --email user@yourdomain.com --service-account
```

---

## Authorize Domain-Wide Delegation

Whichever option above you choose, authorize your service account's numeric **Client ID** in the Google Workspace Admin Console once:

- **Full backup, restore, labels & purge:**
  ```bash
  gyb check-service-account --email user@yourdomain.com --service-account
  ```
- **Strictly read-only backup / inspection (`gmail.readonly`):**
  ```bash
  gyb check-service-account --email user@yourdomain.com --service-account --readonly
  ```
  *(Note: Google Workspace cannot enforce read-only access while full `https://mail.google.com/` is authorized on the same Client ID. For a read-only backup server, authorize only the 3 read-only scopes printed by `--readonly`.)*

If scopes are not yet authorized, GYB prints a direct Admin Console link (`https://admin.google.com/ac/owl/domainwidedelegation`) with your Client ID and scopes pre-filled. Click **Authorize**, wait 1–2 minutes, and re-run `gyb check-service-account` until all scopes pass.
