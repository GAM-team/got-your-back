# Verifying a GYB Build is Legitimate and Official

It is important to confirm you are running an official GYB release that has not been tampered with. Official releases from [GAM-team/got-your-back](https://github.com/GAM-team/got-your-back/releases) include GitHub build provenance attestations on every platform, Apple Developer ID signatures and notarization on macOS, and Certum Open Source code signing on Windows.

Please report any suspicious files or concerns to the [GYB Google Group](https://groups.google.com/g/got-your-back).

---

## GitHub Attestation (Linux / macOS / Windows)

GitHub [artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds) cryptographically prove that a GYB executable or release package (`.exe`, `.zip`, or `.tar.xz`) was built directly by the `GAM-team/got-your-back` repository and link straight to the GitHub Actions build job that produced it.

1. Install the [GitHub CLI (`gh`)](https://github.com/cli/cli#installation).
2. Sign in with a free GitHub account:
   ```bash
   gh auth login
   ```
3. Verify your downloaded archive or executable:
   ```bash
   gh attestation verify --repo GAM-team/got-your-back --format=json \
     -q ".[].verificationResult.signature.certificate.runInvocationURI" \
     /path/to/gyb
   ```
   *(On Windows, pass `C:\GYB\gyb.exe` or the downloaded `.exe` / `.zip` file.)*
4. An official build prints:
   ```text
   Loaded digest sha256:... for file://gyb-2.2026.1229.2118-windows-x86_64.exe
   Loaded 1 attestation from GitHub API
   ✓ Verification succeeded!

   https://github.com/GAM-team/got-your-back/actions/runs/...
   ```

If you do **not** see `Verification succeeded!`, do not run the file and report it on the [GYB Google Group](https://groups.google.com/g/got-your-back).

---

## macOS Apple Signature and Notarization

### Check the Code Signature

```bash
codesign -dv --verbose=2 /path/to/gyb
```

Verify the output includes:

```text
Authority=Developer ID Application: Jay Lee
Authority=Developer ID Certification Authority
Authority=Apple Root CA
```

### Check Apple Notarization

```bash
spctl -a -vvv -t install /path/to/gyb
```

Verify the output includes:

```text
/path/to/gyb: accepted
source=Notarized Developer ID
origin=Developer ID Application: Jay Lee (GZ85H2DRLM)
```

---

## Windows Code Signing

Official `gyb.exe` binaries and Windows `.exe` installers are signed with a [Certum Open Source code signing certificate](https://shop.certum.eu/open-source-code-signing.html).

### Command Line (PowerShell)

```powershell
Get-AuthenticodeSignature C:\GYB\gyb.exe |
  Format-List -Property Status,StatusMessage,SignerCertificate
```

Confirm that `Status` is `Valid` and `SignerCertificate` shows:

```text
CN="Open Source Developer, James Lee", O=Open Source Developer, L=Plainsboro, S=New Jersey, C=US
```

*(James Lee is Jay Lee's legal name.)*

### Graphical (File Explorer)

Right-click `gyb.exe` or the downloaded `.exe` installer → **Properties** → **Digital Signatures** tab and confirm the signer is **Open Source Developer, James Lee**.
