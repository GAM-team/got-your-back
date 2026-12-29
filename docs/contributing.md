# Contributing to Got Your Back (GYB) 2.x

Thank you for contributing to **Got Your Back (GYB)**! This guide explains the development environment, package architecture, quality gates, and testing conventions.

---

## Development Setup

GYB 2.x targets **Python 3.11–3.14** and uses [`uv`](https://docs.astral.sh/uv/) with a locked dependency tree (`uv.lock`) and a 14-day dependency soak policy (`[tool.uv] exclude-newer = "14 days"`).

```bash
git clone https://github.com/GAM-team/got-your-back.git
cd got-your-back
uv sync --locked --dev
```

Run GYB directly from source:

```bash
uv run gyb --version --no-probe
```

---

## Quality Gates

Every pull request must pass all four local checks cleanly (the same gates run in `.github/workflows/ci.yml`):

```bash
uv run ruff check src tests tools
uv run ruff format --check src tests tools
uv run mypy --strict src tests tools/refresh_labellang.py
uv run pyright
uv run pytest tests/unit tests/integration -q
```

---

## Package Architecture & Layering Rules

GYB 2.x is organized as a unidirectional layered package under `src/gyb/`:

| Layer | Modules | Responsibilities |
| :--- | :--- | :--- |
| **CLI (`gyb.cli`)** | `main.py`, `common.py`, `output.py`, `*_cmd.py` | Click argument parsing, global flag merging, TTY progress rendering, exit-code mapping |
| **Actions (`gyb.actions`)** | `_common.py`, `backup.py`, `restore.py`, `restore_group.py`, `export_mbox.py`, `inspect_mailbox.py`, `labels.py`, `maintenance.py`, `purge.py`, `check_sa.py`, `project.py` | End-to-end command orchestration, resume handling, HTML report assembly |
| **API (`gyb.api`)** | `transport.py`, `rate_limit.py`, `concurrency.py`, `gmail.py`, `groups.py`, `drive.py`, `cloud_setup.py` | `modern-httplib2` HTTP/2 transport, BoringSSL/TLS probing, AIMD rate limiting, 3-tier Gmail import framing |
| **Auth (`gyb.auth`)** | `oauth.py`, `adc.py`, `scopes.py`, `store.py` | S256 PKCE 3LO OAuth, keyless ADC + IAM `signJwt` Domain-Wide Delegation, atomic `0600` token store |
| **Storage (`gyb.storage`)** | `base.py`, `sqlite_repo.py`, `migrations.py`, `resume.py`, `mbox.py`, `mime.py`, `labels.py`, `labellang.py` | Strict `v200` WAL SQLite storage, verified 1.9x `.v1.bak` migrations, streaming `MboxReader`, opt-in MIME `--cleanup`, localized label sanitization |
| **Core / Cross-Cutting** | `config/`, `exceptions.py`, `formatting.py`, `logging_config.py`, `reporting.py`, `update_check.py` | Paths, TOML config, deterministic exit codes, secret-redacting logging, HTML5 run reports, non-blocking update check |

### Key Architectural Invariants
- **Strict upward-import ban:** Lower layers (`api/`, `auth/`, `storage/`, `config/`, `reporting.py`) must **never** import from `gyb.cli`.
- **Zero MIME parsing on normal restores:** Raw `.eml`/`.mbox` bytes are uploaded untouched unless the user explicitly opts into `--cleanup` (and `--subject-prefix` edits headers only).
- **Non-destructive storage migrations:** Upgrades from GYB 1.9x SQLite (`v3–v6`) always create and `PRAGMA quick_check`-verify `msg-db.sqlite.v1.bak` before migrating in a single `BEGIN IMMEDIATE` transaction; `--read-only` never touches the source directory.
- **No static service account keys:** `gyb project create` configures keyless IAM impersonation (`roles/iam.serviceAccountTokenCreator`) and never calls `serviceAccounts.keys.create`.
- **Immutable test fixtures:** Never modify files under `tests/samples/` during tests — copy them into `tmp_path` first (enforced by CI).

---

## Testing Strategy

1. **Unit tests (`tests/unit/`):** Fast, isolated tests covering CLI parsing, auth, rate limiting, SQLite migrations, MBOX/MIME handling, label sanitization, and HTML reporting.
2. **Local HTTP mock integration tests (`tests/integration/`):** Exercise real `modern-httplib2` connections, `googleapiclient` discovery, concurrent HTTP/2 streams, resumable uploads, and TCP resets against the in-process `MockGoogleServer` (`127.0.0.1`).
3. **Live Google Workspace E2E tests (`tests/live/test_live_workspace.py`):** Gated behind `GYB_LIVE_TESTS=1` (skipped by default locally). In GitHub Actions, runs against isolated Workspace test mailboxes via keyless OIDC Workload Identity Federation across both Python source (`ci.yml`) and compiled PyInstaller binaries (`build.yml`).

---

## Dependency Updates & Label Refresh Automation

- **Dependencies:** `.github/workflows/update-deps.yml` runs daily to pin direct dependencies in `pyproject.toml` and refresh `uv.lock` while honoring the 14-day soak window (`modern-httplib2` exempt).
- **Localized & reserved Gmail labels:** `.github/workflows/refresh-labellang.yml` runs monthly via `tools/refresh_labellang.py` to discover new localized Gmail system/reserved labels and open a PR automatically.
