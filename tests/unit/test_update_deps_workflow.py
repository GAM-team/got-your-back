"""Unit tests verifying 14-day soak config, PyInstaller spec, and GitHub Actions workflows."""

from __future__ import annotations

import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_pyproject_enforces_14_day_soak_and_exact_pins() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    uv_cfg = pyproject["tool"]["uv"]
    assert uv_cfg["exclude-newer"] == "14 days"
    assert uv_cfg["exclude-newer-package"]["modern-httplib2"] is False

    runtime_deps: list[str] = pyproject["project"]["dependencies"]
    dev_deps: list[str] = pyproject["dependency-groups"]["dev"]
    assert len(runtime_deps) >= 7
    assert len(dev_deps) >= 5

    for dep in [*runtime_deps, *dev_deps]:
        assert "==" in dep, f"Dependency must be pinned with '==': {dep}"

    wheel_cfg = pyproject["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert wheel_cfg["packages"] == ["src/gyb"]
    assert (REPO_ROOT / "src" / "gyb" / "cacerts.pem").is_file()


def test_update_deps_workflow_contract() -> None:
    workflow_path = REPO_ROOT / ".github" / "workflows" / "update-deps.yml"
    assert workflow_path.is_file()
    content = workflow_path.read_text(encoding="utf-8")

    assert "cron: '0 0 * * *'" in content
    assert "workflow_dispatch:" in content
    assert "contents: write" in content
    assert "pull-requests: write" in content
    assert "exclude-newer" in content
    assert "uv lock" in content
    assert "git diff --quiet pyproject.toml uv.lock" in content
    assert "uv sync --locked --dev" in content
    assert "pytest tests/unit" in content
    assert "chore/update-deps" in content
    assert "gh pr list" in content
    assert "gh pr create" in content


def test_ci_workflow_covers_lint_types_python_matrix_and_wif_live_tests() -> None:
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    assert ci_path.is_file()
    content = ci_path.read_text(encoding="utf-8")

    for required in (
        "uv lock --check",
        "ruff check src tests tools",
        "ruff format --check src tests tools",
        "uv run pyright",
        "mypy --strict src tests tools/refresh_labellang.py",
        "ubuntu-latest",
        "macos-15",
        "windows-latest",
        '"3.11"',
        '"3.12"',
        '"3.13"',
        '"3.14"',
        "pytest tests/unit tests/integration",
        "--cov-fail-under=90",
        "id-token: write",
        "google-github-actions/auth@v3",
        "vars.GYB_WIF_PROVIDER",
        "vars.GYB_WIF_SERVICE_ACCOUNT",
        "create_credentials_file: true",
        "export_environment_variables: true",
        "secrets.PASSCODE",
        "tests/live/test_live_workspace.py",
        "if: always()",
    ):
        assert required in content, f"Missing '{required}' in ci.yml"

    assert "--action" not in content
    assert "gyb.py" not in content
    # L-shaped matrix: macOS and Windows run only latest Python
    assert content.count("os: ubuntu-latest") == 4
    assert content.count("os: macos-15") == 1
    assert content.count("os: windows-latest") == 1


def test_build_workflow_uses_boringssl_verifies_zero_openssl_leaks_and_wif() -> None:
    build_path = REPO_ROOT / ".github" / "workflows" / "build.yml"
    assert build_path.is_file()
    content = build_path.read_text(encoding="utf-8")

    for required in (
        "paths-ignore:",
        "group: gyb-build-${{ github.ref }}",
        "cancel-in-progress: false",
        "release_type:",
        "default: draft",
        "- draft",
        "- prerelease",
        "- release",
        "- none",
        "prepare:",
        "2.$(date -u +'%Y.%m%d.%H%M')",
        'release_tag="v${gyb_version}"',
        "STAMP_GYB_VERSION",
        "EXPECTED_GYB_VERSION",
        "macos-15",
        "jay0lee/python-boringssl-latest@v1",
        "steps.setup-python.outputs.python-version",
        "steps.setup-python.outputs.boringssl-version",
        "BoringSSL",
        "Analysis-00.toc",
        "libssl",
        "libcrypto",
        "google-github-actions/auth@v3",
        "vars.GYB_WIF_PROVIDER",
        "vars.GYB_WIF_SERVICE_ACCOUNT",
        "tests/live/test_live_workspace.py",
        "GYB_ITEST_BIN",
        "secrets.PASSCODE",
        "if: always()",
        "github.event_name == 'workflow_dispatch' && inputs.release_type != 'none'",
        'tag_name: "${{ needs.prepare.outputs.release_tag }}"',
        "draft: ${{ inputs.release_type == 'draft' }}",
        "prerelease: ${{ inputs.release_type == 'prerelease' }}",
    ):
        assert required in content, f"Missing '{required}' in build.yml"

    assert "python-openssl-latest" not in content
    assert "requirements.txt" not in content
    assert "--action" not in content
    assert "backup-chat" not in content
    assert "macos-latest" not in content
    assert "macos-26" not in content


def test_pyinstaller_spec_targets_v2_entrypoint_and_bundles_metadata() -> None:
    spec_path = REPO_ROOT / "tools" / "packaging" / "gyb.spec"
    assert spec_path.is_file()
    content = spec_path.read_text(encoding="utf-8")

    for required in (
        "src/gyb/__init__.py",
        "src/gyb/__main__.py",
        'pathex=[str(REPO_ROOT / "src")]',
        '(str(REPO_ROOT / "src/gyb/cacerts.pem"), ".")',
        'copy_metadata("google-api-python-client")',
        'copy_metadata("modern-httplib2")',
        'copy_metadata("click")',
    ):
        assert required in content, f"Missing '{required}' in gyb.spec"

    assert "gyb.py" not in content


def test_live_workspace_suite_skips_cleanly_without_env_flag() -> None:
    live_path = REPO_ROOT / "tests" / "live" / "test_live_workspace.py"
    assert live_path.is_file()
    content = live_path.read_text(encoding="utf-8")

    for required in (
        "GYB_LIVE_TESTS",
        "external_account",
        "check-service-account",
        "restore-mbox",
        "restore-group",
        "--vault",
        "--fast-incremental",
        "--verify-hashes",
        "GYB_ITEST_LEGACY_CREDS_DIR",
        "GOOGLE_APPLICATION_CREDENTIALS",
    ):
        assert required in content, f"Missing '{required}' in test_live_workspace.py"


def test_workflows_never_reference_secrets_context_in_if_expressions() -> None:
    workflows_dir = REPO_ROOT / ".github" / "workflows"
    for wf in sorted(workflows_dir.glob("*.y*ml")):
        for lineno, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith("if:") and "secrets." in stripped:
                raise AssertionError(
                    f"Invalid GitHub Actions syntax in {wf.name}:{lineno} "
                    f"('secrets' context cannot be used in 'if:'): {line}"
                )
