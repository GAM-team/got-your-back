"""Unit tests verifying 14-day soak configuration and GitHub Actions workflows."""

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
    assert wheel_cfg["force-include"]["cacerts.pem"] == "gyb/cacerts.pem"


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
    assert "chore/update-deps-v2" in content
    assert "gh pr list" in content
    assert "gh pr create" in content


def test_ci_workflow_covers_lint_types_and_python_matrix() -> None:
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    assert ci_path.is_file()
    content = ci_path.read_text(encoding="utf-8")

    for required in (
        "uv lock --check",
        "ruff check src tests",
        "ruff format --check src tests",
        "uv run pyright",
        "mypy --strict src tests",
        '"3.11"',
        '"3.12"',
        '"3.13"',
        '"3.14"',
        "pytest tests/unit",
    ):
        assert required in content, f"Missing '{required}' in ci.yml"
