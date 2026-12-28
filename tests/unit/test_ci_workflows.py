"""Unit tests validating Step 14 self-update CI & Renovate configurations."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import yaml

from verishift.core.config import load_config

REPO_ROOT = Path(__file__).resolve().parents[2]
RENOVATE_PATH = REPO_ROOT / "renovate.json"
RENOVATE_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "renovate.yml"
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
META_SHIFT_PATH = REPO_ROOT / ".github" / "workflows" / "meta-shift.yml"
DAILY_SELF_EVOLUTION_PATH = REPO_ROOT / ".github" / "workflows" / "daily-self-evolution.yml"
RELEASE_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "release.yml"
RENOVATE_APPROVE_PATH = REPO_ROOT / ".github" / "workflows" / "renovate-auto-approve.yml"
CODEOWNERS_PATH = REPO_ROOT / ".github" / "CODEOWNERS"
SELF_CONFIG_PATH = REPO_ROOT / ".verishift.yml"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"


def test_renovate_config_daily_schedule_and_automerge() -> None:
    assert RENOVATE_PATH.is_file()
    data = json.loads(RENOVATE_PATH.read_text(encoding="utf-8"))

    assert "schedule:daily" in data["extends"]
    assert data["platformAutomerge"] is True
    assert data["osvVulnerabilityAlerts"] is True
    assert data["dependencyDashboard"] is True
    assert data["lockFileMaintenance"]["enabled"] is True
    assert data["minimumReleaseAge"] == "3 days"
    assert data["vulnerabilityAlerts"]["enabled"] is True
    assert data["vulnerabilityAlerts"]["minimumReleaseAge"] == "0 days"


def test_renovate_self_hosted_workflow() -> None:
    assert RENOVATE_WORKFLOW_PATH.is_file()
    data = yaml.safe_load(RENOVATE_WORKFLOW_PATH.read_text(encoding="utf-8"))

    triggers = data.get("on") or data.get(True)
    assert triggers["schedule"] == [{"cron": "0 6 * * *"}]
    assert data["permissions"]["pull-requests"] == "write"
    assert data["permissions"]["contents"] == "write"

    steps = data["jobs"]["renovate"]["steps"]
    uses_list = [step.get("uses", "") for step in steps]
    assert any(u.startswith("renovatebot/github-action@v") for u in uses_list)

    unsafe_expr = re.compile(r"\$\{\{\s*(?:inputs|github\.event)\.")
    for step in steps:
        assert not unsafe_expr.search(step.get("run", ""))


def test_ci_workflow_runs_pytest_ruff_and_osv_scanner() -> None:
    assert CI_WORKFLOW_PATH.is_file()
    data = yaml.safe_load(CI_WORKFLOW_PATH.read_text(encoding="utf-8"))

    assert data["permissions"] == {"contents": "read"}
    jobs = data["jobs"]
    for expected_job in (
        "test-and-lint",
        "package-smoke",
        "docker-smoke",
        "action-smoke",
        "osv-scanner",
    ):
        assert expected_job in jobs

    matrix_versions = jobs["test-and-lint"]["strategy"]["matrix"]["python-version"]
    assert {"3.11", "3.12", "3.13"}.issubset(set(matrix_versions))

    runs = "\n".join(step.get("run", "") for step in jobs["test-and-lint"]["steps"])
    assert "uv run ruff check ." in runs
    assert "uv run ruff format --check ." in runs
    assert "uv run pytest" in runs
    assert "verishift-mcp --help" in runs
    assert "tests.benchmarks.evaluate" in runs

    osv_uses = jobs["osv-scanner"]["uses"]
    assert osv_uses.startswith("google/osv-scanner-action/")
    assert re.search(r"@v\d+\.\d+\.\d+$", osv_uses), "Pin osv-scanner-action to a real semver tag"


def test_release_workflow_and_mcp_entrypoint() -> None:
    pyproject = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    scripts = pyproject["project"]["scripts"]
    assert scripts["verishift"] == "verishift.cli:app"
    assert scripts["verishift-mcp"] == "verishift.mcp_server:main"

    assert RELEASE_WORKFLOW_PATH.is_file()
    data = yaml.safe_load(RELEASE_WORKFLOW_PATH.read_text(encoding="utf-8"))
    triggers = data.get("on") or data.get(True)
    assert "v*.*.*" in triggers["push"]["tags"]

    jobs = data["jobs"]
    assert {"verify-and-build", "publish-pypi", "publish-ghcr", "github-release"}.issubset(
        set(jobs)
    )
    assert jobs["publish-pypi"]["permissions"]["id-token"] == "write"
    assert jobs["publish-ghcr"]["permissions"]["packages"] == "write"

    pypi_uses = [s.get("uses", "") for s in jobs["publish-pypi"]["steps"]]
    assert any(u.startswith("pypa/gh-action-pypi-publish@") for u in pypi_uses)

    unsafe_expr = re.compile(r"\$\{\{\s*(?:inputs|github\.event)\.")
    for job in jobs.values():
        for step in job.get("steps", []):
            assert not unsafe_expr.search(step.get("run", ""))


def test_codeowners_and_renovate_auto_approve_guardrails() -> None:
    assert CODEOWNERS_PATH.is_file()
    codeowners = CODEOWNERS_PATH.read_text(encoding="utf-8")
    assert "* @akashdoshi5" in codeowners

    assert RENOVATE_APPROVE_PATH.is_file()
    data = yaml.safe_load(RENOVATE_APPROVE_PATH.read_text(encoding="utf-8"))
    job = data["jobs"]["auto-approve-safe-deps"]
    cond = job["if"]
    assert "renovate[bot]" in cond
    assert "major-upgrade" in cond
    assert "head.repo.full_name == github.repository" in cond

    runs = "\n".join(step.get("run", "") for step in job["steps"])
    assert "pyproject.toml|uv.lock|Dockerfile" in runs
    unsafe_expr = re.compile(r"\$\{\{\s*(?:inputs|github\.event)\.")
    for step in job["steps"]:
        assert not unsafe_expr.search(step.get("run", ""))


def test_oss_templates_and_ide_plugin_bundle_are_valid() -> None:
    assert (REPO_ROOT / ".github" / "pull_request_template.md").is_file()
    assert (REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "bug_report.md").is_file()
    assert (REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "feature_request.md").is_file()

    plugin_dir = REPO_ROOT / "integrations" / "verishift-plugin"
    manifest = json.loads((plugin_dir / "plugin.json").read_text(encoding="utf-8"))
    allowed_keys = {
        "name",
        "displayName",
        "version",
        "description",
        "author",
        "homepage",
        "repository",
        "logo",
        "suggestedPrompts",
        "disabled",
    }
    assert set(manifest).issubset(allowed_keys)
    assert manifest["name"] == "verishift"
    assert len(manifest["suggestedPrompts"]) == 3

    mcp_cfg = json.loads((plugin_dir / "mcp_config.json").read_text(encoding="utf-8"))
    server = mcp_cfg["mcpServers"]["verishift-engine"]
    assert server["command"] == "uvx"
    assert "verishift-mcp" in server["args"]
    assert (plugin_dir / "skills" / "verishift" / "SKILL.md").is_file()


def test_meta_shift_workflow_runs_ab_eval_gate_safely() -> None:
    assert META_SHIFT_PATH.is_file()
    data = yaml.safe_load(META_SHIFT_PATH.read_text(encoding="utf-8"))

    assert data["permissions"] == {"contents": "read"}
    steps = data["jobs"]["ab-eval-gate"]["steps"]
    runs = "\n".join(step.get("run", "") for step in steps)

    assert "tests.benchmarks.evaluate" in runs
    assert "--baseline" in runs
    # Ensure no unsafe `${{ inputs.* }}` or `${{ github.event.* }}` interpolation inside run blocks
    unsafe_expr = re.compile(r"\$\{\{\s*(?:inputs|github\.event)\.")
    for step in steps:
        assert not unsafe_expr.search(step.get("run", ""))


def test_self_verishift_yml_and_daily_self_evolution_workflow() -> None:
    cfg = load_config(SELF_CONFIG_PATH)
    assert cfg.project_name == "VeriShift"
    assert cfg.checks.trend_audit is True
    assert cfg.checks.security_scan is True
    assert cfg.checks.auto_pr is False
    for rel_doc in cfg.docs_paths:
        assert (REPO_ROOT / rel_doc).is_file(), f"Missing doc in .verishift.yml: {rel_doc}"

    assert DAILY_SELF_EVOLUTION_PATH.is_file()
    data = yaml.safe_load(DAILY_SELF_EVOLUTION_PATH.read_text(encoding="utf-8"))
    # PyYAML parses unquoted `on:` as boolean True
    triggers = data.get("on") or data.get(True)
    assert triggers["schedule"] == [{"cron": "0 7 * * *"}]
    assert data["permissions"]["issues"] == "write"
    assert data["permissions"]["security-events"] == "write"

    steps = data["jobs"]["daily-self-evolution"]["steps"]
    runs = "\n".join(step.get("run", "") for step in steps)
    assert "verishift security-scan" in runs
    assert "verishift" in runs and "--output markdown" in runs
    assert "gh issue edit" in runs
    assert "gh issue create" in runs

    unsafe_expr = re.compile(r"\$\{\{\s*(?:inputs|github\.event)\.")
    for step in steps:
        assert not unsafe_expr.search(step.get("run", ""))
