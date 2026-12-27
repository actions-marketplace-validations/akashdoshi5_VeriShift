"""Unit tests validating Step 14 self-update CI & Renovate configurations."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
RENOVATE_PATH = REPO_ROOT / "renovate.json"
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
META_SHIFT_PATH = REPO_ROOT / ".github" / "workflows" / "meta-shift.yml"


def test_renovate_config_daily_schedule_and_automerge() -> None:
    assert RENOVATE_PATH.is_file()
    data = json.loads(RENOVATE_PATH.read_text(encoding="utf-8"))

    assert "schedule:daily" in data["extends"]
    assert data["platformAutomerge"] is True
    assert data["vulnerabilityAlerts"]["enabled"] is True


def test_ci_workflow_runs_pytest_ruff_and_osv_scanner() -> None:
    assert CI_WORKFLOW_PATH.is_file()
    data = yaml.safe_load(CI_WORKFLOW_PATH.read_text(encoding="utf-8"))

    assert data["permissions"] == {"contents": "read"}
    jobs = data["jobs"]
    assert "test-and-lint" in jobs
    assert "osv-scanner" in jobs

    runs = "\n".join(step.get("run", "") for step in jobs["test-and-lint"]["steps"])
    assert "uv run ruff check ." in runs
    assert "uv run ruff format --check ." in runs
    assert "uv run pytest" in runs
    assert "tests.benchmarks.evaluate" in runs

    assert jobs["osv-scanner"]["uses"].startswith("google/osv-scanner-action/")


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
