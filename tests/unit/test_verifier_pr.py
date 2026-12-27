"""Unit tests for Phase 4 Step 17 (`plugins/verifier_pr/` & `verishift implement`)."""

from __future__ import annotations

import ast
from collections.abc import Sequence
from pathlib import Path

from typer.testing import CliRunner

from verishift.cli import app
from verishift.core.config import DEFAULT_CONFIG_FILENAME, VeriShiftConfig
from verishift.plugins.verifier_pr import (
    MAX_SELF_HEAL_ATTEMPTS,
    ImplementationResult,
    ImplementationStatus,
    LayerResult,
    LayerStatus,
    VerificationLayerName,
    format_implementation_report,
    run_verified_implementation,
    sanitize_branch_name,
)

runner = CliRunner()
FAKE_SECRET = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"


def test_verifier_pr_strict_plugin_isolation() -> None:
    plugin_dir = (
        Path(__file__).resolve().parents[2] / "src" / "verishift" / "plugins" / "verifier_pr"
    )
    for py_file in plugin_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                if node.module.startswith("verishift.plugins."):
                    assert node.module.startswith("verishift.plugins.verifier_pr")


def test_auto_pr_false_blocks_pr_creation_and_dry_run_works_via_cli(tmp_path: Path) -> None:
    (tmp_path / DEFAULT_CONFIG_FILENAME).write_text(
        'project_name: "Safe Repo"\ndocs_paths:\n  - "README.md"\nchecks:\n  auto_pr: false\n',
        encoding="utf-8",
    )

    skipped = run_verified_implementation(
        tmp_path,
        "upgrade-pyyaml-5.4",
        create_pr=True,
        runner=lambda cmd, cwd: (0, "abcdef1234567\n", ""),
    )
    assert skipped.status is ImplementationStatus.SKIPPED_DISABLED
    assert skipped.pr_url is None
    assert skipped.branch_name == "verishift/upgrade-pyyaml-5.4"

    cli_dry = runner.invoke(
        app,
        [
            "implement",
            "upgrade-pyyaml-5.4",
            "--target-dir",
            str(tmp_path),
            "--dry-run",
            "-o",
            "json",
        ],
    )
    assert cli_dry.exit_code == 0
    parsed = ImplementationResult.model_validate_json(cli_dry.stdout)
    assert parsed.status is ImplementationStatus.DRY_RUN
    assert "## Rollback Plan" in parsed.rollback_plan_markdown


def test_bounded_self_healing_succeeds_on_attempt_2_and_opens_verified_pr(tmp_path: Path) -> None:
    cfg = VeriShiftConfig.model_validate(
        {
            "project_name": "AutoPR App",
            "checks": {"auto_pr": True},
        }
    )
    invoked: list[list[str]] = []
    test_runs = 0
    seen_failures: list[int] = []

    def mock_runner(cmd: Sequence[str], cwd: Path) -> tuple[int, str, str]:
        nonlocal test_runs
        cmd_list = list(cmd)
        invoked.append(cmd_list)
        if cmd_list[:3] == ["git", "rev-parse", "--verify"]:
            return 0, "1111111111111111111111111111111111111111\n", ""
        if cmd_list[:3] == ["git", "worktree", "add"]:
            return 0, "", ""
        if cmd_list[:3] == ["git", "worktree", "remove"]:
            return 0, "", ""
        if cmd_list == ["git", "diff", "--name-only"]:
            return 0, "pyproject.toml\n", ""
        if cmd_list == ["git", "diff"]:
            return 0, '+    "pyyaml>=6.0.2",\n', ""
        if cmd_list == ["pytest"]:
            test_runs += 1
            if test_runs == 1:
                return 1, "", "AssertionError: old mock expected 5.3.1"
            return 0, "10 passed", ""
        if cmd_list == ["npx", "playwright", "test"]:
            return 0, "3 smoke tests passed", ""
        if cmd_list == ["ruff", "check", "."]:
            return 0, "All checks passed!", ""
        if cmd_list[:2] in (["git", "add"], ["git", "commit"], ["git", "push"]):
            return 0, "", ""
        if cmd_list[:3] == ["gh", "pr", "create"]:
            return 0, "https://github.com/akashdoshi5/VeriShift/pull/42\n", ""
        return 0, "", ""

    def patch_gen(
        suggestion_id: str,
        wt_path: Path,
        attempt: int,
        prior_failures: Sequence[LayerResult],
    ) -> str:
        seen_failures.append(len(prior_failures))
        return f"Attempt {attempt} patch for {suggestion_id}"

    result = run_verified_implementation(
        tmp_path,
        "CVE-2020-14343",
        config=cfg,
        patch_generator=patch_gen,
        test_command="pytest",
        smoke_command="npx playwright test",
        lint_command="ruff check .",
        create_pr=True,
        runner=mock_runner,
    )

    assert result.status is ImplementationStatus.PR_CREATED
    assert result.pr_url == "https://github.com/akashdoshi5/VeriShift/pull/42"
    assert result.provenance.attempts_used == 2
    assert seen_failures == [0, 1]  # Attempt 2 received Attempt 1's failure diagnostics
    assert any(cmd[:3] == ["git", "worktree", "remove"] for cmd in invoked)
    assert "## VeriShift Proof Report" in result.proof_report_markdown
    assert "## Rollback Plan" in result.rollback_plan_markdown
    assert "git revert" in result.rollback_plan_markdown

    md = format_implementation_report(result, output_format="markdown")
    assert "https://github.com/akashdoshi5/VeriShift/pull/42" in md


def test_bounded_3_attempts_caps_retries_and_policy_blocks_schema_and_secrets(
    tmp_path: Path,
) -> None:
    cfg = VeriShiftConfig.model_validate(
        {
            "project_name": "Strict App",
            "constraints": {"allow_schema_changes": False, "allow_ui_redesign": False},
            "checks": {"auto_pr": True},
        }
    )

    def failing_policy_runner(cmd: Sequence[str], cwd: Path) -> tuple[int, str, str]:
        cmd_list = list(cmd)
        if cmd_list[:3] == ["git", "rev-parse", "--verify"]:
            return 0, "aaaaaaa\n", ""
        if cmd_list[:2] == ["git", "worktree"]:
            return 0, "", ""
        if cmd_list == ["git", "diff", "--name-only"]:
            return 0, "db/schema.sql\nstyles/app.css\n", ""
        if cmd_list == ["git", "diff"]:
            return 0, f"+TOKEN = '{FAKE_SECRET}'\n", ""
        return 0, "", ""

    result = run_verified_implementation(
        tmp_path,
        "bad-patch",
        config=cfg,
        patch_generator=lambda sid, wt, att, fail: f"try {att}",
        runner=failing_policy_runner,
    )

    assert result.status is ImplementationStatus.FAILED_AFTER_RETRIES
    assert len(result.attempts) == MAX_SELF_HEAL_ATTEMPTS
    assert result.provenance.attempts_used == 3
    layer1 = result.attempts[0].layers[0]
    assert layer1.layer is VerificationLayerName.SHADOW_DIFF_AND_POLICY
    assert layer1.status is LayerStatus.FAILED
    assert "allow_schema_changes=false" in layer1.summary
    assert "allow_ui_redesign=false" in layer1.summary
    assert "potential secret(s)" in layer1.summary
    assert sanitize_branch_name("Weird / Branch!! Name") == "verishift/weird-branch-name"
