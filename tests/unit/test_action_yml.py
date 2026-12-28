"""Unit tests validating the composite GitHub Action (`action.yml`) and CLI provider override."""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from typer.testing import CliRunner

from verishift.cli import app
from verishift.core.config import DEFAULT_CONFIG_FILENAME, LLMProvider
from verishift.plugins.trend_advisor import AuditReport

runner = CliRunner()

REPO_ROOT = Path(__file__).resolve().parents[2]
ACTION_YML_PATH = REPO_ROOT / "action.yml"


def test_action_yml_schema_inputs_outputs_and_security() -> None:
    assert ACTION_YML_PATH.is_file()
    data = yaml.safe_load(ACTION_YML_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, dict)

    assert data["runs"]["using"] == "composite"
    assert len(data["description"].strip()) < 125, (
        "GitHub Marketplace requires action.yml description to be < 125 characters"
    )

    inputs = data["inputs"]
    for required_input in ("config-path", "llm-provider", "output-format", "github-token"):
        assert required_input in inputs

    outputs = data["outputs"]
    for expected_output in ("report-path", "status", "issue-url"):
        assert expected_output in outputs

    steps = data["runs"]["steps"]
    uv_steps = [s for s in steps if s.get("uses", "").startswith("astral-sh/setup-uv@")]
    assert len(uv_steps) == 1
    assert uv_steps[0]["with"]["enable-cache"] is False

    # config-path defaults to empty so target-dir/<.verishift.yml> resolution works cleanly
    assert inputs["config-path"]["default"] == ""

    # Security check: never directly interpolate `${{ inputs.* }}` inside shell `run:` scripts
    unsafe_expr = re.compile(r"\$\{\{\s*inputs\.")
    for step in steps:
        run_script = step.get("run", "")
        assert not unsafe_expr.search(run_script), (
            f"Step {step.get('name')!r} directly interpolates inputs in run script"
        )

    publish_steps = [s for s in steps if s.get("id") == "publish-issue"]
    assert len(publish_steps) == 1
    assert "github-issue" in publish_steps[0]["if"]
    assert "gh issue create" in publish_steps[0]["run"]
    assert "gh issue edit" in publish_steps[0]["run"]
    # Existing issue lookup must not require the label in case label creation wasn't permitted
    assert (
        "--label"
        not in publish_steps[0]["run"]
        .split('if [ -n "$EXISTING_NUMBER" ]')[0]
        .split("gh issue list")[1]
    )


def test_cli_audit_llm_provider_override_in_dry_run(tmp_path: Path) -> None:
    (tmp_path / DEFAULT_CONFIG_FILENAME).write_text(
        'project_name: "Action Test"\n'
        "docs_paths:\n"
        '  - "docs/DOMAIN.md"\n'
        "llm:\n"
        '  provider: "gemini"\n'
        '  model: "auto-latest"\n',
        encoding="utf-8",
    )
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "DOMAIN.md").write_text("# Domain\nCore app.\n", encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "audit",
            str(tmp_path),
            "--dry-run",
            "--llm-provider",
            "ollama",
            "--output",
            "json",
        ],
    )

    assert result.exit_code == 0
    report = AuditReport.model_validate_json(result.stdout)
    assert report.provider is LLMProvider.OLLAMA
