"""Unit tests for the isolated `trend_advisor` plugin and `verishift audit` CLI."""

from __future__ import annotations

import ast
import json
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from verishift.cli import app
from verishift.core.config import (
    DEFAULT_CONFIG_FILENAME,
    DEFAULT_HISTORY_FILENAME,
    AudienceLevel,
    LLMProvider,
    SuggestionRecord,
    SuggestionStatus,
    VeriShiftHistory,
    load_history,
    save_history,
)
from verishift.core.drift_gate import DriftStatus, GitCommandResult
from verishift.core.llm_adapter import (
    GroundingCitation,
    LLMAdapter,
    LLMRequest,
    LLMRequestError,
    LLMResponse,
    TokenUsage,
)
from verishift.plugins.trend_advisor import (
    AuditReport,
    AuditStatus,
    format_audit_report,
    load_trend_audit_prompt,
    run_trend_audit,
)

runner = CliRunner()

BASE_SHA = "1111111111111111111111111111111111111111"
HEAD_SHA = "2222222222222222222222222222222222222222"
LEAKED_GH_TOKEN = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"


class MockLLMAdapter(LLMAdapter):
    """Deterministic in-memory `LLMAdapter` for unit tests."""

    provider = LLMProvider.GEMINI
    is_external = True

    def __init__(self, response_text: str, *, citations: list[GroundingCitation] | None = None):
        super().__init__(model="gemini-2.5-flash", max_cost_per_run_usd=1.0)
        self.response_text = response_text
        self.citations = citations or []
        self.received_requests: list[LLMRequest] = []

    def _invoke(self, request: LLMRequest) -> LLMResponse:
        self.received_requests.append(request)
        return LLMResponse(
            text=self.response_text,
            provider=self.provider,
            model=self.model,
            usage=TokenUsage(input_tokens=800, output_tokens=300),
            citations=self.citations,
        )


def _make_git_runner(*, diff_stdout: str = "", head_sha: str = HEAD_SHA) -> Any:
    def _runner(args: Sequence[str], cwd: Path) -> GitCommandResult:
        cmd = list(args)
        if cmd == ["rev-parse", "--is-inside-work-tree"]:
            return GitCommandResult(returncode=0, stdout="true\n")
        if cmd == ["rev-parse", "--verify", "HEAD"]:
            return GitCommandResult(returncode=0, stdout=f"{head_sha}\n")
        if cmd == ["symbolic-ref", "-q", "HEAD"]:
            return GitCommandResult(returncode=0, stdout="refs/heads/main\n")
        if cmd[:2] == ["diff", "--name-only"]:
            return GitCommandResult(returncode=0, stdout=diff_stdout)
        return GitCommandResult(returncode=1, stderr="unexpected")

    return _runner


def _seed_repo(
    tmp_path: Path,
    *,
    audience_level: str = "all",
    output_format: str = "markdown",
    max_suggestions: int = 2,
    min_score: int = 11,
    snooze_days: int = 90,
) -> None:
    (tmp_path / DEFAULT_CONFIG_FILENAME).write_text(
        f'project_name: "Demo App"\n'
        f'audience_level: "{audience_level}"\n'
        "docs_paths:\n"
        '  - "docs/DOMAIN.md"\n'
        '  - "docs/ARCHITECTURE_AND_DATA.md"\n'
        "constraints:\n"
        "  allow_ui_redesign: false\n"
        "  allow_schema_changes: false\n"
        '  budget: "free-only"\n'
        "llm:\n"
        '  provider: "gemini"\n'
        '  model: "auto-latest"\n'
        "  search_grounding: true\n"
        "redaction:\n"
        "  custom_patterns:\n"
        '    - "INTERNAL-ID-[0-9]{6}"\n'
        "limits:\n"
        f"  max_suggestions_per_run: {max_suggestions}\n"
        f"  snooze_dismissed_days: {snooze_days}\n"
        "  max_cost_per_run_usd: 0.50\n"
        "output:\n"
        f'  format: "{output_format}"\n'
        f"  min_score_to_report: {min_score}\n",
        encoding="utf-8",
    )
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir(exist_ok=True)
    (docs_dir / "DOMAIN.md").write_text(
        f"# Domain\nToken leak test: {LEAKED_GH_TOKEN}\nDB: 10.20.30.40\n",
        encoding="utf-8",
    )
    (docs_dir / "ARCHITECTURE_AND_DATA.md").write_text(
        "# Architecture\nService ref INTERNAL-ID-123456 running Python 3.11.\n",
        encoding="utf-8",
    )


def _sample_llm_json() -> str:
    payload = {
        "baseline_health_score": 84,
        "health_breakdown": {
            "architecture_maintainability": 22,
            "security_dependency_hygiene": 20,
            "performance_reliability": 21,
            "documentation_operational_readiness": 21,
        },
        "executive_summary": "Solid modular architecture with two quick CI/security wins.",
        "suggestions": [
            {
                "id": "low-score-idea",
                "title": "Minor cosmetic tweak",
                "category": "dx",
                "summary": "Too low impact to report.",
                "score": {"impact": 2, "drop_in_safety": 4, "effort": 3},
                "guided_steps": ["Step 1"],
                "technical_tradeoffs": "Minimal value.",
            },
            {
                "id": "recently-dismissed",
                "title": "Already dismissed within 90 days",
                "category": "architecture",
                "summary": "Should be suppressed by 90-day snooze.",
                "score": {"impact": 5, "drop_in_safety": 5, "effort": 5},
                "guided_steps": ["Step 1"],
                "technical_tradeoffs": "Dismissed by team.",
            },
            {
                "id": "expired-snooze-win",
                "title": "Enable lockfile verification in CI",
                "category": "ci",
                "summary": "Snooze expired (>90 days), eligible again.",
                "score": {"impact": 4, "drop_in_safety": 5, "effort": 4},
                "guided_steps": ["Run `uv sync --frozen` in CI."],
                "technical_tradeoffs": "Requires committing uv.lock updates on bumps.",
            },
            {
                "id": "top-security-win",
                "title": "Add OSV dependency scanning",
                "category": "security",
                "summary": "Drop-in CVE scanning in CI.",
                "score": {"impact": 5, "drop_in_safety": 5, "effort": 4},
                "guided_steps": ["Add OSV scanner step to CI workflow."],
                "technical_tradeoffs": "Adds ~15s to CI; zero runtime impact.",
            },
            {
                "id": "third-eligible-overflow",
                "title": "Add structured JSON logging",
                "category": "observability",
                "summary": "Third eligible item, should be capped by max_suggestions_per_run=2.",
                "score": {"impact": 4, "drop_in_safety": 4, "effort": 4},
                "guided_steps": ["Configure JSON formatter."],
                "technical_tradeoffs": "Slightly larger log volume.",
            },
        ],
    }
    return json.dumps(payload)


class TestPromptAndIsolation:
    """Verify prompt template schema and strict plugin isolation."""

    def test_prompt_template_loads_all_required_rubrics(self) -> None:
        template = load_trend_audit_prompt()

        assert template.name == "trend_audit"
        assert template.rubric.baseline_health_score.scale == "0-100"
        assert sum(d.max_points for d in template.rubric.baseline_health_score.dimensions) == 100

        suggestion_dims = {d.name: d for d in template.rubric.suggestion_rubric.dimensions}
        assert set(suggestion_dims) == {"impact", "drop_in_safety", "effort"}
        for dim in suggestion_dims.values():
            assert dim.min_points == 1
            assert dim.max_points == 5

        assert template.rubric.audience_formatting.executive_summary
        assert template.rubric.audience_formatting.guided_steps
        assert template.rubric.audience_formatting.technical_tradeoffs

    def test_strict_plugin_isolation_imports_only_core_and_self(self) -> None:
        plugin_dir = (
            Path(__file__).resolve().parents[2] / "src" / "verishift" / "plugins" / "trend_advisor"
        )
        for py_file in plugin_dir.glob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith("verishift.plugins."):
                            assert alias.name.startswith("verishift.plugins.trend_advisor")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.startswith("verishift.plugins."):
                        assert node.module.startswith("verishift.plugins.trend_advisor")


class TestTrendAdvisorPipeline:
    """End-to-end pipeline tests with mocked LLM adapter and Git runner."""

    def test_live_audit_redacts_filters_snoozes_caps_and_updates_history(
        self,
        tmp_path: Path,
    ) -> None:
        _seed_repo(tmp_path, max_suggestions=2, min_score=11, snooze_days=90)
        now = datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC)

        # Pre-seed history with one active dismissed suggestion (10 days ago) and one expired (100d)
        save_history(
            VeriShiftHistory(
                last_verified_commit=BASE_SHA,
                suggestions=[
                    SuggestionRecord(
                        id="recently-dismissed",
                        title="Already dismissed within 90 days",
                        score=15,
                        status=SuggestionStatus.DISMISSED,
                        first_seen_at=now - timedelta(days=20),
                        last_seen_at=now - timedelta(days=10),
                        dismissed_at=now - timedelta(days=10),
                    ),
                    SuggestionRecord(
                        id="expired-snooze-win",
                        title="Old dismissed item",
                        score=13,
                        status=SuggestionStatus.DISMISSED,
                        first_seen_at=now - timedelta(days=120),
                        last_seen_at=now - timedelta(days=100),
                        dismissed_at=now - timedelta(days=100),
                    ),
                ],
            ),
            tmp_path / DEFAULT_HISTORY_FILENAME,
        )

        mock_llm = MockLLMAdapter(
            _sample_llm_json(),
            citations=[GroundingCitation(title="OSV Docs", uri="https://osv.dev")],
        )
        report = run_trend_audit(
            tmp_path,
            llm_adapter=mock_llm,
            git_runner=_make_git_runner(diff_stdout="docs/DOMAIN.md\npyproject.toml\n"),
            now=now,
        )

        assert report.status is AuditStatus.COMPLETED
        assert report.baseline_health_score == 84
        assert report.drift.status is DriftStatus.CLEAN

        # Secrets were redacted BEFORE reaching the LLM adapter
        assert len(mock_llm.received_requests) == 1
        sent_prompt = mock_llm.received_requests[0].prompt
        assert LEAKED_GH_TOKEN not in sent_prompt
        assert "10.20.30.40" not in sent_prompt
        assert "INTERNAL-ID-123456" not in sent_prompt
        assert report.redaction.total_redactions == 3

        # Filtering: 1 below min_score (9<11), 1 snoozed, 1 capped by max_suggestions_per_run=2
        assert report.filtered_below_min_score_count == 1
        assert report.filtered_snoozed_count == 1
        assert report.filtered_over_limit_count == 1
        assert [s.id for s in report.suggestions] == ["top-security-win", "expired-snooze-win"]
        assert [s.score.total for s in report.suggestions] == [14, 13]

        # History updated cleanly while preserving dismissed record
        updated_history = load_history(tmp_path / DEFAULT_HISTORY_FILENAME)
        assert updated_history.last_verified_commit == HEAD_SHA
        assert updated_history.last_run_at == now
        ids = {rec.id: rec for rec in updated_history.suggestions}
        assert ids["recently-dismissed"].status is SuggestionStatus.DISMISSED
        assert ids["top-security-win"].status is SuggestionStatus.REPORTED
        assert ids["top-security-win"].score == 14

    def test_drift_gate_pauses_audit_unless_ignore_drift_passed(self, tmp_path: Path) -> None:
        _seed_repo(tmp_path)
        save_history(
            VeriShiftHistory(last_verified_commit=BASE_SHA),
            tmp_path / DEFAULT_HISTORY_FILENAME,
        )
        mock_llm = MockLLMAdapter(_sample_llm_json())
        stale_git = _make_git_runner(diff_stdout="pom.xml\ndb/schema.sql\n")

        paused = run_trend_audit(tmp_path, llm_adapter=mock_llm, git_runner=stale_git)
        assert paused.status is AuditStatus.PAUSED_DRIFT
        assert paused.drift.is_stale is True
        assert paused.warning is not None
        assert "pom.xml" in paused.warning
        assert "--ignore-drift" in paused.warning
        assert len(mock_llm.received_requests) == 0

        # With ignore_drift=True, audit proceeds but does NOT advance last_verified_commit
        resumed = run_trend_audit(
            tmp_path,
            ignore_drift=True,
            llm_adapter=mock_llm,
            git_runner=stale_git,
        )
        assert resumed.status is AuditStatus.COMPLETED
        assert len(mock_llm.received_requests) == 1
        history_after = load_history(tmp_path / DEFAULT_HISTORY_FILENAME)
        assert history_after.last_verified_commit == BASE_SHA

    def test_dry_run_skips_llm_redacts_prompt_and_does_not_write_history(
        self,
        tmp_path: Path,
    ) -> None:
        _seed_repo(tmp_path)
        mock_llm = MockLLMAdapter(_sample_llm_json())

        report = run_trend_audit(
            tmp_path,
            dry_run=True,
            llm_adapter=mock_llm,
            git_runner=_make_git_runner(),
        )

        assert report.status is AuditStatus.DRY_RUN
        assert len(mock_llm.received_requests) == 0
        assert report.usage.estimated_cost_usd == 0.0
        assert report.rendered_prompt is not None
        assert LEAKED_GH_TOKEN not in report.rendered_prompt
        assert "10.20.30.40" not in report.rendered_prompt
        assert "INTERNAL-ID-123456" not in report.rendered_prompt
        assert report.redaction.total_redactions == 3
        assert not (tmp_path / DEFAULT_HISTORY_FILENAME).exists()

    def test_fenced_json_and_malformed_llm_response_handling(self, tmp_path: Path) -> None:
        _seed_repo(tmp_path)
        fenced = f"Here is the audit:\n```json\n{_sample_llm_json()}\n```"
        report = run_trend_audit(
            tmp_path,
            llm_adapter=MockLLMAdapter(fenced),
            git_runner=_make_git_runner(),
        )
        assert report.status is AuditStatus.COMPLETED
        assert report.baseline_health_score == 84

        with pytest.raises(LLMRequestError, match="Failed to parse structured JSON"):
            run_trend_audit(
                tmp_path,
                llm_adapter=MockLLMAdapter("not json at all"),
                git_runner=_make_git_runner(),
            )

    def test_missing_all_configured_docs_raises_file_not_found(self, tmp_path: Path) -> None:
        _seed_repo(tmp_path)
        (tmp_path / "docs" / "DOMAIN.md").unlink()
        (tmp_path / "docs" / "ARCHITECTURE_AND_DATA.md").unlink()

        with pytest.raises(FileNotFoundError, match="No configured documentation files"):
            run_trend_audit(tmp_path, dry_run=True, git_runner=_make_git_runner())

    def test_checks_security_scan_false_suppresses_security_suggestions(
        self,
        tmp_path: Path,
    ) -> None:
        _seed_repo(tmp_path, max_suggestions=5, min_score=11)
        cfg_file = tmp_path / DEFAULT_CONFIG_FILENAME
        cfg_file.write_text(
            cfg_file.read_text(encoding="utf-8")
            + "checks:\n"
            + "  security_scan: false\n"
            + '  disabled_categories: ["observability"]\n',
            encoding="utf-8",
        )
        mock_llm = MockLLMAdapter(_sample_llm_json())

        report = run_trend_audit(
            tmp_path,
            llm_adapter=mock_llm,
            git_runner=_make_git_runner(),
        )

        assert report.status is AuditStatus.COMPLETED
        assert report.filtered_disabled_category_count == 2
        returned_categories = {s.category for s in report.suggestions}
        assert "security" not in returned_categories
        assert "observability" not in returned_categories
        assert "disabled_suggestion_categories" in mock_llm.received_requests[0].prompt

    def test_checks_trend_audit_false_skips_without_calling_llm(self, tmp_path: Path) -> None:
        _seed_repo(tmp_path)
        cfg_file = tmp_path / DEFAULT_CONFIG_FILENAME
        cfg_file.write_text(
            cfg_file.read_text(encoding="utf-8") + "checks:\n  trend_audit: false\n",
            encoding="utf-8",
        )
        mock_llm = MockLLMAdapter(_sample_llm_json())

        report = run_trend_audit(tmp_path, llm_adapter=mock_llm, git_runner=_make_git_runner())
        assert report.status is AuditStatus.SKIPPED
        assert report.drift.status is DriftStatus.SKIPPED
        assert len(mock_llm.received_requests) == 0

        cli_res = runner.invoke(app, ["audit", str(tmp_path), "--output", "json"])
        assert cli_res.exit_code == 0
        parsed = AuditReport.model_validate_json(cli_res.stdout)
        assert parsed.status is AuditStatus.SKIPPED


class TestMultiAudienceFormattingAndCLI:
    """Tests for multi-audience Markdown/JSON rendering and `verishift audit` CLI."""

    @pytest.mark.parametrize(
        ("audience", "expect_guided", "expect_tradeoffs"),
        [
            (AudienceLevel.BEGINNER, True, False),
            (AudienceLevel.SENIOR, False, True),
            (AudienceLevel.ALL, True, True),
        ],
    )
    def test_markdown_formatting_respects_audience_level(
        self,
        tmp_path: Path,
        audience: AudienceLevel,
        expect_guided: bool,
        expect_tradeoffs: bool,
    ) -> None:
        _seed_repo(tmp_path, audience_level=audience.value)
        report = run_trend_audit(
            tmp_path,
            llm_adapter=MockLLMAdapter(
                _sample_llm_json(),
                citations=[GroundingCitation(title="Ref", uri="https://example.com")],
            ),
            git_runner=_make_git_runner(),
        )

        markdown = format_audit_report(report, output_format="markdown")
        assert "## Executive Summary" in markdown
        assert ("#### Guided Steps" in markdown) is expect_guided
        assert ("#### Technical Trade-offs" in markdown) is expect_tradeoffs
        assert "## Citations" in markdown

        # JSON output parses cleanly back into AuditReport
        json_text = format_audit_report(report, output_format="json")
        round_tripped = AuditReport.model_validate_json(json_text)
        assert round_tripped.baseline_health_score == 84

    def test_cli_audit_dry_run_markdown_json_and_out_file(self, tmp_path: Path) -> None:
        _seed_repo(tmp_path)

        md_res = runner.invoke(app, ["audit", str(tmp_path), "--dry-run", "--output", "markdown"])
        assert md_res.exit_code == 0
        assert "# VeriShift Trend Audit — Demo App" in md_res.stdout
        assert "## Rendered Prompt Preview (Sanitized)" in md_res.stdout
        assert "````markdown" in md_res.stdout
        assert LEAKED_GH_TOKEN not in md_res.stdout

        out_path = tmp_path / "reports" / "audit.json"
        json_res = runner.invoke(
            app,
            [
                "audit",
                str(tmp_path),
                "--dry-run",
                "--output",
                "json",
                "--out-file",
                str(out_path),
            ],
        )
        assert json_res.exit_code == 0
        parsed = AuditReport.model_validate_json(out_path.read_text(encoding="utf-8"))
        assert parsed.status is AuditStatus.DRY_RUN

    def test_cli_audit_defaults_output_format_to_json_from_config(self, tmp_path: Path) -> None:
        _seed_repo(tmp_path, output_format="json")

        res = runner.invoke(app, ["audit", str(tmp_path), "--dry-run"])
        assert res.exit_code == 0
        parsed = AuditReport.model_validate_json(res.stdout)
        assert parsed.status is AuditStatus.DRY_RUN

    def test_cli_audit_corrupt_yaml_exits_cleanly_without_traceback(self, tmp_path: Path) -> None:
        (tmp_path / DEFAULT_CONFIG_FILENAME).write_text(
            "project_name: [unclosed\n",
            encoding="utf-8",
        )
        res = runner.invoke(app, ["audit", str(tmp_path), "--dry-run"])
        assert res.exit_code == 1
        assert "Invalid YAML syntax" in res.output
        assert "Traceback" not in res.output

    def test_cli_audit_drift_pause_exits_code_2_and_ignore_drift_resumes(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _seed_repo(tmp_path)
        save_history(
            VeriShiftHistory(last_verified_commit=BASE_SHA),
            tmp_path / DEFAULT_HISTORY_FILENAME,
        )
        stale_runner = _make_git_runner(diff_stdout="pom.xml\n")
        monkeypatch.setattr("verishift.core.drift_gate._default_git_runner", stale_runner)

        paused = runner.invoke(app, ["audit", str(tmp_path), "--dry-run"])
        assert paused.exit_code == 2
        assert "Drift Gate paused audit" in paused.output
        assert "--ignore-drift" in paused.output

        resumed = runner.invoke(app, ["audit", str(tmp_path), "--dry-run", "--ignore-drift"])
        assert resumed.exit_code == 0
        assert "`dry_run`" in resumed.stdout

    def test_cli_audit_missing_config_exits_with_error(self, tmp_path: Path) -> None:
        res = runner.invoke(app, ["audit", str(tmp_path), "--dry-run"])
        assert res.exit_code == 1
        assert "Configuration file not found" in res.output
