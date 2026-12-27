"""Unit tests for VeriShift configuration, host rules, and history schemas."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from verishift.core.config import (
    AudienceLevel,
    BudgetTier,
    HostRule,
    LLMProvider,
    OutputFormat,
    SuggestionRecord,
    SuggestionStatus,
    VeriShiftConfig,
    VeriShiftHistory,
    load_config,
    load_history,
    save_history,
)

SPEC_YAML = """\
project_name: "My App"
audience_level: "all"
docs_paths:
  - "docs/DOMAIN.md"
  - "docs/ARCHITECTURE_AND_DATA.md"
  - "AGENTS.md"
constraints:
  allow_ui_redesign: false
  allow_schema_changes: false
  budget: "free-only"
llm:
  provider: "gemini"
  model: "auto-latest"
  search_grounding: true
host_rules:
  - match_host: "artifactory.internal.company.com"
    env_token: "INTERNAL_ARTIFACTORY_TOKEN"
limits:
  max_suggestions_per_run: 3
  snooze_dismissed_days: 90
  max_cost_per_run_usd: 0.50
schedule:
  trend_audit: "0 9 * * 1"
  security_scan: "0 6 * * *"
output:
  format: "github-issue"
  min_score_to_report: 11
"""


class TestVeriShiftConfig:
    """Tests for `.verishift.yml` schema validation and loading."""

    def test_load_spec_config_happy_path(self, tmp_path: Path) -> None:
        config_file = tmp_path / ".verishift.yml"
        config_file.write_text(SPEC_YAML, encoding="utf-8")

        cfg = load_config(config_file)

        assert cfg.project_name == "My App"
        assert cfg.audience_level is AudienceLevel.ALL
        assert cfg.docs_paths == [
            "docs/DOMAIN.md",
            "docs/ARCHITECTURE_AND_DATA.md",
            "AGENTS.md",
        ]
        assert cfg.constraints.allow_ui_redesign is False
        assert cfg.constraints.allow_schema_changes is False
        assert cfg.constraints.budget is BudgetTier.FREE_ONLY
        assert cfg.llm.provider is LLMProvider.GEMINI
        assert cfg.llm.model == "auto-latest"
        assert cfg.llm.search_grounding is True
        assert len(cfg.host_rules) == 1
        assert cfg.host_rules[0].match_host == "artifactory.internal.company.com"
        assert cfg.host_rules[0].env_token == "INTERNAL_ARTIFACTORY_TOKEN"
        assert cfg.limits.max_suggestions_per_run == 3
        assert cfg.limits.snooze_dismissed_days == 90
        assert cfg.limits.max_cost_per_run_usd == pytest.approx(0.50)
        assert cfg.schedule.trend_audit == "0 9 * * 1"
        assert cfg.schedule.security_scan == "0 6 * * *"
        assert cfg.output.format is OutputFormat.GITHUB_ISSUE
        assert cfg.output.min_score_to_report == 11

    def test_minimal_config_uses_defaults(self, tmp_path: Path) -> None:
        config_file = tmp_path / ".verishift.yml"
        config_file.write_text('project_name: "Minimal"\n', encoding="utf-8")

        cfg = load_config(config_file)

        assert cfg.project_name == "Minimal"
        assert cfg.audience_level is AudienceLevel.ALL
        assert cfg.docs_paths == [
            "docs/DOMAIN.md",
            "docs/ARCHITECTURE_AND_DATA.md",
            "AGENTS.md",
        ]
        assert cfg.host_rules == []
        assert cfg.limits.max_cost_per_run_usd == pytest.approx(0.50)
        assert cfg.output.min_score_to_report == 11

    @pytest.mark.parametrize("provider", list(LLMProvider))
    def test_all_llm_providers_supported(self, provider: LLMProvider) -> None:
        cfg = VeriShiftConfig(project_name="Demo", llm={"provider": provider.value})
        assert cfg.llm.provider is provider

    @pytest.mark.parametrize("level", list(AudienceLevel))
    def test_all_audience_levels_supported(self, level: AudienceLevel) -> None:
        cfg = VeriShiftConfig(project_name="Demo", audience_level=level.value)
        assert cfg.audience_level is level

    def test_extra_fields_forbidden(self) -> None:
        with pytest.raises(ValidationError):
            VeriShiftConfig.model_validate({"project_name": "Demo", "unknown_flag": True})

    def test_nested_extra_fields_forbidden(self) -> None:
        with pytest.raises(ValidationError):
            VeriShiftConfig.model_validate({"project_name": "Demo", "limits": {"max_tokens": 1000}})

    @pytest.mark.parametrize("bad_name", ["", "   "])
    def test_blank_project_name_rejected(self, bad_name: str) -> None:
        with pytest.raises(ValidationError):
            VeriShiftConfig(project_name=bad_name)

    def test_blank_llm_model_rejected(self) -> None:
        with pytest.raises(ValidationError):
            VeriShiftConfig.model_validate({"project_name": "Demo", "llm": {"model": "   "}})

    @pytest.mark.parametrize(
        "bad_paths",
        [
            [],
            [""],
            ["   "],
            ["/etc/passwd"],
            ["../outside.md"],
            ["docs/../../secret.md"],
            ["."],
            ["C:\\Windows\\win.ini"],
            ["AGENTS.md", "./AGENTS.md"],
        ],
    )
    def test_invalid_docs_paths_rejected(self, bad_paths: list[str]) -> None:
        with pytest.raises(ValidationError):
            VeriShiftConfig(project_name="Demo", docs_paths=bad_paths)

    @pytest.mark.parametrize(
        "limits_payload",
        [
            {"max_suggestions_per_run": 0},
            {"max_suggestions_per_run": 51},
            {"snooze_dismissed_days": -1},
            {"max_cost_per_run_usd": -0.01},
        ],
    )
    def test_invalid_limits_rejected(self, limits_payload: dict[str, object]) -> None:
        with pytest.raises(ValidationError):
            VeriShiftConfig.model_validate({"project_name": "Demo", "limits": limits_payload})

    def test_zero_cost_budget_allowed_for_local_mode(self) -> None:
        cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "Offline App",
                "llm": {"provider": "ollama", "model": "llama3.2", "search_grounding": False},
                "limits": {"max_cost_per_run_usd": 0.0, "snooze_dismissed_days": 0},
            }
        )
        assert cfg.limits.max_cost_per_run_usd == 0.0
        assert cfg.limits.snooze_dismissed_days == 0

    @pytest.mark.parametrize("bad_cron", ["* * *", "0 9 * * 1 2026", "0 9 * * MON;rm", ""])
    def test_invalid_cron_schedule_rejected(self, bad_cron: str) -> None:
        with pytest.raises(ValidationError):
            VeriShiftConfig.model_validate(
                {"project_name": "Demo", "schedule": {"trend_audit": bad_cron}}
            )

    @pytest.mark.parametrize("bad_score", [-1, 16])
    def test_invalid_min_score_rejected(self, bad_score: int) -> None:
        with pytest.raises(ValidationError):
            VeriShiftConfig.model_validate(
                {"project_name": "Demo", "output": {"min_score_to_report": bad_score}}
            )

    def test_load_config_errors(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            load_config(tmp_path / "missing.yml")

        empty_file = tmp_path / "empty.yml"
        empty_file.write_text("", encoding="utf-8")
        with pytest.raises(ValueError, match="YAML mapping"):
            load_config(empty_file)

        list_file = tmp_path / "list.yml"
        list_file.write_text("- item1\n- item2\n", encoding="utf-8")
        with pytest.raises(ValueError, match="YAML mapping"):
            load_config(list_file)

        corrupt_yaml = tmp_path / "corrupt.yml"
        corrupt_yaml.write_text("project_name: [unclosed\n", encoding="utf-8")
        with pytest.raises(ValueError, match="Invalid YAML syntax"):
            load_config(corrupt_yaml)

    def test_checks_config_toggles_and_disabled_categories(self) -> None:
        default_cfg = VeriShiftConfig(project_name="Default Checks")
        assert default_cfg.checks.trend_audit is True
        assert default_cfg.checks.drift_gate is True
        assert default_cfg.checks.security_scan is True
        assert default_cfg.checks.auto_pr is False
        assert default_cfg.checks.effective_disabled_categories() == frozenset()

        no_sec = VeriShiftConfig.model_validate(
            {
                "project_name": "Skip Security",
                "checks": {
                    "security_scan": False,
                    "drift_gate": False,
                    "disabled_categories": [" DX ", "Observability"],
                },
            }
        )
        assert no_sec.checks.security_scan is False
        assert no_sec.checks.drift_gate is False
        assert no_sec.checks.disabled_categories == ["dx", "observability"]
        assert no_sec.checks.effective_disabled_categories() == frozenset(
            {"security", "dx", "observability"}
        )

        with pytest.raises(ValidationError):
            VeriShiftConfig.model_validate(
                {"project_name": "Bad", "checks": {"disabled_categories": [""]}}
            )
        with pytest.raises(ValidationError):
            VeriShiftConfig.model_validate(
                {"project_name": "Dup", "checks": {"disabled_categories": ["dx", "DX"]}}
            )


class TestHostRules:
    """Tests for Renovate-style domain-scoped credentials (`host_rules`)."""

    def test_host_rule_exact_https_matching_and_secret_masking(self) -> None:
        rule = HostRule(
            match_host="  Artifactory.Internal.Company.COM ",
            env_token="INTERNAL_ARTIFACTORY_TOKEN",
        )
        assert rule.match_host == "artifactory.internal.company.com"

        assert rule.matches_url("https://artifactory.internal.company.com/maven2") is True
        assert rule.matches_url("https://artifactory.internal.company.com:8443/pkg") is True
        assert rule.matches_url("http://artifactory.internal.company.com/maven2") is False
        assert rule.matches_url("https://evil.artifactory.internal.company.com/") is False
        assert rule.matches_url("https://artifactory.internal.company.com.evil.com/") is False
        assert rule.matches_url("https://artifactory.internal.company.com@evil.com/") is False
        assert rule.matches_url("ftp://artifactory.internal.company.com/file") is False

        secret = rule.resolve_token({"INTERNAL_ARTIFACTORY_TOKEN": "super-secret-value"})
        assert secret is not None
        assert secret.get_secret_value() == "super-secret-value"
        assert "super-secret-value" not in str(secret)
        assert "super-secret-value" not in repr(secret)

    def test_localhost_allows_http(self) -> None:
        rule = HostRule(match_host="localhost", env_token="LOCAL_DEV_TOKEN")
        assert rule.matches_url("http://localhost:8080/api") is True
        assert rule.matches_url("https://localhost/api") is True
        assert rule.matches_url("http://example.com/api") is False

    def test_resolve_token_returns_none_when_missing_or_blank(self) -> None:
        cfg = VeriShiftConfig.model_validate(
            {
                "project_name": "Demo",
                "host_rules": [
                    {
                        "match_host": "artifactory.internal.company.com",
                        "env_token": "INTERNAL_ARTIFACTORY_TOKEN",
                    }
                ],
            }
        )
        env = {"INTERNAL_ARTIFACTORY_TOKEN": "tok-123"}
        assert cfg.resolve_token_for_url("https://artifactory.internal.company.com/a", env)
        assert cfg.resolve_token_for_url("https://pypi.org/simple/", env) is None
        assert cfg.resolve_token_for_url("https://artifactory.internal.company.com/a", {}) is None
        assert (
            cfg.resolve_token_for_url(
                "https://artifactory.internal.company.com/a",
                {"INTERNAL_ARTIFACTORY_TOKEN": "   "},
            )
            is None
        )

    @pytest.mark.parametrize(
        "bad_host",
        [
            "",
            "https://artifactory.internal.company.com",
            "*.company.com",
            "artifactory.company.com/path",
            "artifactory.company.com:8443",
            "user@artifactory.company.com",
            "-leading-hyphen.com",
        ],
    )
    def test_invalid_match_host_rejected(self, bad_host: str) -> None:
        with pytest.raises(ValidationError):
            HostRule(match_host=bad_host, env_token="VALID_TOKEN")

    @pytest.mark.parametrize(
        "bad_env_token",
        [
            "",
            "ghp_rawSecretTokenValue",
            "lowercase_token",
            "TOKEN-WITH-DASH",
            "123_STARTS_WITH_DIGIT",
            "TOKEN WITH SPACE",
        ],
    )
    def test_invalid_env_token_rejected(self, bad_env_token: str) -> None:
        with pytest.raises(ValidationError):
            HostRule(match_host="registry.internal.example.com", env_token=bad_env_token)

    def test_duplicate_host_rules_rejected(self) -> None:
        with pytest.raises(ValidationError, match="Duplicate host_rules"):
            VeriShiftConfig.model_validate(
                {
                    "project_name": "Demo",
                    "host_rules": [
                        {"match_host": "npm.internal.dev", "env_token": "TOKEN_A"},
                        {"match_host": "NPM.INTERNAL.DEV", "env_token": "TOKEN_B"},
                    ],
                }
            )


class TestVeriShiftHistory:
    """Tests for `.verishift-history.json` schema, persistence, and snooze logic."""

    def test_load_history_returns_empty_default_when_missing(self, tmp_path: Path) -> None:
        history = load_history(tmp_path / ".verishift-history.json")
        assert history.schema_version == 1
        assert history.last_verified_commit is None
        assert history.last_run_at is None
        assert history.suggestions == []

    def test_save_and_load_history_round_trip(self, tmp_path: Path) -> None:
        history_path = tmp_path / "nested" / ".verishift-history.json"
        now = datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC)
        record = SuggestionRecord(
            id="trend-uv-001",
            title="Adopt uv lockfile caching in CI",
            category="ci",
            score=13,
            status=SuggestionStatus.DISMISSED,
            first_seen_at=now - timedelta(days=5),
            last_seen_at=now,
            dismissed_at=now,
            snoozed_until=now + timedelta(days=90),
        )
        history = VeriShiftHistory(
            last_verified_commit="ABCDEF1234567",
            last_run_at=now,
            suggestions=[record],
        )

        save_history(history, history_path)
        loaded = load_history(history_path)

        assert loaded.last_verified_commit == "abcdef1234567"
        assert loaded.last_run_at == now
        assert len(loaded.suggestions) == 1
        assert loaded.suggestions[0].id == "trend-uv-001"
        assert loaded.suggestions[0].status is SuggestionStatus.DISMISSED

    def test_is_snoozed_logic(self) -> None:
        dismissed_at = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
        history = VeriShiftHistory(
            suggestions=[
                SuggestionRecord(
                    id="dismissed-default",
                    title="Dismissed with default window",
                    score=12,
                    status=SuggestionStatus.DISMISSED,
                    first_seen_at=dismissed_at,
                    last_seen_at=dismissed_at,
                    dismissed_at=dismissed_at,
                ),
                SuggestionRecord(
                    id="dismissed-explicit",
                    title="Dismissed with explicit snooze_until",
                    score=11,
                    status=SuggestionStatus.DISMISSED,
                    first_seen_at=dismissed_at,
                    last_seen_at=dismissed_at,
                    dismissed_at=dismissed_at,
                    snoozed_until=dismissed_at + timedelta(days=30),
                ),
                SuggestionRecord(
                    id="active-reported",
                    title="Still open",
                    score=14,
                    status=SuggestionStatus.REPORTED,
                    first_seen_at=dismissed_at,
                    last_seen_at=dismissed_at,
                ),
            ]
        )

        # Within 90-day default window
        day_45 = dismissed_at + timedelta(days=45)
        assert history.is_snoozed("dismissed-default", snooze_days=90, now=day_45) is True
        # Explicit snooze_until (30 days) has already expired by day 45
        assert history.is_snoozed("dismissed-explicit", snooze_days=90, now=day_45) is False
        # Still snoozed on day 15
        day_15 = dismissed_at + timedelta(days=15)
        assert history.is_snoozed("dismissed-explicit", snooze_days=90, now=day_15) is True
        # Past 90-day window
        day_90 = dismissed_at + timedelta(days=90)
        assert history.is_snoozed("dismissed-default", snooze_days=90, now=day_90) is False
        # Snooze disabled (snooze_days=0)
        assert history.is_snoozed("dismissed-default", snooze_days=0, now=day_15) is False
        # Non-dismissed and unknown suggestions are never snoozed
        assert history.is_snoozed("active-reported", snooze_days=90, now=day_15) is False
        assert history.is_snoozed("non-existent", snooze_days=90, now=day_15) is False

    def test_naive_datetimes_normalized_to_utc(self) -> None:
        naive_dt = datetime(2026, 6, 1, 8, 30, 0)
        rec = SuggestionRecord(
            id="s1",
            title="Naive timestamp test",
            score=11,
            first_seen_at=naive_dt,
            last_seen_at=naive_dt,
        )
        assert rec.first_seen_at.tzinfo is UTC
        assert rec.last_seen_at.tzinfo is UTC

    @pytest.mark.parametrize("bad_sha", ["abc123", "not-a-sha", "g" * 40, "a" * 41])
    def test_invalid_commit_sha_rejected(self, bad_sha: str) -> None:
        with pytest.raises(ValidationError):
            VeriShiftHistory(last_verified_commit=bad_sha)

    def test_suggestion_lifecycle_validation_errors(self) -> None:
        t0 = datetime(2026, 5, 1, tzinfo=UTC)

        with pytest.raises(ValidationError, match="last_seen_at"):
            SuggestionRecord(
                id="s1",
                title="Inverted timestamps",
                score=10,
                first_seen_at=t0,
                last_seen_at=t0 - timedelta(seconds=1),
            )

        with pytest.raises(ValidationError, match="dismissed_at"):
            SuggestionRecord(
                id="s2",
                title="Missing dismissed_at",
                score=10,
                status=SuggestionStatus.DISMISSED,
                first_seen_at=t0,
                last_seen_at=t0,
            )

        with pytest.raises(ValidationError, match="snoozed_until"):
            SuggestionRecord(
                id="s3",
                title="Inverted snooze",
                score=10,
                status=SuggestionStatus.DISMISSED,
                first_seen_at=t0,
                last_seen_at=t0,
                dismissed_at=t0,
                snoozed_until=t0 - timedelta(days=1),
            )

    def test_duplicate_suggestion_ids_rejected(self) -> None:
        t0 = datetime(2026, 5, 1, tzinfo=UTC)
        rec = SuggestionRecord(id="dup", title="One", score=12, first_seen_at=t0, last_seen_at=t0)
        with pytest.raises(ValidationError, match="Duplicate suggestion id"):
            VeriShiftHistory(suggestions=[rec, rec.model_copy()])

    def test_load_history_errors(self, tmp_path: Path) -> None:
        corrupt = tmp_path / "corrupt.json"
        corrupt.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(ValidationError):
            load_history(corrupt)

        with pytest.raises(ValueError, match="not a file"):
            load_history(tmp_path)
