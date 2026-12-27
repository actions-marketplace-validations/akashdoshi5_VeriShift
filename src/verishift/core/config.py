"""Pydantic v2 configuration, host-rule, and history schemas for VeriShift."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

DEFAULT_CONFIG_FILENAME = ".verishift.yml"
DEFAULT_HISTORY_FILENAME = ".verishift-history.json"

_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_ENV_VAR_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_CRON_FIELD_RE = re.compile(r"^[0-9*,/-]+$")
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")


def _ensure_utc(value: datetime) -> datetime:
    """Normalize a datetime to timezone-aware UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class AudienceLevel(StrEnum):
    """Target audience detail level for VeriShift reports."""

    BEGINNER = "beginner"
    INTERMEDIATE = "intermediate"
    SENIOR = "senior"
    ALL = "all"


class BudgetTier(StrEnum):
    """Cost tier constraint for suggested improvements."""

    FREE_ONLY = "free-only"
    LOW_COST = "low-cost"
    ENTERPRISE = "enterprise"


class LLMProvider(StrEnum):
    """Supported model-agnostic LLM backends."""

    GEMINI = "gemini"
    VERTEX_AI = "vertex_ai"
    AZURE_OPENAI = "azure_openai"
    BEDROCK = "bedrock"
    OPENAI = "openai"
    OPENAI_COMPATIBLE = "openai_compatible"
    ANTHROPIC = "anthropic"
    OLLAMA = "ollama"


class OutputFormat(StrEnum):
    """Supported report output formats."""

    MARKDOWN = "markdown"
    JSON = "json"
    GITHUB_ISSUE = "github-issue"


class SuggestionStatus(StrEnum):
    """Lifecycle status of a tracked VeriShift suggestion."""

    REPORTED = "reported"
    ACCEPTED = "accepted"
    DISMISSED = "dismissed"
    IMPLEMENTED = "implemented"


class ChecksConfig(BaseModel):
    """Per-check feature toggles giving teams full control over what VeriShift runs."""

    model_config = ConfigDict(extra="forbid")

    trend_audit: bool = True
    drift_gate: bool = True
    security_scan: bool = True
    auto_pr: bool = False
    disabled_categories: list[str] = Field(default_factory=list)

    @field_validator("disabled_categories")
    @classmethod
    def _validate_disabled_categories(cls, categories: list[str]) -> list[str]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw in categories:
            normalized = raw.strip().lower()
            if not normalized:
                msg = "checks.disabled_categories entries must not be blank."
                raise ValueError(msg)
            if normalized in seen:
                msg = f"Duplicate checks.disabled_categories entry: {normalized!r}"
                raise ValueError(msg)
            seen.add(normalized)
            cleaned.append(normalized)
        return cleaned

    def effective_disabled_categories(self) -> frozenset[str]:
        """Return all suggestion categories suppressed by explicit list or check toggles."""
        disabled = set(self.disabled_categories)
        if not self.security_scan:
            disabled.add("security")
        return frozenset(disabled)


class ConstraintsConfig(BaseModel):
    """Project-level guardrails restricting what VeriShift may recommend."""

    model_config = ConfigDict(extra="forbid")

    allow_ui_redesign: bool = False
    allow_schema_changes: bool = False
    budget: BudgetTier = BudgetTier.FREE_ONLY


class LLMConfig(BaseModel):
    """Model-agnostic LLM provider configuration."""

    model_config = ConfigDict(extra="forbid")

    provider: LLMProvider = LLMProvider.GEMINI
    model: str = Field(default="auto-latest", min_length=1)
    search_grounding: bool = True
    base_url: str | None = None
    project_id: str | None = None
    location: str | None = None
    deployment: str | None = None
    api_version: str | None = None

    @field_validator("model")
    @classmethod
    def _validate_model(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            msg = "LLM model must not be blank."
            raise ValueError(msg)
        return stripped

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip().rstrip("/")
        parsed = urlparse(stripped)
        scheme = parsed.scheme.lower()
        hostname = (parsed.hostname or "").lower()
        if not hostname:
            msg = "llm.base_url must be a valid URL with a hostname."
            raise ValueError(msg)
        if scheme == "https" or (scheme == "http" and hostname in {"localhost", "127.0.0.1"}):
            return stripped
        msg = "llm.base_url must use https:// (http:// is allowed only for localhost)."
        raise ValueError(msg)


class HostRule(BaseModel):
    """Domain-scoped credential rule (Renovate pattern) preventing token leakage."""

    model_config = ConfigDict(extra="forbid")

    match_host: str = Field(min_length=1)
    env_token: str = Field(min_length=1)

    @field_validator("match_host")
    @classmethod
    def _validate_match_host(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized or len(normalized) > 253 or not _HOSTNAME_RE.match(normalized):
            msg = (
                "match_host must be an exact DNS hostname without scheme, port, path, "
                "or wildcards (e.g., 'artifactory.internal.company.com')."
            )
            raise ValueError(msg)
        return normalized

    @field_validator("env_token")
    @classmethod
    def _validate_env_token(cls, value: str) -> str:
        stripped = value.strip()
        if not _ENV_VAR_RE.match(stripped):
            msg = (
                "env_token must be an uppercase environment variable name "
                "(e.g., 'INTERNAL_ARTIFACTORY_TOKEN'), never a raw secret."
            )
            raise ValueError(msg)
        return stripped

    def matches_url(self, url: str) -> bool:
        """Return True iff the URL's exact hostname matches over HTTPS (or localhost HTTP)."""
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        hostname = (parsed.hostname or "").lower()
        if not hostname or hostname != self.match_host:
            return False
        if scheme == "https":
            return True
        return scheme == "http" and hostname in {"localhost", "127.0.0.1"}

    def resolve_token(self, environ: Mapping[str, str] | None = None) -> SecretStr | None:
        """Resolve the referenced environment variable as a SecretStr if non-empty."""
        source = os.environ if environ is None else environ
        raw = source.get(self.env_token)
        if raw is None or not raw.strip():
            return None
        return SecretStr(raw)


class LimitsConfig(BaseModel):
    """Execution budgets and anti-noise thresholds."""

    model_config = ConfigDict(extra="forbid")

    max_suggestions_per_run: int = Field(default=3, ge=1, le=50)
    snooze_dismissed_days: int = Field(default=90, ge=0, le=3650)
    max_cost_per_run_usd: float = Field(default=0.50, ge=0.0)


class ScheduleConfig(BaseModel):
    """Cron schedules for automated VeriShift runs."""

    model_config = ConfigDict(extra="forbid")

    trend_audit: str = "0 9 * * 1"
    security_scan: str = "0 6 * * *"

    @field_validator("trend_audit", "security_scan")
    @classmethod
    def _validate_cron(cls, value: str) -> str:
        fields = value.strip().split()
        if len(fields) != 5 or any(not _CRON_FIELD_RE.match(part) for part in fields):
            msg = "Cron expression must be a standard 5-field schedule (e.g., '0 9 * * 1')."
            raise ValueError(msg)
        return " ".join(fields)


class RedactionConfig(BaseModel):
    """Custom redaction settings applied before any external LLM call."""

    model_config = ConfigDict(extra="forbid")

    custom_patterns: list[str] = Field(default_factory=list)

    @field_validator("custom_patterns")
    @classmethod
    def _validate_custom_patterns(cls, patterns: list[str]) -> list[str]:
        validated: list[str] = []
        for pattern in patterns:
            if not pattern or not pattern.strip():
                msg = "Custom redaction regex patterns must not be blank."
                raise ValueError(msg)
            try:
                compiled = re.compile(pattern)
            except re.error as exc:
                msg = f"Invalid custom redaction regex {pattern!r}: {exc}"
                raise ValueError(msg) from exc
            if compiled.search("") is not None:
                msg = f"Custom redaction regex must not match an empty string: {pattern!r}"
                raise ValueError(msg)
            validated.append(pattern)
        return validated


class OutputConfig(BaseModel):
    """Reporting destination and minimum relevance score threshold."""

    model_config = ConfigDict(extra="forbid")

    format: OutputFormat = OutputFormat.GITHUB_ISSUE
    min_score_to_report: int = Field(default=11, ge=0, le=15)


class VeriShiftConfig(BaseModel):
    """Root schema for `.verishift.yml` in a target repository."""

    model_config = ConfigDict(extra="forbid")

    project_name: str = Field(min_length=1)
    audience_level: AudienceLevel = AudienceLevel.ALL
    docs_paths: list[str] = Field(
        default_factory=lambda: [
            "docs/DOMAIN.md",
            "docs/ARCHITECTURE_AND_DATA.md",
            "AGENTS.md",
        ],
        min_length=1,
    )
    constraints: ConstraintsConfig = Field(default_factory=ConstraintsConfig)
    checks: ChecksConfig = Field(default_factory=ChecksConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    host_rules: list[HostRule] = Field(default_factory=list)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    schedule: ScheduleConfig = Field(default_factory=ScheduleConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)
    redaction: RedactionConfig = Field(default_factory=RedactionConfig)

    @field_validator("project_name")
    @classmethod
    def _validate_project_name(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            msg = "project_name must not be blank."
            raise ValueError(msg)
        return stripped

    @field_validator("docs_paths")
    @classmethod
    def _validate_docs_paths(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw_path in values:
            stripped = raw_path.strip()
            if not stripped:
                msg = "docs_paths entries must not be blank."
                raise ValueError(msg)
            posix_path = PurePosixPath(stripped.replace("\\", "/"))
            if (
                posix_path.is_absolute()
                or ".." in posix_path.parts
                or str(posix_path) == "."
                or re.match(r"^[a-zA-Z]:", stripped)
            ):
                msg = f"docs_paths entry must be a relative path within the repo: {raw_path!r}"
                raise ValueError(msg)
            normalized = str(posix_path)
            if normalized in seen:
                msg = f"Duplicate docs_paths entry: {normalized!r}"
                raise ValueError(msg)
            seen.add(normalized)
            cleaned.append(normalized)
        return cleaned

    @field_validator("host_rules")
    @classmethod
    def _validate_unique_hosts(cls, rules: list[HostRule]) -> list[HostRule]:
        seen: set[str] = set()
        for rule in rules:
            if rule.match_host in seen:
                msg = f"Duplicate host_rules entry for host: {rule.match_host!r}"
                raise ValueError(msg)
            seen.add(rule.match_host)
        return rules

    def get_host_rule(self, url: str) -> HostRule | None:
        """Return the matching HostRule for `url`, or None if no host rule matches."""
        for rule in self.host_rules:
            if rule.matches_url(url):
                return rule
        return None

    def resolve_token_for_url(
        self,
        url: str,
        environ: Mapping[str, str] | None = None,
    ) -> SecretStr | None:
        """Return the domain-scoped SecretStr token for `url`, or None if unmatched/unset."""
        rule = self.get_host_rule(url)
        if rule is None:
            return None
        return rule.resolve_token(environ=environ)


class SuggestionRecord(BaseModel):
    """Historical state of a single VeriShift suggestion."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    category: str = Field(default="general", min_length=1)
    score: int = Field(ge=0, le=15)
    status: SuggestionStatus = SuggestionStatus.REPORTED
    first_seen_at: datetime
    last_seen_at: datetime
    dismissed_at: datetime | None = None
    snoozed_until: datetime | None = None

    @field_validator("id", "title", "category")
    @classmethod
    def _validate_non_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            msg = "Field must not be blank."
            raise ValueError(msg)
        return stripped

    @field_validator("first_seen_at", "last_seen_at")
    @classmethod
    def _normalize_required_dt(cls, value: datetime) -> datetime:
        return _ensure_utc(value)

    @field_validator("dismissed_at", "snoozed_until")
    @classmethod
    def _normalize_optional_dt(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _ensure_utc(value)

    @model_validator(mode="after")
    def _validate_lifecycle(self) -> SuggestionRecord:
        if self.last_seen_at < self.first_seen_at:
            msg = "last_seen_at must be greater than or equal to first_seen_at."
            raise ValueError(msg)
        if self.status == SuggestionStatus.DISMISSED and self.dismissed_at is None:
            msg = "dismissed_at is required when status is 'dismissed'."
            raise ValueError(msg)
        if (
            self.dismissed_at is not None
            and self.snoozed_until is not None
            and self.snoozed_until < self.dismissed_at
        ):
            msg = "snoozed_until must be greater than or equal to dismissed_at."
            raise ValueError(msg)
        return self


class VeriShiftHistory(BaseModel):
    """Schema for `.verishift-history.json` tracking verified commits and snoozed suggestions."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(default=1, ge=1)
    last_verified_commit: str | None = None
    last_run_at: datetime | None = None
    suggestions: list[SuggestionRecord] = Field(default_factory=list)

    @field_validator("last_verified_commit")
    @classmethod
    def _validate_commit_sha(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if not _GIT_SHA_RE.match(normalized):
            msg = "last_verified_commit must be a 7-40 character hexadecimal Git commit SHA."
            raise ValueError(msg)
        return normalized

    @field_validator("last_run_at")
    @classmethod
    def _normalize_last_run_at(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _ensure_utc(value)

    @field_validator("suggestions")
    @classmethod
    def _validate_unique_suggestion_ids(
        cls,
        records: list[SuggestionRecord],
    ) -> list[SuggestionRecord]:
        seen: set[str] = set()
        for record in records:
            if record.id in seen:
                msg = f"Duplicate suggestion id in history: {record.id!r}"
                raise ValueError(msg)
            seen.add(record.id)
        return records

    def is_snoozed(
        self,
        suggestion_id: str,
        *,
        snooze_days: int = 90,
        now: datetime | None = None,
    ) -> bool:
        """Return True if `suggestion_id` was dismissed and is still within its snooze window."""
        current_time = datetime.now(UTC) if now is None else _ensure_utc(now)
        for record in self.suggestions:
            if record.id != suggestion_id:
                continue
            if record.status != SuggestionStatus.DISMISSED:
                return False
            if record.snoozed_until is not None:
                return current_time < record.snoozed_until
            if record.dismissed_at is not None and snooze_days > 0:
                return current_time < (record.dismissed_at + timedelta(days=snooze_days))
            return False
        return False


def load_config(path: Path) -> VeriShiftConfig:
    """Load and validate a `.verishift.yml` configuration file."""
    if not path.is_file():
        msg = f"Configuration file not found: {path}"
        raise FileNotFoundError(msg)
    raw_text = path.read_text(encoding="utf-8")
    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        msg = f"Invalid YAML syntax in configuration file {path}: {exc}"
        raise ValueError(msg) from exc
    if not isinstance(data, dict):
        msg = f"Configuration file must contain a YAML mapping: {path}"
        raise ValueError(msg)
    return VeriShiftConfig.model_validate(data)


def load_history(path: Path) -> VeriShiftHistory:
    """Load and validate `.verishift-history.json`, returning an empty history if absent."""
    if not path.exists():
        return VeriShiftHistory()
    if not path.is_file():
        msg = f"History path is not a file: {path}"
        raise ValueError(msg)
    raw_text = path.read_text(encoding="utf-8")
    return VeriShiftHistory.model_validate_json(raw_text)


def save_history(history: VeriShiftHistory, path: Path) -> None:
    """Persist a `VeriShiftHistory` model to formatted UTF-8 JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(history.model_dump_json(indent=2) + "\n", encoding="utf-8")


__all__ = [
    "AudienceLevel",
    "BudgetTier",
    "ChecksConfig",
    "ConstraintsConfig",
    "DEFAULT_CONFIG_FILENAME",
    "DEFAULT_HISTORY_FILENAME",
    "HostRule",
    "LLMConfig",
    "LLMProvider",
    "LimitsConfig",
    "OutputConfig",
    "OutputFormat",
    "RedactionConfig",
    "ScheduleConfig",
    "SuggestionRecord",
    "SuggestionStatus",
    "VeriShiftConfig",
    "VeriShiftHistory",
    "load_config",
    "load_history",
    "save_history",
]
