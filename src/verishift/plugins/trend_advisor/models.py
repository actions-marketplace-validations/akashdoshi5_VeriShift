"""Pydantic v2 schemas for the isolated `trend_advisor` plugin."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, computed_field, field_validator, model_validator

from verishift.core.config import AudienceLevel, LLMProvider
from verishift.core.drift_gate import DriftReport
from verishift.core.llm_adapter import GroundingCitation, TokenUsage
from verishift.core.redactor import RedactionSummary


class AuditStatus(StrEnum):
    """High-level outcome of a `trend_advisor` audit execution."""

    COMPLETED = "completed"
    DRY_RUN = "dry_run"
    PAUSED_DRIFT = "paused_drift"
    SKIPPED = "skipped"


class RubricDimension(BaseModel):
    """Single dimension in the health or suggestion scoring rubric."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    min_points: int = Field(default=0, ge=0)
    max_points: int = Field(ge=1)
    criteria: str = Field(min_length=1)


class RubricSection(BaseModel):
    """Structured rubric block inside `prompts/trend_audit.yaml`."""

    model_config = ConfigDict(extra="forbid")

    scale: str = Field(min_length=1)
    dimensions: list[RubricDimension] = Field(min_length=1)


class AudienceFormattingRubric(BaseModel):
    """Multi-audience presentation guidance loaded from `prompts/trend_audit.yaml`."""

    model_config = ConfigDict(extra="forbid")

    executive_summary: str = Field(min_length=1)
    guided_steps: str = Field(min_length=1)
    technical_tradeoffs: str = Field(min_length=1)


class TrendAuditRubric(BaseModel):
    """Complete rubric specification for Baseline Health Score and 15-point suggestions."""

    model_config = ConfigDict(extra="forbid")

    baseline_health_score: RubricSection
    suggestion_rubric: RubricSection
    audience_formatting: AudienceFormattingRubric


class TrendAuditPromptTemplate(BaseModel):
    """Validated schema for `prompts/trend_audit.yaml`."""

    model_config = ConfigDict(extra="forbid")

    version: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    system_prompt: str = Field(min_length=1)
    rubric: TrendAuditRubric
    user_prompt_template: str = Field(min_length=1)


class HealthBreakdown(BaseModel):
    """Four-pillar breakdown contributing to the 0–100 Baseline Health Score."""

    model_config = ConfigDict(extra="forbid")

    architecture_maintainability: int = Field(ge=0, le=25)
    security_dependency_hygiene: int = Field(ge=0, le=25)
    performance_reliability: int = Field(ge=0, le=25)
    documentation_operational_readiness: int = Field(ge=0, le=25)


class SuggestionScore(BaseModel):
    """15-point suggestion score (Impact 1–5, Drop-in Safety 1–5, Effort 1–5)."""

    model_config = ConfigDict(extra="forbid")

    impact: int = Field(ge=1, le=5)
    drop_in_safety: int = Field(ge=1, le=5)
    effort: int = Field(ge=1, le=5)

    @model_validator(mode="before")
    @classmethod
    def _strip_computed_total(cls, data: object) -> object:
        """Allow round-tripping serialized `total` without failing `extra='forbid'`."""
        if isinstance(data, dict) and "total" in data:
            return {k: v for k, v in data.items() if k != "total"}
        return data

    @computed_field
    @property
    def total(self) -> int:
        """Compute total score out of 15."""
        return self.impact + self.drop_in_safety + self.effort


class TrendSuggestion(BaseModel):
    """A single multi-audience improvement suggestion produced by `trend_advisor`."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    category: str = Field(default="general", min_length=1)
    summary: str = Field(min_length=1)
    score: SuggestionScore
    guided_steps: list[str] = Field(default_factory=list)
    technical_tradeoffs: str = Field(default="")

    @field_validator("id", "title", "category", "summary")
    @classmethod
    def _strip_required(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            msg = "Field must not be blank."
            raise ValueError(msg)
        return stripped


class LLMAuditPayload(BaseModel):
    """Structured JSON payload expected from the model-agnostic LLM adapter."""

    model_config = ConfigDict(extra="forbid")

    baseline_health_score: int = Field(ge=0, le=100)
    health_breakdown: HealthBreakdown | None = None
    executive_summary: str = Field(min_length=1)
    suggestions: list[TrendSuggestion] = Field(default_factory=list)


class AuditReport(BaseModel):
    """Final structured report returned by `run_trend_audit`."""

    model_config = ConfigDict(extra="forbid")

    project_name: str
    status: AuditStatus
    audience_level: AudienceLevel
    provider: LLMProvider
    model: str
    drift: DriftReport
    redaction: RedactionSummary = Field(default_factory=RedactionSummary)
    ingested_docs: list[str] = Field(default_factory=list)
    missing_docs: list[str] = Field(default_factory=list)
    baseline_health_score: int | None = Field(default=None, ge=0, le=100)
    health_breakdown: HealthBreakdown | None = None
    executive_summary: str = ""
    suggestions: list[TrendSuggestion] = Field(default_factory=list)
    filtered_below_min_score_count: int = Field(default=0, ge=0)
    filtered_snoozed_count: int = Field(default=0, ge=0)
    filtered_disabled_category_count: int = Field(default=0, ge=0)
    filtered_over_limit_count: int = Field(default=0, ge=0)
    usage: TokenUsage = Field(default_factory=TokenUsage)
    citations: list[GroundingCitation] = Field(default_factory=list)
    warning: str | None = None
    rendered_prompt: str | None = None


__all__ = [
    "AudienceFormattingRubric",
    "AuditReport",
    "AuditStatus",
    "HealthBreakdown",
    "LLMAuditPayload",
    "RubricDimension",
    "RubricSection",
    "SuggestionScore",
    "TrendAuditPromptTemplate",
    "TrendAuditRubric",
    "TrendSuggestion",
]
