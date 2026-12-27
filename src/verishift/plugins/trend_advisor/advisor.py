"""Isolated `trend_advisor` plugin pipeline and multi-audience report renderer."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Literal

import yaml
from pydantic import ValidationError

from verishift.core.config import (
    DEFAULT_CONFIG_FILENAME,
    DEFAULT_HISTORY_FILENAME,
    AudienceLevel,
    LLMProvider,
    SuggestionRecord,
    SuggestionStatus,
    VeriShiftConfig,
    VeriShiftHistory,
    load_config,
    load_history,
    save_history,
)
from verishift.core.drift_gate import DriftReport, DriftStatus, GitRunner, check_drift_from_config
from verishift.core.llm_adapter import (
    LLMAdapter,
    LLMRequest,
    LLMRequestError,
    create_llm_adapter,
)
from verishift.core.redactor import RedactionSummary, Redactor, merge_redaction_summaries
from verishift.plugins.trend_advisor.models import (
    AuditReport,
    AuditStatus,
    HealthBreakdown,
    LLMAuditPayload,
    SuggestionScore,
    TrendAuditPromptTemplate,
    TrendSuggestion,
)

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)


def load_trend_audit_prompt(prompt_path: Path | None = None) -> TrendAuditPromptTemplate:
    """Load and validate `prompts/trend_audit.yaml`."""
    if prompt_path is not None:
        raw_text = prompt_path.read_text(encoding="utf-8")
    else:
        raw_text = (
            resources.files("verishift.prompts")
            .joinpath("trend_audit.yaml")
            .read_text(encoding="utf-8")
        )
    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        msg = f"Invalid YAML syntax in prompt template: {exc}"
        raise ValueError(msg) from exc
    if not isinstance(parsed, dict):
        msg = "Prompt template YAML must contain a top-level mapping."
        raise ValueError(msg)
    return TrendAuditPromptTemplate.model_validate(parsed)


def _format_rubric_instructions(template: TrendAuditPromptTemplate) -> str:
    """Render the YAML rubric into structured prompt instructions."""
    lines: list[str] = [
        f"### Baseline Health Score ({template.rubric.baseline_health_score.scale})",
    ]
    for dim in template.rubric.baseline_health_score.dimensions:
        lines.append(f"- **{dim.name} (0-{dim.max_points}):** {dim.criteria}")

    lines.append("")
    lines.append(f"### 15-Point Suggestion Rubric ({template.rubric.suggestion_rubric.scale})")
    for dim in template.rubric.suggestion_rubric.dimensions:
        lines.append(f"- **{dim.name} ({dim.min_points}-{dim.max_points}):** {dim.criteria}")

    fmt = template.rubric.audience_formatting
    lines.extend(
        [
            "",
            "### Multi-Audience Formatting Rules",
            f"- **Executive Summary:** {fmt.executive_summary}",
            f"- **Guided Steps (Beginners):** {fmt.guided_steps}",
            f"- **Technical Trade-offs (Seniors):** {fmt.technical_tradeoffs}",
        ]
    )
    return "\n".join(lines)


def _ingest_markdown_docs(
    target_dir: Path,
    docs_paths: list[str],
) -> tuple[str, list[str], list[str]]:
    """Read configured `.md` files from `target_dir`, returning combined Markdown and status."""
    resolved_root = target_dir.resolve()
    ingested: list[str] = []
    missing: list[str] = []
    sections: list[str] = []

    for rel_path in docs_paths:
        candidate = (resolved_root / rel_path).resolve()
        if not candidate.is_relative_to(resolved_root) or not candidate.is_file():
            missing.append(rel_path)
            continue
        content = candidate.read_text(encoding="utf-8").strip()
        ingested.append(rel_path)
        sections.append(f"### File: `{rel_path}`\n\n{content}")

    return "\n\n---\n\n".join(sections), ingested, missing


def _extract_llm_payload(raw_text: str) -> LLMAuditPayload:
    """Parse structured JSON (tolerating fenced code blocks) into `LLMAuditPayload`."""
    stripped = raw_text.strip()
    candidates = [stripped]
    fence_match = _JSON_FENCE_RE.search(stripped)
    if fence_match:
        candidates.insert(0, fence_match.group(1).strip())

    start_brace = stripped.find("{")
    end_brace = stripped.rfind("}")
    if start_brace != -1 and end_brace > start_brace:
        candidates.append(stripped[start_brace : end_brace + 1])

    last_error: Exception | None = None
    for candidate in candidates:
        try:
            data = json.loads(candidate)
            return LLMAuditPayload.model_validate(data)
        except (json.JSONDecodeError, ValidationError) as exc:
            last_error = exc

    msg = f"Failed to parse structured JSON audit response from LLM: {last_error}"
    raise LLMRequestError(msg) from last_error


def _build_dry_run_payload(config: VeriShiftConfig) -> LLMAuditPayload:
    """Generate a deterministic mock payload for `--dry-run` without calling an LLM."""
    return LLMAuditPayload(
        baseline_health_score=80,
        health_breakdown=HealthBreakdown(
            architecture_maintainability=20,
            security_dependency_hygiene=20,
            performance_reliability=20,
            documentation_operational_readiness=20,
        ),
        executive_summary=(
            f"[DRY RUN] Validated configuration, Drift Gate, documentation ingestion, and "
            f"secret redaction for '{config.project_name}' without invoking "
            f"{config.llm.provider.value}."
        ),
        suggestions=[
            TrendSuggestion(
                id="dry-run-sample-suggestion",
                title="Sample dry-run suggestion (no LLM credits spent)",
                category="dx",
                summary=(
                    "Placeholder recommendation demonstrating the 15-point rubric and "
                    "multi-audience formatting during `--dry-run`."
                ),
                score=SuggestionScore(impact=4, drop_in_safety=5, effort=4),
                guided_steps=[
                    "Review the rendered redacted prompt in this dry-run output.",
                    "Re-run `verishift audit` without `--dry-run` to execute a live audit.",
                ],
                technical_tradeoffs=(
                    "Dry-run mode performs zero external network calls and makes no updates "
                    "to `.verishift-history.json`, keeping CI validation deterministic and free."
                ),
            )
        ],
    )


def _filter_and_rank_suggestions(
    suggestions: list[TrendSuggestion],
    *,
    config: VeriShiftConfig,
    history: VeriShiftHistory,
    now: datetime,
) -> tuple[list[TrendSuggestion], int, int, int, int]:
    """Apply min-score, disabled-category, 90-day snooze, deterministic ranking, and max cap."""
    below_min = 0
    snoozed = 0
    disabled_cat = 0
    disabled_categories = config.checks.effective_disabled_categories()
    eligible: list[TrendSuggestion] = []

    for item in suggestions:
        if item.category.lower() in disabled_categories:
            disabled_cat += 1
            continue
        if item.score.total < config.output.min_score_to_report:
            below_min += 1
            continue
        if history.is_snoozed(
            item.id,
            snooze_days=config.limits.snooze_dismissed_days,
            now=now,
        ):
            snoozed += 1
            continue
        eligible.append(item)

    eligible.sort(
        key=lambda s: (-s.score.total, -s.score.impact, -s.score.drop_in_safety, s.id),
    )

    max_allowed = config.limits.max_suggestions_per_run
    over_limit = max(0, len(eligible) - max_allowed)
    return eligible[:max_allowed], below_min, snoozed, disabled_cat, over_limit


def _update_history(
    history: VeriShiftHistory,
    *,
    reported_suggestions: list[TrendSuggestion],
    head_commit: str | None,
    update_verified_commit: bool,
    now: datetime,
) -> VeriShiftHistory:
    """Return an updated `VeriShiftHistory` preserving existing dismissal/snooze records."""
    by_id: dict[str, SuggestionRecord] = {rec.id: rec for rec in history.suggestions}

    for suggestion in reported_suggestions:
        existing = by_id.get(suggestion.id)
        if existing is not None:
            by_id[suggestion.id] = existing.model_copy(
                update={
                    "title": suggestion.title,
                    "category": suggestion.category,
                    "score": suggestion.score.total,
                    "last_seen_at": now,
                }
            )
        else:
            by_id[suggestion.id] = SuggestionRecord(
                id=suggestion.id,
                title=suggestion.title,
                category=suggestion.category,
                score=suggestion.score.total,
                status=SuggestionStatus.REPORTED,
                first_seen_at=now,
                last_seen_at=now,
            )

    new_commit = (
        head_commit if (update_verified_commit and head_commit) else history.last_verified_commit
    )
    return VeriShiftHistory(
        schema_version=history.schema_version,
        last_verified_commit=new_commit,
        last_run_at=now,
        suggestions=list(by_id.values()),
    )


def _render_audit_prompt(
    template: TrendAuditPromptTemplate,
    config: VeriShiftConfig,
    redactor: Redactor,
    raw_docs: str,
) -> tuple[str, RedactionSummary]:
    """Redact ingested docs and the fully rendered prompt to guarantee zero leakage."""
    redacted_docs = redactor.redact(raw_docs)
    constraints_payload: dict[str, object] = config.constraints.model_dump(mode="json")
    disabled_categories = sorted(config.checks.effective_disabled_categories())
    if disabled_categories:
        constraints_payload["disabled_suggestion_categories"] = disabled_categories
    constraints_yaml = yaml.safe_dump(constraints_payload, sort_keys=False).strip()
    rendered = template.user_prompt_template.format(
        project_name=config.project_name,
        audience_level=config.audience_level.value,
        max_suggestions=config.limits.max_suggestions_per_run,
        min_score=config.output.min_score_to_report,
        constraints_yaml=constraints_yaml,
        rubric_instructions=_format_rubric_instructions(template),
        documents_markdown=redacted_docs.sanitized_text,
    )
    final_redaction = redactor.redact(rendered)
    combined_summary = merge_redaction_summaries(redacted_docs.summary, final_redaction.summary)
    return final_redaction.sanitized_text, combined_summary


def _build_paused_drift_report(config: VeriShiftConfig, drift: DriftReport) -> AuditReport:
    """Build a paused report when the Drift Gate detects stale documentation."""
    changed = ", ".join(drift.changed_high_signal_files)
    baseline_ref = drift.last_verified_commit[:7] if drift.last_verified_commit else "baseline"
    warning = (
        f"Drift Gate paused audit: high-signal files changed ({changed}) since "
        f"{baseline_ref} with zero updates to configured `.md` docs. "
        "Update your docs or re-run with `--ignore-drift`."
    )
    return AuditReport(
        project_name=config.project_name,
        status=AuditStatus.PAUSED_DRIFT,
        audience_level=config.audience_level,
        provider=config.llm.provider,
        model=config.llm.model,
        drift=drift,
        warning=warning,
    )


def _execute_dry_run(
    *,
    config: VeriShiftConfig,
    history: VeriShiftHistory,
    drift: DriftReport,
    redaction_summary: RedactionSummary,
    ingested_docs: list[str],
    missing_docs: list[str],
    user_prompt: str,
    now: datetime,
) -> AuditReport:
    """Build a deterministic dry-run report without invoking an LLM or mutating history."""
    mock_payload = _build_dry_run_payload(config)
    filtered, below_min, snoozed, disabled_cat, over_limit = _filter_and_rank_suggestions(
        mock_payload.suggestions,
        config=config,
        history=history,
        now=now,
    )
    return AuditReport(
        project_name=config.project_name,
        status=AuditStatus.DRY_RUN,
        audience_level=config.audience_level,
        provider=config.llm.provider,
        model=config.llm.model,
        drift=drift,
        redaction=redaction_summary,
        ingested_docs=ingested_docs,
        missing_docs=missing_docs,
        baseline_health_score=mock_payload.baseline_health_score,
        health_breakdown=mock_payload.health_breakdown,
        executive_summary=mock_payload.executive_summary,
        suggestions=filtered,
        filtered_below_min_score_count=below_min,
        filtered_snoozed_count=snoozed,
        filtered_disabled_category_count=disabled_cat,
        filtered_over_limit_count=over_limit,
        rendered_prompt=user_prompt,
    )


def run_trend_audit(
    target_dir: Path,
    *,
    config: VeriShiftConfig | None = None,
    config_path: Path | None = None,
    history_path: Path | None = None,
    prompt_path: Path | None = None,
    dry_run: bool = False,
    ignore_drift: bool = False,
    llm_provider: LLMProvider | None = None,
    llm_adapter: LLMAdapter | None = None,
    git_runner: GitRunner | None = None,
    now: datetime | None = None,
) -> AuditReport:
    """Execute the full `trend_advisor` audit pipeline on `target_dir`."""
    resolved_dir = target_dir.resolve()
    resolved_config_path = (
        config_path if config_path is not None else resolved_dir / DEFAULT_CONFIG_FILENAME
    )
    resolved_history_path = (
        history_path if history_path is not None else resolved_dir / DEFAULT_HISTORY_FILENAME
    )
    current_time = datetime.now(UTC) if now is None else now

    loaded_config = config if config is not None else load_config(resolved_config_path)
    if llm_provider is not None:
        loaded_config = loaded_config.model_copy(
            update={"llm": loaded_config.llm.model_copy(update={"provider": llm_provider})}
        )
    history = load_history(resolved_history_path)

    if not loaded_config.checks.trend_audit:
        skipped_drift = DriftReport(
            status=DriftStatus.SKIPPED,
            is_stale=False,
            last_verified_commit=history.last_verified_commit,
            reason="Trend audit disabled via `checks.trend_audit: false` in `.verishift.yml`.",
        )
        return AuditReport(
            project_name=loaded_config.project_name,
            status=AuditStatus.SKIPPED,
            audience_level=loaded_config.audience_level,
            provider=loaded_config.llm.provider,
            model=loaded_config.llm.model,
            drift=skipped_drift,
            executive_summary=(
                "Trend audit skipped because `checks.trend_audit` is set to `false` "
                "in `.verishift.yml`."
            ),
        )

    drift = check_drift_from_config(resolved_dir, loaded_config, history, git_runner=git_runner)

    if drift.is_stale and not ignore_drift:
        return _build_paused_drift_report(loaded_config, drift)

    raw_docs, ingested_docs, missing_docs = _ingest_markdown_docs(
        resolved_dir,
        loaded_config.docs_paths,
    )
    if not ingested_docs:
        missing_list = ", ".join(loaded_config.docs_paths)
        msg = f"No configured documentation files found in {resolved_dir} (checked: {missing_list})"
        raise FileNotFoundError(msg)

    redactor = Redactor.from_config(loaded_config)
    template = load_trend_audit_prompt(prompt_path)
    user_prompt, redaction_summary = _render_audit_prompt(
        template,
        loaded_config,
        redactor,
        raw_docs,
    )

    if dry_run:
        return _execute_dry_run(
            config=loaded_config,
            history=history,
            drift=drift,
            redaction_summary=redaction_summary,
            ingested_docs=ingested_docs,
            missing_docs=missing_docs,
            user_prompt=user_prompt,
            now=current_time,
        )

    adapter = (
        llm_adapter
        if llm_adapter is not None
        else create_llm_adapter(loaded_config, redactor=redactor)
    )
    llm_response = adapter.generate(
        LLMRequest(
            prompt=user_prompt,
            system_prompt=template.system_prompt,
            json_mode=True,
        )
    )
    payload = _extract_llm_payload(llm_response.text)
    total_redaction = merge_redaction_summaries(redaction_summary, llm_response.redaction)

    filtered, below_min, snoozed, disabled_cat, over_limit = _filter_and_rank_suggestions(
        payload.suggestions,
        config=loaded_config,
        history=history,
        now=current_time,
    )

    updated_history = _update_history(
        history,
        reported_suggestions=filtered,
        head_commit=drift.head_commit,
        update_verified_commit=not drift.is_stale,
        now=current_time,
    )
    save_history(updated_history, resolved_history_path)

    return AuditReport(
        project_name=loaded_config.project_name,
        status=AuditStatus.COMPLETED,
        audience_level=loaded_config.audience_level,
        provider=llm_response.provider,
        model=llm_response.model,
        drift=drift,
        redaction=total_redaction,
        ingested_docs=ingested_docs,
        missing_docs=missing_docs,
        baseline_health_score=payload.baseline_health_score,
        health_breakdown=payload.health_breakdown,
        executive_summary=payload.executive_summary,
        suggestions=filtered,
        filtered_below_min_score_count=below_min,
        filtered_snoozed_count=snoozed,
        filtered_disabled_category_count=disabled_cat,
        filtered_over_limit_count=over_limit,
        usage=llm_response.usage,
        citations=llm_response.citations,
    )


def _format_suggestion_markdown(
    idx: int,
    suggestion: TrendSuggestion,
    *,
    show_guided: bool,
    show_tradeoffs: bool,
) -> list[str]:
    """Render a single prioritized suggestion block for Markdown output."""
    sc = suggestion.score
    lines: list[str] = [
        "",
        f"### {idx}. {suggestion.title} (`{suggestion.id}`)",
        (
            f"**Score:** {sc.total}/15 "
            f"(Impact: {sc.impact}/5, Drop-in Safety: {sc.drop_in_safety}/5, "
            f"Effort: {sc.effort}/5) | **Category:** `{suggestion.category}`"
        ),
        "",
        suggestion.summary,
    ]
    if show_guided and suggestion.guided_steps:
        lines.append("")
        lines.append("#### Guided Steps")
        for step_idx, step in enumerate(suggestion.guided_steps, start=1):
            lines.append(f"{step_idx}. {step}")
    if show_tradeoffs and suggestion.technical_tradeoffs:
        lines.append("")
        lines.append("#### Technical Trade-offs")
        lines.append(suggestion.technical_tradeoffs)
    return lines


def format_audit_report(
    report: AuditReport,
    *,
    output_format: Literal["markdown", "json"] = "markdown",
) -> str:
    """Format an `AuditReport` as JSON or multi-audience Markdown."""
    if output_format == "json":
        return report.model_dump_json(indent=2)

    lines: list[str] = [
        f"# VeriShift Trend Audit — {report.project_name}",
        "",
        f"- **Status:** `{report.status.value}`",
        f"- **Audience Level:** `{report.audience_level.value}`",
        f"- **Provider / Model:** `{report.provider.value}` / `{report.model}`",
        f"- **Drift Gate:** `{report.drift.status.value}` — {report.drift.reason}",
        f"- **Redactions Applied:** {report.redaction.total_redactions}",
    ]

    if report.baseline_health_score is not None:
        lines.append(f"- **Baseline Health Score:** **{report.baseline_health_score} / 100**")

    if report.usage.total_tokens > 0 or report.usage.estimated_cost_usd > 0.0:
        lines.append(
            f"- **Token Usage & Cost:** {report.usage.total_tokens} tokens "
            f"(${report.usage.estimated_cost_usd:.4f})"
        )

    if report.warning:
        lines.extend(["", f"> **Warning:** {report.warning}"])
        return "\n".join(lines) + "\n"

    if report.health_breakdown is not None:
        hb = report.health_breakdown
        lines.extend(
            [
                "",
                "## Health Breakdown",
                f"- Architecture & Maintainability: {hb.architecture_maintainability} / 25",
                f"- Security & Dependency Hygiene: {hb.security_dependency_hygiene} / 25",
                f"- Performance & Reliability: {hb.performance_reliability} / 25",
                f"- Documentation & Operational Readiness: "
                f"{hb.documentation_operational_readiness} / 25",
            ]
        )

    if report.executive_summary:
        lines.extend(["", "## Executive Summary", report.executive_summary])

    lines.extend(["", "## Prioritized Suggestions"])
    if not report.suggestions:
        lines.append("_No suggestions met the configured score threshold and snooze policy._")
    else:
        show_guided = report.audience_level in {
            AudienceLevel.BEGINNER,
            AudienceLevel.INTERMEDIATE,
            AudienceLevel.ALL,
        }
        show_tradeoffs = report.audience_level in {
            AudienceLevel.INTERMEDIATE,
            AudienceLevel.SENIOR,
            AudienceLevel.ALL,
        }
        for idx, suggestion in enumerate(report.suggestions, start=1):
            lines.extend(
                _format_suggestion_markdown(
                    idx,
                    suggestion,
                    show_guided=show_guided,
                    show_tradeoffs=show_tradeoffs,
                )
            )

    if report.citations:
        lines.extend(["", "## Citations"])
        for citation in report.citations:
            label = citation.title or citation.uri
            lines.append(f"- [{label}]({citation.uri})")

    if report.rendered_prompt is not None:
        lines.extend(
            [
                "",
                "## Rendered Prompt Preview (Sanitized)",
                "````markdown",
                report.rendered_prompt,
                "````",
            ]
        )

    return "\n".join(lines) + "\n"


__all__ = [
    "format_audit_report",
    "load_trend_audit_prompt",
    "run_trend_audit",
]
