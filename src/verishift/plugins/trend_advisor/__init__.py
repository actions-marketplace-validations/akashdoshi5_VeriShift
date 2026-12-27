"""Isolated `trend_advisor` plugin for Markdown health & trend audits."""

from verishift.plugins.trend_advisor.advisor import (
    format_audit_report,
    load_trend_audit_prompt,
    run_trend_audit,
)
from verishift.plugins.trend_advisor.models import (
    AuditReport,
    AuditStatus,
    HealthBreakdown,
    LLMAuditPayload,
    SuggestionScore,
    TrendAuditPromptTemplate,
    TrendSuggestion,
)

__all__ = [
    "AuditReport",
    "AuditStatus",
    "HealthBreakdown",
    "LLMAuditPayload",
    "SuggestionScore",
    "TrendAuditPromptTemplate",
    "TrendSuggestion",
    "format_audit_report",
    "load_trend_audit_prompt",
    "run_trend_audit",
]
