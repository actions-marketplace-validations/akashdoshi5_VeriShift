"""Secret and sensitive-data redactor applied before any external LLM request."""

from __future__ import annotations

import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from verishift.core.config import VeriShiftConfig

logger = logging.getLogger(__name__)

_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_KEY_LEFT_BOUNDARY = r"(?<![A-Za-z0-9_-])"
_KEY_RIGHT_BOUNDARY = r"(?![A-Za-z0-9_-])"


@dataclass(frozen=True)
class _RedactionRule:
    """Internal compiled redaction pattern definition."""

    category: str
    pattern: re.Pattern[str]
    preserve_prefix_group: int | None = None
    preserve_suffix_group: int | None = None


_BUILTIN_RULES: tuple[_RedactionRule, ...] = (
    _RedactionRule(
        category="pem_private_key",
        pattern=re.compile(
            r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----[\s\S]*?"
            r"-----END (?:[A-Z0-9]+ )?PRIVATE KEY-----"
        ),
    ),
    _RedactionRule(
        category="gemini_api_key",
        pattern=re.compile(rf"{_KEY_LEFT_BOUNDARY}AIza[0-9A-Za-z_-]{{35}}{_KEY_RIGHT_BOUNDARY}"),
    ),
    _RedactionRule(
        category="anthropic_api_key",
        pattern=re.compile(
            rf"{_KEY_LEFT_BOUNDARY}sk-ant-(?:api\d{{2}}-)?[A-Za-z0-9_-]{{20,}}{_KEY_RIGHT_BOUNDARY}"
        ),
    ),
    _RedactionRule(
        category="openai_api_key",
        pattern=re.compile(
            rf"{_KEY_LEFT_BOUNDARY}sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{{20,}}"
            rf"{_KEY_RIGHT_BOUNDARY}"
        ),
    ),
    _RedactionRule(
        category="github_token",
        pattern=re.compile(
            rf"{_KEY_LEFT_BOUNDARY}"
            r"(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"
            rf"{_KEY_RIGHT_BOUNDARY}"
        ),
    ),
    _RedactionRule(
        category="aws_access_key",
        pattern=re.compile(
            rf"{_KEY_LEFT_BOUNDARY}"
            r"(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}"
            rf"{_KEY_RIGHT_BOUNDARY}"
        ),
    ),
    _RedactionRule(
        category="aws_secret_access_key",
        pattern=re.compile(
            r"(?i)(\baws[_-]?secret(?:[_-]?access)?[_-]?key\b\s*[:=]\s*['\"]?)"
            r"([A-Za-z0-9/+=]{40})(['\"]?)"
        ),
        preserve_prefix_group=1,
        preserve_suffix_group=3,
    ),
    _RedactionRule(
        category="url_credentials",
        pattern=re.compile(
            r"(?<![A-Za-z0-9+.-])([a-zA-Z][a-zA-Z0-9+.-]{1,20}://)([^/\s:@]+:[^/\s@]+)(@)"
        ),
        preserve_prefix_group=1,
        preserve_suffix_group=3,
    ),
    _RedactionRule(
        category="bearer_token",
        pattern=re.compile(
            r"(?i)(\bAuthorization\s*[:=]\s*['\"]?Bearer\s+)([A-Za-z0-9._~+/=-]{8,})"
        ),
        preserve_prefix_group=1,
    ),
    _RedactionRule(
        category="bearer_token",
        pattern=re.compile(
            r"(\b[Bb][Ee][Aa][Rr][Ee][Rr]\s+)"
            r"(?:(?=[A-Za-z0-9._~+/=-]*[0-9._~+/=-])[A-Za-z0-9._~+/=-]{12,}"
            r"|(?=[A-Za-z]*(?:[a-z][A-Z]|[A-Z][a-z]))[A-Za-z]{20,})"
        ),
        preserve_prefix_group=1,
    ),
    _RedactionRule(
        category="private_ipv4",
        pattern=re.compile(
            rf"(?<![0-9.])("
            rf"10\.{_OCTET}\.{_OCTET}\.{_OCTET}"
            rf"|172\.(?:1[6-9]|2\d|3[01])\.{_OCTET}\.{_OCTET}"
            rf"|192\.168\.{_OCTET}\.{_OCTET}"
            rf"|169\.254\.{_OCTET}\.{_OCTET}"
            rf")(?![0-9.])"
        ),
    ),
)


class RedactionSummary(BaseModel):
    """Lightweight, secret-free summary of redactions performed on a payload."""

    model_config = ConfigDict(extra="forbid")

    total_redactions: int = Field(default=0, ge=0)
    counts_by_category: dict[str, int] = Field(default_factory=dict)

    @property
    def has_redactions(self) -> bool:
        """Return True if at least one secret or sensitive pattern was redacted."""
        return self.total_redactions > 0


class RedactionResult(BaseModel):
    """Result returned by `Redactor.redact` containing sanitized text and summary counts."""

    model_config = ConfigDict(extra="forbid")

    sanitized_text: str
    summary: RedactionSummary


def merge_redaction_summaries(
    first: RedactionSummary,
    second: RedactionSummary,
) -> RedactionSummary:
    """Combine two secret-free `RedactionSummary` instances."""
    merged: dict[str, int] = dict(first.counts_by_category)
    for category, count in second.counts_by_category.items():
        merged[category] = merged.get(category, 0) + count
    return RedactionSummary(
        total_redactions=first.total_redactions + second.total_redactions,
        counts_by_category=merged,
    )


class Redactor:
    """Regex-based redactor for API keys, tokens, private IPs, and custom patterns."""

    def __init__(self, custom_patterns: Sequence[str] | None = None) -> None:
        custom_rules: list[_RedactionRule] = []
        for pattern in custom_patterns or ():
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
            custom_rules.append(_RedactionRule(category="custom", pattern=compiled))
        self._rules: tuple[_RedactionRule, ...] = _BUILTIN_RULES + tuple(custom_rules)

    @classmethod
    def from_config(cls, config: VeriShiftConfig) -> Redactor:
        """Build a `Redactor` using custom patterns defined in `.verishift.yml`."""
        return cls(custom_patterns=config.redaction.custom_patterns)

    def redact(self, text: str) -> RedactionResult:
        """Sanitize `text` and return the redacted text alongside secret-free category counts."""
        sanitized = text
        counts: dict[str, int] = {}

        for rule in self._rules:
            placeholder = f"[REDACTED:{rule.category}]"

            def _replace(
                match: re.Match[str],
                _rule: _RedactionRule = rule,
                _placeholder: str = placeholder,
            ) -> str:
                prefix = (
                    match.group(_rule.preserve_prefix_group)
                    if _rule.preserve_prefix_group is not None
                    else ""
                )
                suffix = (
                    match.group(_rule.preserve_suffix_group)
                    if _rule.preserve_suffix_group is not None
                    else ""
                )
                return f"{prefix}{_placeholder}{suffix}"

            sanitized, count = rule.pattern.subn(_replace, sanitized)
            if count > 0:
                counts[rule.category] = counts.get(rule.category, 0) + count

        total = sum(counts.values())
        summary = RedactionSummary(total_redactions=total, counts_by_category=counts)
        if total > 0:
            logger.debug(
                "Redacted %d sensitive item(s) across categories: %s",
                total,
                counts,
            )
        return RedactionResult(sanitized_text=sanitized, summary=summary)


def redact_text(
    text: str,
    *,
    custom_patterns: Sequence[str] | None = None,
    config: VeriShiftConfig | None = None,
) -> RedactionResult:
    """Convenience helper to redact `text` with built-in and optional custom patterns."""
    patterns: list[str] = []
    if config is not None:
        patterns.extend(config.redaction.custom_patterns)
    if custom_patterns is not None:
        patterns.extend(custom_patterns)
    return Redactor(custom_patterns=patterns).redact(text)


__all__ = [
    "RedactionResult",
    "RedactionSummary",
    "Redactor",
    "merge_redaction_summaries",
    "redact_text",
]
