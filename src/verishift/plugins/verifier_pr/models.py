"""Pydantic v2 schemas for the isolated `verifier_pr` plugin (Phase 4)."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class VerificationLayerName(StrEnum):
    """The 4 layers of VeriShift's autonomous PR verification gate."""

    SHADOW_DIFF_AND_POLICY = "shadow_diff_and_policy"
    CHARACTERIZATION_TESTS = "characterization_tests"
    SEMANTIC_SMOKE_CHECK = "semantic_smoke_check"
    LINT_AND_HYGIENE = "lint_and_hygiene"


class LayerStatus(StrEnum):
    """Execution outcome of a single verification layer."""

    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"


class ImplementationStatus(StrEnum):
    """Overall outcome of `verishift implement <suggestion_id>`."""

    VERIFIED_READY = "verified_ready"
    PR_CREATED = "pr_created"
    FAILED_AFTER_RETRIES = "failed_after_retries"
    SKIPPED_DISABLED = "skipped_disabled"
    DRY_RUN = "dry_run"


class LayerResult(BaseModel):
    """Structured outcome of a single verification layer check."""

    model_config = ConfigDict(extra="forbid")

    layer: VerificationLayerName
    status: LayerStatus
    command: str = ""
    returncode: int = 0
    summary: str
    output_excerpt: str = ""


class AttemptRecord(BaseModel):
    """Record of one bounded self-healing implementation attempt (1..3)."""

    model_config = ConfigDict(extra="forbid")

    attempt_number: int = Field(ge=1, le=3)
    patch_summary: str
    layers: list[LayerResult] = Field(default_factory=list)
    all_passed: bool


class DecisionProvenance(BaseModel):
    """Audit trail recording why, when, and how a verified change was produced."""

    model_config = ConfigDict(extra="forbid")

    suggestion_id: str = Field(min_length=1)
    base_commit: str | None = None
    branch_name: str = Field(min_length=1)
    max_attempts: int = Field(default=3, ge=1, le=3)
    attempts_used: int = Field(default=0, ge=0, le=3)
    changed_files: list[str] = Field(default_factory=list)
    verified_at: datetime


class ImplementationResult(BaseModel):
    """Final typed result returned by `run_verified_implementation`."""

    model_config = ConfigDict(extra="forbid")

    project_name: str
    suggestion_id: str
    status: ImplementationStatus
    branch_name: str
    pr_url: str | None = None
    attempts: list[AttemptRecord] = Field(default_factory=list)
    provenance: DecisionProvenance
    proof_report_markdown: str = ""
    rollback_plan_markdown: str = ""
    summary: str = ""


__all__ = [
    "AttemptRecord",
    "DecisionProvenance",
    "ImplementationResult",
    "ImplementationStatus",
    "LayerResult",
    "LayerStatus",
    "VerificationLayerName",
]
