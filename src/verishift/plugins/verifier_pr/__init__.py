"""Isolated `verifier_pr` plugin for worktree-based 4-layer verified PRs."""

from verishift.plugins.verifier_pr.models import (
    AttemptRecord,
    DecisionProvenance,
    ImplementationResult,
    ImplementationStatus,
    LayerResult,
    LayerStatus,
    VerificationLayerName,
)
from verishift.plugins.verifier_pr.patcher import (
    DependencyBumpSpec,
    apply_dependency_bump,
    build_dependency_bump_patch_generator,
)
from verishift.plugins.verifier_pr.verifier import (
    MAX_SELF_HEAL_ATTEMPTS,
    PatchGenerator,
    format_implementation_report,
    run_verified_implementation,
)
from verishift.plugins.verifier_pr.worktree import (
    WorktreeError,
    isolated_worktree,
    sanitize_branch_name,
)

__all__ = [
    "AttemptRecord",
    "DecisionProvenance",
    "DependencyBumpSpec",
    "ImplementationResult",
    "ImplementationStatus",
    "LayerResult",
    "LayerStatus",
    "MAX_SELF_HEAL_ATTEMPTS",
    "PatchGenerator",
    "VerificationLayerName",
    "WorktreeError",
    "apply_dependency_bump",
    "build_dependency_bump_patch_generator",
    "format_implementation_report",
    "isolated_worktree",
    "run_verified_implementation",
    "sanitize_branch_name",
]
