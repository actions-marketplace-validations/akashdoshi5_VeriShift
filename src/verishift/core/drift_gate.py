"""Git-diff Drift Gate for detecting stale project `.md` documentation."""

from __future__ import annotations

import fnmatch
import subprocess
from collections.abc import Callable, Sequence
from enum import StrEnum
from pathlib import Path, PurePosixPath

from pydantic import BaseModel, ConfigDict, Field

from verishift.core.config import VeriShiftConfig, VeriShiftHistory

_HIGH_SIGNAL_EXACT_NAMES: frozenset[str] = frozenset(
    {
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "pyproject.toml",
        "requirements.txt",
        "uv.lock",
        "cargo.toml",
        "go.mod",
        "schema.sql",
        "schema.prisma",
        "urls.py",
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        "openapi.yml",
        "openapi.yaml",
        "openapi.json",
        "swagger.yml",
        "swagger.yaml",
        "swagger.json",
    }
)

_HIGH_SIGNAL_NAME_GLOBS: tuple[str, ...] = (
    "requirements-*.txt",
    "dockerfile.*",
    "docker-compose.*.yml",
    "docker-compose.*.yaml",
    "routes.*",
    "router.*",
    "*controller*",
    "*batch*",
    "*schema*.sql",
    "*migration*.sql",
)

_HIGH_SIGNAL_DIRECTORIES: frozenset[str] = frozenset(
    {
        "routes",
        "routers",
        "controllers",
        "batch",
        "migrations",
    }
)

_TEST_DIRECTORIES: frozenset[str] = frozenset(
    {
        "test",
        "tests",
        "__tests__",
    }
)


class DriftStatus(StrEnum):
    """Outcome classification of a Drift Gate evaluation."""

    CLEAN = "clean"
    DRIFT_DETECTED = "drift_detected"
    FIRST_RUN = "first_run"
    NON_GIT_REPO = "non_git_repo"
    UNRESOLVABLE_COMMIT = "unresolvable_commit"
    SKIPPED = "skipped"


class GitCommandResult(BaseModel):
    """Structured result of invoking a `git` CLI command."""

    model_config = ConfigDict(extra="forbid")

    returncode: int
    stdout: str = ""
    stderr: str = ""


GitRunner = Callable[[Sequence[str], Path], GitCommandResult]


class DriftReport(BaseModel):
    """Typed Drift Gate result describing whether project docs appear stale."""

    model_config = ConfigDict(extra="forbid")

    status: DriftStatus
    is_stale: bool
    head_commit: str | None = None
    last_verified_commit: str | None = None
    is_detached_head: bool = False
    changed_files: list[str] = Field(default_factory=list)
    changed_high_signal_files: list[str] = Field(default_factory=list)
    changed_docs_files: list[str] = Field(default_factory=list)
    reason: str


def _normalize_repo_path(path: str) -> str:
    """Normalize a repository-relative path to clean POSIX form."""
    return str(PurePosixPath(path.strip().replace("\\", "/")))


def _default_git_runner(args: Sequence[str], cwd: Path) -> GitCommandResult:
    """Execute a `git` command in `cwd` without raising on non-zero exit codes."""
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return GitCommandResult(returncode=127, stdout="", stderr="git executable not found")
    return GitCommandResult(
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )


def is_high_signal_file(
    path: str,
    *,
    extra_patterns: Sequence[str] | None = None,
) -> bool:
    """Return True if `path` represents a build, schema, route, controller, or batch file."""
    normalized = _normalize_repo_path(path)
    if not normalized or normalized == ".":
        return False

    posix = PurePosixPath(normalized)
    lowered_path = normalized.lower()
    lowered_name = posix.name.lower()
    lowered_parts = tuple(part.lower() for part in posix.parts[:-1])

    if extra_patterns:
        for pattern in extra_patterns:
            lowered_pat = pattern.strip().lower()
            if lowered_pat and (
                fnmatch.fnmatch(lowered_path, lowered_pat)
                or fnmatch.fnmatch(lowered_name, lowered_pat)
            ):
                return True

    if lowered_name.endswith(".md"):
        return False

    if lowered_name in _HIGH_SIGNAL_EXACT_NAMES:
        return True

    if any(part in _TEST_DIRECTORIES for part in lowered_parts):
        return False

    if lowered_name.startswith("test_") or lowered_name.endswith(
        ("_test.py", ".spec.ts", ".test.ts", ".spec.js", ".test.js", "test.java")
    ):
        return False

    if any(part in _HIGH_SIGNAL_DIRECTORIES for part in lowered_parts):
        return True

    if any(fnmatch.fnmatch(lowered_name, pattern) for pattern in _HIGH_SIGNAL_NAME_GLOBS):
        return True

    return lowered_name.endswith(".sql") and "db" in lowered_parts


def check_drift(
    repo_path: Path,
    *,
    docs_paths: Sequence[str],
    last_verified_commit: str | None,
    git_runner: GitRunner | None = None,
    extra_high_signal_patterns: Sequence[str] | None = None,
) -> DriftReport:
    """Compare `last_verified_commit` to `HEAD` and detect stale `.md` documentation."""
    runner = _default_git_runner if git_runner is None else git_runner
    baseline = last_verified_commit.strip().lower() if last_verified_commit else None

    worktree_check = runner(["rev-parse", "--is-inside-work-tree"], repo_path)
    if worktree_check.returncode != 0 or worktree_check.stdout.strip().lower() != "true":
        return DriftReport(
            status=DriftStatus.NON_GIT_REPO,
            is_stale=False,
            last_verified_commit=baseline,
            reason="Target directory is not a Git repository; skipping Drift Gate.",
        )

    head_result = runner(["rev-parse", "--verify", "HEAD"], repo_path)
    head_commit = head_result.stdout.strip().lower()
    if head_result.returncode != 0 or not head_commit:
        return DriftReport(
            status=DriftStatus.UNRESOLVABLE_COMMIT,
            is_stale=False,
            last_verified_commit=baseline,
            reason="Unable to resolve HEAD commit (repository may have no commits yet).",
        )

    symbolic_ref = runner(["symbolic-ref", "-q", "HEAD"], repo_path)
    is_detached = symbolic_ref.returncode != 0

    if baseline is None:
        return DriftReport(
            status=DriftStatus.FIRST_RUN,
            is_stale=False,
            head_commit=head_commit,
            last_verified_commit=None,
            is_detached_head=is_detached,
            reason="No last_verified_commit in history (first run); baseline not yet established.",
        )

    if head_commit == baseline:
        return DriftReport(
            status=DriftStatus.CLEAN,
            is_stale=False,
            head_commit=head_commit,
            last_verified_commit=baseline,
            is_detached_head=is_detached,
            reason="HEAD matches last_verified_commit; no changes since last verification.",
        )

    diff_result = runner(["diff", "--name-only", baseline, "HEAD"], repo_path)
    if diff_result.returncode != 0:
        detail = diff_result.stderr.strip() or "git diff failed"
        return DriftReport(
            status=DriftStatus.UNRESOLVABLE_COMMIT,
            is_stale=False,
            head_commit=head_commit,
            last_verified_commit=baseline,
            is_detached_head=is_detached,
            reason=(
                f"Unable to diff {baseline}..HEAD ({detail}); "
                "commit may be missing from a shallow clone or rewritten history."
            ),
        )

    changed_files = sorted(
        {_normalize_repo_path(line) for line in diff_result.stdout.splitlines() if line.strip()}
    )
    normalized_docs = {_normalize_repo_path(path) for path in docs_paths if path.strip()}

    changed_docs = [path for path in changed_files if path in normalized_docs]
    changed_high_signal = [
        path
        for path in changed_files
        if path not in normalized_docs
        and is_high_signal_file(path, extra_patterns=extra_high_signal_patterns)
    ]

    if changed_high_signal and not changed_docs:
        return DriftReport(
            status=DriftStatus.DRIFT_DETECTED,
            is_stale=True,
            head_commit=head_commit,
            last_verified_commit=baseline,
            is_detached_head=is_detached,
            changed_files=changed_files,
            changed_high_signal_files=changed_high_signal,
            changed_docs_files=[],
            reason=(
                f"Detected {len(changed_high_signal)} high-signal file change(s) since "
                f"{baseline[:7]} with zero updates to configured docs."
            ),
        )

    if changed_high_signal and changed_docs:
        reason = (
            f"High-signal files changed ({len(changed_high_signal)}) and configured docs "
            f"were updated ({len(changed_docs)})."
        )
    else:
        reason = "No high-signal build, schema, route, controller, or batch files changed."

    return DriftReport(
        status=DriftStatus.CLEAN,
        is_stale=False,
        head_commit=head_commit,
        last_verified_commit=baseline,
        is_detached_head=is_detached,
        changed_files=changed_files,
        changed_high_signal_files=changed_high_signal,
        changed_docs_files=changed_docs,
        reason=reason,
    )


def check_drift_from_config(
    repo_path: Path,
    config: VeriShiftConfig,
    history: VeriShiftHistory,
    *,
    git_runner: GitRunner | None = None,
    extra_high_signal_patterns: Sequence[str] | None = None,
) -> DriftReport:
    """Convenience wrapper running `check_drift` using `VeriShiftConfig` and `VeriShiftHistory`."""
    if not config.checks.drift_gate:
        return DriftReport(
            status=DriftStatus.SKIPPED,
            is_stale=False,
            last_verified_commit=history.last_verified_commit,
            reason="Drift Gate skipped because `checks.drift_gate` is false in `.verishift.yml`.",
        )
    return check_drift(
        repo_path,
        docs_paths=config.docs_paths,
        last_verified_commit=history.last_verified_commit,
        git_runner=git_runner,
        extra_high_signal_patterns=extra_high_signal_patterns,
    )


__all__ = [
    "DriftReport",
    "DriftStatus",
    "GitCommandResult",
    "GitRunner",
    "check_drift",
    "check_drift_from_config",
    "is_high_signal_file",
]
