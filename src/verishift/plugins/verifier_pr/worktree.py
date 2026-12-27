"""Isolated Git worktree manager ensuring user working trees are never dirtied."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

CommandRunner = Callable[[Sequence[str], Path], tuple[int, str, str]]

_SAFE_BRANCH_RE = re.compile(r"[^a-zA-Z0-9._-]+")


class WorktreeError(Exception):
    """Raised when an isolated Git worktree cannot be created."""


def default_command_runner(cmd: Sequence[str], cwd: Path) -> tuple[int, str, str]:
    """Run a shell-free command list and return `(returncode, stdout, stderr)`."""
    try:
        proc = subprocess.run(
            list(cmd),
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return 127, "", f"{cmd[0]} executable not found"
    return proc.returncode, proc.stdout, proc.stderr


def sanitize_branch_name(suggestion_id: str) -> str:
    """Create a deterministic, Git-safe feature branch name (never `main` or `master`)."""
    slug = _SAFE_BRANCH_RE.sub("-", suggestion_id.strip().lower()).strip("-.")
    slug = slug[:48] or "change"
    return f"verishift/{slug}"


def resolve_head_commit(repo_path: Path, runner: CommandRunner) -> str | None:
    """Return the current HEAD commit SHA, or None if unavailable."""
    rc, stdout, _ = runner(["git", "rev-parse", "--verify", "HEAD"], repo_path)
    sha = stdout.strip().lower()
    return sha if rc == 0 and sha else None


@contextmanager
def isolated_worktree(
    repo_path: Path,
    *,
    branch_name: str,
    runner: CommandRunner | None = None,
) -> Iterator[Path]:
    """Create a temporary Git worktree on `branch_name` and always clean it up on exit."""
    cmd_runner = default_command_runner if runner is None else runner
    resolved_repo = repo_path.resolve()
    worktree_parent = Path(tempfile.mkdtemp(prefix="verishift-wt-"))
    worktree_dir = worktree_parent / "worktree"

    rc, _, stderr = cmd_runner(
        ["git", "worktree", "add", "-B", branch_name, str(worktree_dir), "HEAD"],
        resolved_repo,
    )
    if rc != 0:
        shutil.rmtree(worktree_parent, ignore_errors=True)
        msg = f"Failed to create isolated Git worktree for branch {branch_name!r}: {stderr.strip()}"
        raise WorktreeError(msg)

    worktree_dir.mkdir(parents=True, exist_ok=True)
    try:
        yield worktree_dir
    finally:
        cmd_runner(["git", "worktree", "remove", "--force", str(worktree_dir)], resolved_repo)
        shutil.rmtree(worktree_parent, ignore_errors=True)


__all__ = [
    "CommandRunner",
    "WorktreeError",
    "default_command_runner",
    "isolated_worktree",
    "resolve_head_commit",
    "sanitize_branch_name",
]
