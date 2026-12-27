"""4-Layer Verification Gate, bounded 3-attempt self-healing, and verified PR creation."""

from __future__ import annotations

import shlex
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from verishift.core.config import DEFAULT_CONFIG_FILENAME, VeriShiftConfig, load_config
from verishift.core.redactor import Redactor
from verishift.plugins.verifier_pr.models import (
    AttemptRecord,
    DecisionProvenance,
    ImplementationResult,
    ImplementationStatus,
    LayerResult,
    LayerStatus,
    VerificationLayerName,
)
from verishift.plugins.verifier_pr.worktree import (
    CommandRunner,
    default_command_runner,
    isolated_worktree,
    resolve_head_commit,
    sanitize_branch_name,
)

MAX_SELF_HEAL_ATTEMPTS = 3

# PatchGenerator(suggestion_id, worktree_path, attempt_number, prior_failures) -> patch_summary
PatchGenerator = Callable[[str, Path, int, Sequence[LayerResult]], str]

_SCHEMA_FILE_SUFFIXES = (".sql", ".prisma", ".ddl")
_UI_FILE_SUFFIXES = (".css", ".scss", ".less", ".html", ".jsp")


def _detect_default_test_command(worktree_path: Path) -> list[str] | None:
    if (worktree_path / "pyproject.toml").is_file() or (worktree_path / "pytest.ini").is_file():
        return ["uv", "run", "pytest"]
    if (worktree_path / "package.json").is_file():
        return ["npm", "test"]
    if (worktree_path / "pom.xml").is_file():
        return ["mvn", "test", "-B"]
    return None


def _detect_default_lint_command(worktree_path: Path) -> list[str] | None:
    if (worktree_path / "pyproject.toml").is_file():
        return ["uv", "run", "ruff", "check", "."]
    return None


def _run_shadow_diff_and_policy_layer(
    worktree_path: Path,
    config: VeriShiftConfig,
    runner: CommandRunner,
) -> tuple[LayerResult, list[str]]:
    """Layer 1: Shadow Diffing, constraint guardrails, and secret-introduction scan."""
    rc_names, names_out, err_names = runner(["git", "diff", "--name-only"], worktree_path)
    if rc_names != 0:
        return (
            LayerResult(
                layer=VerificationLayerName.SHADOW_DIFF_AND_POLICY,
                status=LayerStatus.FAILED,
                command="git diff --name-only",
                returncode=rc_names,
                summary="Failed to inspect worktree shadow diff.",
                output_excerpt=err_names.strip()[:300],
            ),
            [],
        )

    changed_files = sorted({line.strip() for line in names_out.splitlines() if line.strip()})
    if not changed_files:
        return (
            LayerResult(
                layer=VerificationLayerName.SHADOW_DIFF_AND_POLICY,
                status=LayerStatus.FAILED,
                command="git diff --name-only",
                returncode=1,
                summary="Patch produced zero file changes in isolated worktree.",
            ),
            [],
        )

    violations: list[str] = []
    if not config.constraints.allow_schema_changes:
        schema_edits = [
            f
            for f in changed_files
            if f.lower().endswith(_SCHEMA_FILE_SUFFIXES) or "migrations/" in f.lower()
        ]
        if schema_edits:
            violations.append(
                f"Schema changes disallowed by allow_schema_changes=false: {schema_edits}"
            )

    if not config.constraints.allow_ui_redesign:
        ui_edits = [f for f in changed_files if f.lower().endswith(_UI_FILE_SUFFIXES)]
        if ui_edits:
            violations.append(f"UI edits disallowed by allow_ui_redesign=false: {ui_edits}")

    # Scan added lines in git diff for accidental secrets using core/redactor.py
    rc_diff, diff_out, _ = runner(["git", "diff"], worktree_path)
    if rc_diff == 0 and diff_out:
        added_lines = "\n".join(
            line[1:]
            for line in diff_out.splitlines()
            if line.startswith("+") and not line.startswith("+++")
        )
        redaction = Redactor.from_config(config).redact(added_lines)
        if redaction.summary.has_redactions:
            cats = sorted(redaction.summary.counts_by_category)
            violations.append(f"Diff introduces potential secret(s) detected by Redactor ({cats}).")

    if violations:
        return (
            LayerResult(
                layer=VerificationLayerName.SHADOW_DIFF_AND_POLICY,
                status=LayerStatus.FAILED,
                command="git diff --name-only && redactor",
                returncode=1,
                summary="; ".join(violations),
            ),
            changed_files,
        )

    return (
        LayerResult(
            layer=VerificationLayerName.SHADOW_DIFF_AND_POLICY,
            status=LayerStatus.PASSED,
            command="git diff --name-only && redactor",
            returncode=0,
            summary=(
                f"Shadow diff clean ({len(changed_files)} file(s), 0 policy/secret violations)."
            ),
        ),
        changed_files,
    )


def _run_command_layer(
    layer: VerificationLayerName,
    cmd: Sequence[str] | None,
    worktree_path: Path,
    runner: CommandRunner,
    *,
    skip_reason: str,
) -> LayerResult:
    """Execute a verification command layer or mark it SKIPPED when not configured."""
    if not cmd:
        return LayerResult(
            layer=layer,
            status=LayerStatus.SKIPPED,
            summary=skip_reason,
        )

    cmd_display = " ".join(cmd)
    rc, stdout, stderr = runner(cmd, worktree_path)
    excerpt = ((stdout + "\n" + stderr).strip())[-400:]
    if rc == 0:
        return LayerResult(
            layer=layer,
            status=LayerStatus.PASSED,
            command=cmd_display,
            returncode=0,
            summary=f"Passed `{cmd_display}`.",
            output_excerpt=excerpt,
        )
    return LayerResult(
        layer=layer,
        status=LayerStatus.FAILED,
        command=cmd_display,
        returncode=rc,
        summary=f"Failed `{cmd_display}` (exit code {rc}).",
        output_excerpt=excerpt,
    )


def _build_proof_report(
    suggestion_id: str,
    attempts: Sequence[AttemptRecord],
    provenance: DecisionProvenance,
) -> str:
    """Render a transparent 4-Layer Proof Report + Decision Provenance Markdown block."""
    latest = attempts[-1] if attempts else None
    lines: list[str] = [
        f"## VeriShift Proof Report — `{suggestion_id}`",
        "",
        f"- **Base Commit:** `{provenance.base_commit or 'unknown'}`",
        f"- **Feature Branch:** `{provenance.branch_name}`",
        f"- **Self-Healing Attempts Used:** {provenance.attempts_used} / {provenance.max_attempts}",
        f"- **Verified At (UTC):** `{provenance.verified_at.isoformat()}`",
        f"- **Changed Files:** {', '.join(f'`{f}`' for f in provenance.changed_files) or 'None'}",
        "",
        "| Layer | Status | Command | Summary |",
        "| :--- | :---: | :--- | :--- |",
    ]
    if latest is not None:
        for layer in latest.layers:
            cmd = f"`{layer.command}`" if layer.command else "—"
            lines.append(
                f"| `{layer.layer.value}` | `{layer.status.value}` | {cmd} | {layer.summary} |"
            )
    return "\n".join(lines) + "\n"


def _build_rollback_plan(branch_name: str, base_commit: str | None) -> str:
    """Render a deterministic Rollback Plan Markdown section for PR reviewers."""
    base_ref = base_commit[:12] if base_commit else "HEAD~1"
    return (
        "## Rollback Plan\n\n"
        "If any unexpected runtime regression is observed after merging:\n"
        "1. Revert the merge commit cleanly:\n"
        "   ```bash\n"
        "   git revert -m 1 <merge-commit-sha>\n"
        "   ```\n"
        f"2. Or reset the preview branch back to verified baseline `{base_ref}`:\n"
        "   ```bash\n"
        f"   git branch -D {branch_name}\n"
        "   ```\n"
    )


def run_verified_implementation(
    target_dir: Path,
    suggestion_id: str,
    *,
    config: VeriShiftConfig | None = None,
    config_path: Path | None = None,
    patch_generator: PatchGenerator | None = None,
    test_command: Sequence[str] | str | None = None,
    smoke_command: Sequence[str] | str | None = None,
    lint_command: Sequence[str] | str | None = None,
    create_pr: bool = False,
    base_branch: str = "main",
    dry_run: bool = False,
    runner: CommandRunner | None = None,
    now: datetime | None = None,
) -> ImplementationResult:
    """Execute `verishift implement <suggestion_id>` with isolated worktree & 4-layer gate."""
    resolved_dir = target_dir.resolve()
    resolved_config_path = (
        config_path if config_path is not None else resolved_dir / DEFAULT_CONFIG_FILENAME
    )
    loaded_config = (
        config
        if config is not None
        else (
            load_config(resolved_config_path)
            if resolved_config_path.is_file()
            else VeriShiftConfig(project_name=resolved_dir.name)
        )
    )
    cmd_runner = default_command_runner if runner is None else runner
    current_time = datetime.now(UTC) if now is None else now
    branch_name = sanitize_branch_name(suggestion_id)
    base_commit = resolve_head_commit(resolved_dir, cmd_runner)

    # Strictly honor team read-only control (`checks.auto_pr: false` by default)
    if create_pr and not loaded_config.checks.auto_pr:
        provenance = DecisionProvenance(
            suggestion_id=suggestion_id,
            base_commit=base_commit,
            branch_name=branch_name,
            max_attempts=MAX_SELF_HEAL_ATTEMPTS,
            attempts_used=0,
            verified_at=current_time,
        )
        return ImplementationResult(
            project_name=loaded_config.project_name,
            suggestion_id=suggestion_id,
            status=ImplementationStatus.SKIPPED_DISABLED,
            branch_name=branch_name,
            provenance=provenance,
            summary=(
                "Autonomous PR creation is disabled (`checks.auto_pr: false` in `.verishift.yml`). "
                "Set `checks.auto_pr: true` to enable verified PR creation."
            ),
        )

    if dry_run:
        provenance = DecisionProvenance(
            suggestion_id=suggestion_id,
            base_commit=base_commit,
            branch_name=branch_name,
            max_attempts=MAX_SELF_HEAL_ATTEMPTS,
            attempts_used=0,
            verified_at=current_time,
        )
        return ImplementationResult(
            project_name=loaded_config.project_name,
            suggestion_id=suggestion_id,
            status=ImplementationStatus.DRY_RUN,
            branch_name=branch_name,
            provenance=provenance,
            proof_report_markdown=_build_proof_report(suggestion_id, [], provenance),
            rollback_plan_markdown=_build_rollback_plan(branch_name, base_commit),
            summary=(
                f"[DRY RUN] Would create isolated Git worktree on `{branch_name}` from "
                f"`{base_commit or 'HEAD'}` and run the 4-layer verification gate "
                f"(max {MAX_SELF_HEAL_ATTEMPTS} self-healing attempts)."
            ),
        )

    if patch_generator is None:
        msg = (
            "A patch_generator callback is required for live implementation mode "
            "(or pass --dry-run to preview the 4-layer worktree verification plan)."
        )
        raise ValueError(msg)

    parsed_test = (
        shlex.split(test_command)
        if isinstance(test_command, str)
        else (list(test_command) if test_command is not None else None)
    )
    parsed_smoke = (
        shlex.split(smoke_command)
        if isinstance(smoke_command, str)
        else (list(smoke_command) if smoke_command is not None else None)
    )
    parsed_lint = (
        shlex.split(lint_command)
        if isinstance(lint_command, str)
        else (list(lint_command) if lint_command is not None else None)
    )

    attempts: list[AttemptRecord] = []
    changed_files: list[str] = []
    pr_url: str | None = None
    verified = False

    with isolated_worktree(resolved_dir, branch_name=branch_name, runner=cmd_runner) as wt_path:
        eff_test = parsed_test if parsed_test is not None else _detect_default_test_command(wt_path)
        eff_lint = parsed_lint if parsed_lint is not None else _detect_default_lint_command(wt_path)
        prior_failures: list[LayerResult] = []

        for attempt_num in range(1, MAX_SELF_HEAL_ATTEMPTS + 1):
            patch_summary = patch_generator(suggestion_id, wt_path, attempt_num, prior_failures)

            layer1, changed_files = _run_shadow_diff_and_policy_layer(
                wt_path,
                loaded_config,
                cmd_runner,
            )
            layer2 = _run_command_layer(
                VerificationLayerName.CHARACTERIZATION_TESTS,
                eff_test,
                wt_path,
                cmd_runner,
                skip_reason="No characterization/unit test command configured.",
            )
            layer3 = _run_command_layer(
                VerificationLayerName.SEMANTIC_SMOKE_CHECK,
                parsed_smoke,
                wt_path,
                cmd_runner,
                skip_reason="No Playwright/semantic smoke command configured.",
            )
            layer4 = _run_command_layer(
                VerificationLayerName.LINT_AND_HYGIENE,
                eff_lint,
                wt_path,
                cmd_runner,
                skip_reason="No lint command configured.",
            )

            layers = [layer1, layer2, layer3, layer4]
            failed_layers = [lr for lr in layers if lr.status is LayerStatus.FAILED]
            all_passed = len(failed_layers) == 0

            attempts.append(
                AttemptRecord(
                    attempt_number=attempt_num,
                    patch_summary=patch_summary,
                    layers=layers,
                    all_passed=all_passed,
                )
            )
            if all_passed:
                verified = True
                break
            prior_failures = failed_layers

        provenance = DecisionProvenance(
            suggestion_id=suggestion_id,
            base_commit=base_commit,
            branch_name=branch_name,
            max_attempts=MAX_SELF_HEAL_ATTEMPTS,
            attempts_used=len(attempts),
            changed_files=changed_files,
            verified_at=current_time,
        )
        proof_md = _build_proof_report(suggestion_id, attempts, provenance)
        rollback_md = _build_rollback_plan(branch_name, base_commit)

        if verified and create_pr:
            pr_body = f"{proof_md}\n{rollback_md}"
            commit_msg = f"fix(verishift): implement {suggestion_id}"
            cmd_runner(["git", "add", "-A"], wt_path)
            rc_commit, _, err_commit = cmd_runner(["git", "commit", "-m", commit_msg], wt_path)
            if rc_commit != 0:
                msg = f"Failed to commit verified changes in worktree: {err_commit.strip()}"
                raise RuntimeError(msg)

            rc_push, _, err_push = cmd_runner(["git", "push", "-u", "origin", branch_name], wt_path)
            if rc_push != 0:
                msg = f"Failed to push verified branch {branch_name!r}: {err_push.strip()}"
                raise RuntimeError(msg)

            rc_pr, pr_out, err_pr = cmd_runner(
                [
                    "gh",
                    "pr",
                    "create",
                    "--base",
                    base_branch,
                    "--head",
                    branch_name,
                    "--title",
                    f"VeriShift Verified Upgrade: {suggestion_id}",
                    "--body",
                    pr_body,
                ],
                wt_path,
            )
            if rc_pr != 0:
                msg = f"Failed to create GitHub PR via gh CLI: {err_pr.strip()}"
                raise RuntimeError(msg)
            pr_url = pr_out.strip().splitlines()[-1] if pr_out.strip() else None

    if not verified:
        return ImplementationResult(
            project_name=loaded_config.project_name,
            suggestion_id=suggestion_id,
            status=ImplementationStatus.FAILED_AFTER_RETRIES,
            branch_name=branch_name,
            attempts=attempts,
            provenance=provenance,
            proof_report_markdown=proof_md,
            rollback_plan_markdown=rollback_md,
            summary=(
                f"Verification gate failed after {len(attempts)}/{MAX_SELF_HEAL_ATTEMPTS} "
                f"bounded attempts; isolated worktree cleaned up with zero changes to main branch."
            ),
        )

    final_status = (
        ImplementationStatus.PR_CREATED if pr_url else ImplementationStatus.VERIFIED_READY
    )
    summary = (
        f"Verified `{suggestion_id}` in {len(attempts)} attempt(s) across the 4-layer gate"
        + (f" and opened PR: {pr_url}" if pr_url else " (ready for PR creation).")
    )
    return ImplementationResult(
        project_name=loaded_config.project_name,
        suggestion_id=suggestion_id,
        status=final_status,
        branch_name=branch_name,
        pr_url=pr_url,
        attempts=attempts,
        provenance=provenance,
        proof_report_markdown=proof_md,
        rollback_plan_markdown=rollback_md,
        summary=summary,
    )


def format_implementation_report(
    result: ImplementationResult,
    *,
    output_format: Literal["markdown", "json"] = "markdown",
) -> str:
    """Format an `ImplementationResult` as Markdown or JSON."""
    if output_format == "json":
        return result.model_dump_json(indent=2)

    lines: list[str] = [
        f"# VeriShift Verified Implementation — {result.project_name}",
        "",
        f"- **Suggestion ID:** `{result.suggestion_id}`",
        f"- **Status:** `{result.status.value}`",
        f"- **Branch:** `{result.branch_name}`",
    ]
    if result.pr_url:
        lines.append(f"- **Pull Request:** {result.pr_url}")
    if result.summary:
        lines.extend(["", result.summary])
    if result.proof_report_markdown:
        lines.extend(["", result.proof_report_markdown.strip()])
    if result.rollback_plan_markdown:
        lines.extend(["", result.rollback_plan_markdown.strip()])
    return "\n".join(lines) + "\n"


__all__ = [
    "MAX_SELF_HEAL_ATTEMPTS",
    "PatchGenerator",
    "format_implementation_report",
    "run_verified_implementation",
]
