"""VeriShift command-line interface."""

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError

from verishift import __version__
from verishift.core.config import (
    DEFAULT_CONFIG_FILENAME,
    LLMProvider,
    OutputFormat,
    load_config,
)
from verishift.core.initializer import initialize_repository
from verishift.core.llm_adapter import LLMAdapterError
from verishift.plugins.security_guard import (
    SecurityFeedError,
    format_security_report,
    run_security_scan,
)
from verishift.plugins.trend_advisor import AuditStatus, format_audit_report, run_trend_audit
from verishift.plugins.verifier_pr import (
    DependencyBumpSpec,
    ImplementationStatus,
    PatchGenerator,
    WorktreeError,
    build_dependency_bump_patch_generator,
    format_implementation_report,
    run_verified_implementation,
)

app = typer.Typer(
    name="verishift",
    help="Self-evolving, pluggable app improvement, security & verification engine.",
    no_args_is_help=True,
)


class AuditOutputFormat(StrEnum):
    """CLI output format options for `verishift audit`."""

    MARKDOWN = "markdown"
    JSON = "json"


class SecurityOutputFormat(StrEnum):
    """CLI output format options for `verishift security-scan`."""

    MARKDOWN = "markdown"
    JSON = "json"
    SARIF = "sarif"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"verishift {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show the VeriShift version and exit.",
        ),
    ] = None,
) -> None:
    """VeriShift CLI entry point."""


@app.command()
def init(
    target_dir: Annotated[
        Path,
        typer.Argument(
            help="Target repository directory to scan and initialize.",
        ),
    ] = Path("."),
    force: Annotated[
        bool,
        typer.Option(
            "--force",
            "-f",
            help="Overwrite existing generated docs and .verishift.yml if present.",
        ),
    ] = False,
    project_name: Annotated[
        str | None,
        typer.Option(
            "--project-name",
            help="Override the auto-detected project name.",
        ),
    ] = None,
) -> None:
    """Scan a repository and draft starter VeriShift docs and `.verishift.yml`."""
    try:
        result = initialize_repository(
            target_dir,
            force=force,
            project_name=project_name,
        )
    except FileNotFoundError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"Initialized VeriShift for '{result.scan.project_name}':")
    for file_result in result.files:
        typer.echo(f"  [{file_result.action.value}] {file_result.path}")


@app.command()
def audit(
    target_dir: Annotated[
        Path,
        typer.Argument(
            help="Target repository directory containing `.verishift.yml`.",
        ),
    ] = Path("."),
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            help="Path to `.verishift.yml` (defaults to `<target_dir>/.verishift.yml`).",
        ),
    ] = None,
    history: Annotated[
        Path | None,
        typer.Option(
            "--history",
            help=(
                "Path to `.verishift-history.json` "
                "(defaults to `<target_dir>/.verishift-history.json`)."
            ),
        ),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run",
            help="Validate config, drift, redaction, and render a mock report without LLM calls.",
        ),
    ] = False,
    ignore_drift: Annotated[
        bool,
        typer.Option(
            "--ignore-drift",
            help="Proceed with the audit even if the Drift Gate detects stale documentation.",
        ),
    ] = False,
    llm_provider: Annotated[
        LLMProvider | None,
        typer.Option(
            "--llm-provider",
            help="Override the LLM provider configured in `.verishift.yml`.",
        ),
    ] = None,
    output: Annotated[
        AuditOutputFormat | None,
        typer.Option(
            "--output",
            "-o",
            help="Report format (`markdown` or `json`). Defaults to `.verishift.yml` setting.",
        ),
    ] = None,
    out_file: Annotated[
        Path | None,
        typer.Option(
            "--out-file",
            help="Optional file path to write the rendered audit report.",
        ),
    ] = None,
) -> None:
    """Audit project `.md` docs, rate baseline health, and surface prioritized trend suggestions."""
    resolved_config_path = (
        config if config is not None else target_dir.resolve() / DEFAULT_CONFIG_FILENAME
    )
    try:
        loaded_cfg = load_config(resolved_config_path)
        report = run_trend_audit(
            target_dir,
            config=loaded_cfg,
            history_path=history,
            dry_run=dry_run,
            ignore_drift=ignore_drift,
            llm_provider=llm_provider,
        )
    except (FileNotFoundError, ValueError, ValidationError, LLMAdapterError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if output is not None:
        selected_format = output.value
    elif loaded_cfg.output.format is OutputFormat.JSON:
        selected_format = AuditOutputFormat.JSON.value
    else:
        selected_format = AuditOutputFormat.MARKDOWN.value

    rendered = format_audit_report(
        report,
        output_format="json" if selected_format == "json" else "markdown",
    )

    if out_file is not None:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(rendered, encoding="utf-8")
        typer.echo(f"Wrote {selected_format} audit report to {out_file}")
    else:
        typer.echo(rendered, nl=False)

    if report.status is AuditStatus.PAUSED_DRIFT:
        if report.warning:
            typer.echo(f"Warning: {report.warning}", err=True)
        raise typer.Exit(code=2)


@app.command("security-scan")
def security_scan(
    target_dir: Annotated[
        Path,
        typer.Argument(
            help="Target repository directory to scan for CVEs, active exploits, and code usage.",
        ),
    ] = Path("."),
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            help="Optional path to `.verishift.yml` (defaults to `<target_dir>/.verishift.yml`).",
        ),
    ] = None,
    output: Annotated[
        SecurityOutputFormat,
        typer.Option(
            "--output",
            "-o",
            help="Report format (`markdown`, `json`, or `sarif`).",
        ),
    ] = SecurityOutputFormat.MARKDOWN,
    out_file: Annotated[
        Path | None,
        typer.Option(
            "--out-file",
            help="Optional file path to write the rendered security report.",
        ),
    ] = None,
    skip_kev_epss: Annotated[
        bool,
        typer.Option(
            "--skip-kev-epss",
            help="Skip CISA KEV and FIRST.org EPSS active-exploit enrichment.",
        ),
    ] = False,
    fail_on_exploited: Annotated[
        bool,
        typer.Option(
            "--fail-on-exploited",
            help="Exit with code 3 when actively exploited CVEs (CISA KEV / high EPSS) are found.",
        ),
    ] = False,
) -> None:
    """Scan dependencies via OSV.dev + CISA KEV/EPSS, map code usage & upgrade confidence."""
    try:
        report = run_security_scan(
            target_dir,
            config_path=config,
            include_kev_epss=not skip_kev_epss,
        )
    except (FileNotFoundError, ValueError, ValidationError, SecurityFeedError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    rendered = format_security_report(
        report,
        output_format=(
            "sarif"
            if output is SecurityOutputFormat.SARIF
            else ("json" if output is SecurityOutputFormat.JSON else "markdown")
        ),
    )

    if out_file is not None:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(rendered, encoding="utf-8")
        typer.echo(f"Wrote {output.value} security report to {out_file}")
    else:
        typer.echo(rendered, nl=False)

    if fail_on_exploited and report.actively_exploited_count > 0:
        typer.echo(
            f"Alert: {report.actively_exploited_count} actively exploited CVE(s) found.",
            err=True,
        )
        raise typer.Exit(code=3)


_VULN_ID_PREFIXES = ("CVE-", "GHSA-", "PYSEC-", "RUSTSEC-", "GO-")


def _resolve_cve_bump_spec(
    target_dir: Path,
    suggestion_id: str,
    *,
    config_path: Path | None,
) -> DependencyBumpSpec | None:
    """Resolve a CVE/OSV/GHSA ID to a dependency bump spec via security_guard (CLI root)."""
    needle = suggestion_id.strip().upper()
    if not needle.startswith(_VULN_ID_PREFIXES):
        return None
    report = run_security_scan(target_dir, config_path=config_path, include_kev_epss=False)
    for finding in report.findings:
        ids = {finding.vuln_id.upper(), *(c.upper() for c in finding.cve_ids)}
        if needle in ids and finding.min_fixed_version:
            return DependencyBumpSpec(
                package=finding.package_name,
                target_version=finding.min_fixed_version,
                ecosystem=finding.ecosystem.value,
            )
    return None


@app.command("implement")
def implement(
    suggestion_id: Annotated[
        str,
        typer.Argument(
            help="Suggestion or CVE ID to implement in an isolated Git worktree.",
        ),
    ],
    target_dir: Annotated[
        Path,
        typer.Option(
            "--target-dir",
            "-d",
            help="Target repository directory.",
        ),
    ] = Path("."),
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            help="Optional path to `.verishift.yml`.",
        ),
    ] = None,
    package: Annotated[
        str | None,
        typer.Option(
            "--package",
            "-p",
            help="Optional package name to bump (e.g. urllib3, express, group:artifact).",
        ),
    ] = None,
    target_version: Annotated[
        str | None,
        typer.Option(
            "--target-version",
            "-v",
            help="Target version to bump `--package` to inside the isolated worktree.",
        ),
    ] = None,
    ecosystem: Annotated[
        str | None,
        typer.Option(
            "--ecosystem",
            help="Optional ecosystem filter (`pypi`, `npm`, `maven`).",
        ),
    ] = None,
    test_cmd: Annotated[
        str | None,
        typer.Option(
            "--test-cmd",
            help="Override Layer 2 characterization/unit test command.",
        ),
    ] = None,
    smoke_cmd: Annotated[
        str | None,
        typer.Option(
            "--smoke-cmd",
            help="Optional Layer 3 semantic Playwright/smoke test command.",
        ),
    ] = None,
    lint_cmd: Annotated[
        str | None,
        typer.Option(
            "--lint-cmd",
            help="Override Layer 4 linter command.",
        ),
    ] = None,
    create_pr: Annotated[
        bool,
        typer.Option(
            "--create-pr",
            help="Open a GitHub PR after passing all 4 layers (requires checks.auto_pr: true).",
        ),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run",
            help="Preview isolated worktree branch, proof report, and rollback plan.",
        ),
    ] = False,
    output: Annotated[
        AuditOutputFormat,
        typer.Option(
            "--output",
            "-o",
            help="Report format (`markdown` or `json`).",
        ),
    ] = AuditOutputFormat.MARKDOWN,
) -> None:
    """Implement a suggestion or CVE fix in an isolated worktree with the 4-layer gate."""
    try:
        patch_generator: PatchGenerator | None = None
        if package or target_version:
            if not (package and target_version):
                msg = "Both --package and --target-version must be provided together."
                raise ValueError(msg)
            spec = DependencyBumpSpec(
                package=package,
                target_version=target_version,
                ecosystem=ecosystem,
            )
            patch_generator = build_dependency_bump_patch_generator(spec)
        elif not dry_run:
            resolved_spec = _resolve_cve_bump_spec(
                target_dir,
                suggestion_id,
                config_path=config,
            )
            if resolved_spec is not None:
                patch_generator = build_dependency_bump_patch_generator(resolved_spec)

        result = run_verified_implementation(
            target_dir,
            suggestion_id,
            config_path=config,
            patch_generator=patch_generator,
            test_command=test_cmd,
            smoke_command=smoke_cmd,
            lint_command=lint_cmd,
            create_pr=create_pr,
            dry_run=dry_run,
        )
    except (
        FileNotFoundError,
        ValueError,
        ValidationError,
        WorktreeError,
        SecurityFeedError,
        RuntimeError,
    ) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    rendered = format_implementation_report(
        result,
        output_format="json" if output is AuditOutputFormat.JSON else "markdown",
    )
    typer.echo(rendered, nl=False)

    if result.status is ImplementationStatus.FAILED_AFTER_RETRIES:
        raise typer.Exit(code=1)
