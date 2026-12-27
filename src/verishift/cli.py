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
from verishift.plugins.trend_advisor import AuditStatus, format_audit_report, run_trend_audit

app = typer.Typer(
    name="verishift",
    help="Self-evolving, pluggable app improvement, security & verification engine.",
    no_args_is_help=True,
)


class AuditOutputFormat(StrEnum):
    """CLI output format options for `verishift audit`."""

    MARKDOWN = "markdown"
    JSON = "json"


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
