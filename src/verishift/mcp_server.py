"""Official MCP SDK v2 Server exposing VeriShift tools with typed Pydantic outputs."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import Literal

from mcp.server import MCPServer
from mcp.types import ToolAnnotations
from pydantic import BaseModel, ConfigDict, Field

from verishift import __version__
from verishift.core.config import (
    DEFAULT_CONFIG_FILENAME,
    DEFAULT_HISTORY_FILENAME,
    AudienceLevel,
    LLMProvider,
    load_config,
    load_history,
)
from verishift.core.drift_gate import DriftReport, check_drift, check_drift_from_config
from verishift.core.redactor import RedactionSummary
from verishift.plugins.security_guard import SecurityScanReport, run_security_scan
from verishift.plugins.trend_advisor import (
    AuditReport,
    AuditStatus,
    load_trend_audit_prompt,
    run_trend_audit,
)

# Stdio MCP servers MUST log only to stderr; never write logs to stdout.
logger = logging.getLogger("verishift.mcp_server")
if not logger.handlers:
    _stderr_handler = logging.StreamHandler(sys.stderr)
    _stderr_handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    )
    logger.addHandler(_stderr_handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


class PreparedAuditResult(BaseModel):
    """Keyless audit payload allowing a host IDE LLM to run VeriShift without extra API keys."""

    model_config = ConfigDict(extra="forbid")

    project_name: str
    status: AuditStatus
    audience_level: AudienceLevel
    drift: DriftReport
    redaction: RedactionSummary = Field(default_factory=RedactionSummary)
    ingested_docs: list[str] = Field(default_factory=list)
    missing_docs: list[str] = Field(default_factory=list)
    min_score_to_report: int = Field(ge=0, le=15)
    max_suggestions_per_run: int = Field(ge=1, le=50)
    system_prompt: str | None = None
    user_prompt: str | None = None
    warning: str | None = None


def run_drift_check_tool(
    repo_path: str = ".",
    config_path: str | None = None,
    history_path: str | None = None,
) -> DriftReport:
    """Execute VeriShift's Git-diff Drift Gate and return a typed `DriftReport`."""
    target_dir = Path(repo_path).resolve()
    resolved_config = (
        Path(config_path).resolve()
        if config_path is not None
        else target_dir / DEFAULT_CONFIG_FILENAME
    )
    resolved_history = (
        Path(history_path).resolve()
        if history_path is not None
        else target_dir / DEFAULT_HISTORY_FILENAME
    )
    history = load_history(resolved_history)

    if resolved_config.is_file():
        config = load_config(resolved_config)
        return check_drift_from_config(target_dir, config, history)

    return check_drift(
        target_dir,
        docs_paths=["docs/DOMAIN.md", "docs/ARCHITECTURE_AND_DATA.md", "AGENTS.md"],
        last_verified_commit=history.last_verified_commit,
    )


def run_prepare_audit_tool(
    repo_path: str = ".",
    config_path: str | None = None,
    history_path: str | None = None,
    ignore_drift: bool = False,
) -> PreparedAuditResult:
    """Prepare a redacted, rubric-grounded audit prompt with zero external LLM API keys."""
    target_dir = Path(repo_path).resolve()
    resolved_config = (
        Path(config_path).resolve()
        if config_path is not None
        else target_dir / DEFAULT_CONFIG_FILENAME
    )
    resolved_history = (
        Path(history_path).resolve()
        if history_path is not None
        else target_dir / DEFAULT_HISTORY_FILENAME
    )

    config = load_config(resolved_config)
    dry_report = run_trend_audit(
        target_dir,
        config=config,
        history_path=resolved_history,
        dry_run=True,
        ignore_drift=ignore_drift,
    )

    if dry_report.status in {AuditStatus.PAUSED_DRIFT, AuditStatus.SKIPPED}:
        return PreparedAuditResult(
            project_name=config.project_name,
            status=dry_report.status,
            audience_level=config.audience_level,
            drift=dry_report.drift,
            min_score_to_report=config.output.min_score_to_report,
            max_suggestions_per_run=config.limits.max_suggestions_per_run,
            warning=dry_report.warning or dry_report.executive_summary or None,
        )

    template = load_trend_audit_prompt()
    return PreparedAuditResult(
        project_name=config.project_name,
        status=AuditStatus.DRY_RUN,
        audience_level=config.audience_level,
        drift=dry_report.drift,
        redaction=dry_report.redaction,
        ingested_docs=dry_report.ingested_docs,
        missing_docs=dry_report.missing_docs,
        min_score_to_report=config.output.min_score_to_report,
        max_suggestions_per_run=config.limits.max_suggestions_per_run,
        system_prompt=template.system_prompt,
        user_prompt=dry_report.rendered_prompt,
    )


def run_audit_tool(
    repo_path: str = ".",
    config_path: str | None = None,
    history_path: str | None = None,
    dry_run: bool = False,
    ignore_drift: bool = False,
    llm_provider: str | None = None,
) -> AuditReport:
    """Run VeriShift's `trend_advisor` audit (live LLM or `--dry-run`) and return `AuditReport`."""
    target_dir = Path(repo_path).resolve()
    resolved_config = Path(config_path).resolve() if config_path is not None else None
    resolved_history = Path(history_path).resolve() if history_path is not None else None
    provider_override = LLMProvider(llm_provider) if llm_provider else None

    return run_trend_audit(
        target_dir,
        config_path=resolved_config,
        history_path=resolved_history,
        dry_run=dry_run,
        ignore_drift=ignore_drift,
        llm_provider=provider_override,
    )


def run_security_scan_tool(
    repo_path: str = ".",
    config_path: str | None = None,
    include_kev_epss: bool = True,
) -> SecurityScanReport:
    """Run VeriShift's `security_guard` CVE/KEV/EPSS + usage & upgrade confidence scan."""
    target_dir = Path(repo_path).resolve()
    resolved_config = Path(config_path).resolve() if config_path is not None else None
    return run_security_scan(
        target_dir,
        config_path=resolved_config,
        include_kev_epss=include_kev_epss,
    )


def create_mcp_server() -> MCPServer:
    """Create and configure the official MCP SDK v2 `MCPServer` for VeriShift."""
    server = MCPServer(
        name="VeriShift",
        title="VeriShift Engine",
        description=(
            "Self-evolving, pluggable app improvement, security & verification engine "
            "exposing drift detection and secret-redacted trend audits."
        ),
        instructions=(
            "Use `drift_check` to verify whether project `.md` docs are stale relative to Git "
            "changes, `prepare_audit` for keyless IDE-LLM audits with zero external API keys, "
            "`audit` to run VeriShift's configured LLM provider or dry-run validation, and "
            "`security_scan` for OSV.dev + CISA KEV/EPSS active-exploit & upgrade confidence scans."
        ),
        version=__version__,
        website_url="https://github.com/akashdoshi5/VeriShift",
    )

    @server.tool(
        name="drift_check",
        title="Check Documentation Drift",
        description=(
            "Compare `.verishift-history.json` last_verified_commit against HEAD using Git diff "
            "to detect whether high-signal build/schema/route files changed without `.md` updates."
        ),
        annotations=ToolAnnotations(readOnlyHint=True, idempotentHint=True),
        structured_output=True,
    )
    def drift_check(
        repo_path: str = ".",
        config_path: str | None = None,
        history_path: str | None = None,
    ) -> DriftReport:
        logger.info("Running MCP drift_check on %s", repo_path)
        return run_drift_check_tool(
            repo_path=repo_path,
            config_path=config_path,
            history_path=history_path,
        )

    @server.tool(
        name="prepare_audit",
        title="Prepare Keyless Trend Audit",
        description=(
            "Run Drift Gate, ingest configured `.md` docs, redact secrets, and return the "
            "sanitized VeriShift rubric prompt so the host IDE's LLM can evaluate the project "
            "without configuring an external API key."
        ),
        annotations=ToolAnnotations(readOnlyHint=True, idempotentHint=True),
        structured_output=True,
    )
    def prepare_audit(
        repo_path: str = ".",
        config_path: str | None = None,
        history_path: str | None = None,
        ignore_drift: bool = False,
    ) -> PreparedAuditResult:
        logger.info("Running MCP prepare_audit on %s", repo_path)
        return run_prepare_audit_tool(
            repo_path=repo_path,
            config_path=config_path,
            history_path=history_path,
            ignore_drift=ignore_drift,
        )

    @server.tool(
        name="audit",
        title="Run VeriShift Trend Audit",
        description=(
            "Execute VeriShift's full `trend_advisor` audit pipeline (Drift Gate, redaction, "
            "LLM call or dry-run, 15-point scoring, and 90-day snooze filtering)."
        ),
        annotations=ToolAnnotations(readOnlyHint=False, idempotentHint=False),
        structured_output=True,
    )
    def audit(
        repo_path: str = ".",
        config_path: str | None = None,
        history_path: str | None = None,
        dry_run: bool = False,
        ignore_drift: bool = False,
        llm_provider: str | None = None,
    ) -> AuditReport:
        logger.info("Running MCP audit on %s (dry_run=%s)", repo_path, dry_run)
        return run_audit_tool(
            repo_path=repo_path,
            config_path=config_path,
            history_path=history_path,
            dry_run=dry_run,
            ignore_drift=ignore_drift,
            llm_provider=llm_provider,
        )

    @server.tool(
        name="security_scan",
        title="Run Security & Breaking-Change Scan",
        description=(
            "Scan Maven, npm, and Python dependencies via OSV.dev, enrich with CISA KEV & EPSS "
            "active-exploit intelligence, map code usage reachability, and compute 0–100% "
            "Upgrade Confidence Scores (skipped cleanly if checks.security_scan is false)."
        ),
        annotations=ToolAnnotations(readOnlyHint=True, idempotentHint=True),
        structured_output=True,
    )
    def security_scan(
        repo_path: str = ".",
        config_path: str | None = None,
        include_kev_epss: bool = True,
    ) -> SecurityScanReport:
        logger.info("Running MCP security_scan on %s", repo_path)
        return run_security_scan_tool(
            repo_path=repo_path,
            config_path=config_path,
            include_kev_epss=include_kev_epss,
        )

    return server


mcp = create_mcp_server()


def run_server(transport: Literal["stdio", "streamable-http"] = "stdio") -> None:
    """Start the VeriShift MCP server using modern stdio or streamable-http transport."""
    if transport not in {"stdio", "streamable-http"}:
        msg = f"Unsupported MCP transport {transport!r}; use 'stdio' or 'streamable-http'."
        raise ValueError(msg)
    logger.info("Starting VeriShift MCPServer using %s transport", transport)
    mcp.run(transport=transport)


def main(argv: list[str] | None = None) -> None:
    """CLI entry point (`verishift-mcp`) for launching the official MCP SDK v2 server."""
    parser = argparse.ArgumentParser(
        prog="verishift-mcp",
        description="Run the VeriShift official MCP SDK v2 server (stdio or streamable-http).",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http"),
        default="stdio",
        help="MCP transport mode (default: stdio).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"verishift-mcp {__version__}",
    )
    args = parser.parse_args(argv)
    run_server(transport=args.transport)


if __name__ == "__main__":
    main()


__all__ = [
    "PreparedAuditResult",
    "create_mcp_server",
    "main",
    "mcp",
    "run_audit_tool",
    "run_drift_check_tool",
    "run_prepare_audit_tool",
    "run_security_scan_tool",
    "run_server",
]
