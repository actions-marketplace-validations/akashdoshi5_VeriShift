"""Unit tests for the official MCP SDK v2 server (`src/verishift/mcp_server.py`)."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp.server import MCPServer

from verishift.core.config import (
    DEFAULT_CONFIG_FILENAME,
    DEFAULT_HISTORY_FILENAME,
    VeriShiftHistory,
    save_history,
)
from verishift.core.drift_gate import DriftReport, DriftStatus, GitCommandResult
from verishift.mcp_server import (
    PreparedAuditResult,
    create_mcp_server,
    mcp,
    run_audit_tool,
    run_drift_check_tool,
    run_prepare_audit_tool,
    run_server,
)
from verishift.plugins.trend_advisor import AuditReport, AuditStatus

BASE_SHA = "1111111111111111111111111111111111111111"
HEAD_SHA = "2222222222222222222222222222222222222222"
LEAKED_TOKEN = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"


def _seed_mcp_repo(tmp_path: Path) -> None:
    (tmp_path / DEFAULT_CONFIG_FILENAME).write_text(
        'project_name: "MCP Demo"\n'
        'audience_level: "all"\n'
        "docs_paths:\n"
        '  - "docs/DOMAIN.md"\n'
        "llm:\n"
        '  provider: "gemini"\n'
        '  model: "auto-latest"\n',
        encoding="utf-8",
    )
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "DOMAIN.md").write_text(
        f"# Domain\nSecret token {LEAKED_TOKEN} and host 10.1.2.3\n",
        encoding="utf-8",
    )


def _mock_git(*, diff_stdout: str = "") -> Any:
    def _runner(args: Any, cwd: Path) -> GitCommandResult:
        cmd = list(args)
        if cmd == ["rev-parse", "--is-inside-work-tree"]:
            return GitCommandResult(returncode=0, stdout="true\n")
        if cmd == ["rev-parse", "--verify", "HEAD"]:
            return GitCommandResult(returncode=0, stdout=f"{HEAD_SHA}\n")
        if cmd == ["symbolic-ref", "-q", "HEAD"]:
            return GitCommandResult(returncode=0, stdout="refs/heads/main\n")
        if cmd[:2] == ["diff", "--name-only"]:
            return GitCommandResult(returncode=0, stdout=diff_stdout)
        return GitCommandResult(returncode=1)

    return _runner


class TestMCPv2StandardsCompliance:
    """Verify AGENTS.md MCP SDK v2 rules: MCPServer only, no FastMCP, no print(), no sse."""

    def test_mcp_server_instance_uses_v2_sdk_and_no_print_or_fastmcp(self) -> None:
        assert isinstance(mcp, MCPServer)
        server_path = Path(__file__).resolve().parents[2] / "src" / "verishift" / "mcp_server.py"
        source = server_path.read_text(encoding="utf-8")
        assert "FastMCP" not in source

        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id != "print", "print() is forbidden in stdio MCP server code"

    def test_legacy_sse_transport_rejected(self) -> None:
        with pytest.raises(ValueError, match="Unsupported MCP transport"):
            run_server(transport="sse")  # type: ignore[arg-type]

    def test_mcp_server_lists_registered_tools_with_schemas(self) -> None:
        server = create_mcp_server()

        async def _list() -> list[str]:
            tools = await server.list_tools()
            return sorted(tool.name for tool in tools)

        tool_names = anyio.run(_list)
        assert tool_names == ["audit", "drift_check", "prepare_audit", "security_scan"]


class TestMCPToolsExecution:
    """Verify typed tool execution through both helpers and MCPServer.call_tool."""

    def test_drift_check_tool_returns_typed_drift_report(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _seed_mcp_repo(tmp_path)
        save_history(
            VeriShiftHistory(last_verified_commit=BASE_SHA),
            tmp_path / DEFAULT_HISTORY_FILENAME,
        )
        monkeypatch.setattr(
            "verishift.core.drift_gate._default_git_runner",
            _mock_git(diff_stdout="pom.xml\n"),
        )

        report = run_drift_check_tool(repo_path=str(tmp_path))
        assert isinstance(report, DriftReport)
        assert report.status is DriftStatus.DRIFT_DETECTED
        assert report.is_stale is True

        # Also invoke through MCP protocol layer (`call_tool`)
        server = create_mcp_server()

        async def _call() -> Any:
            return await server.call_tool("drift_check", {"repo_path": str(tmp_path)})

        raw_result = anyio.run(_call)
        assert not raw_result.is_error
        assert raw_result.structured_content is not None
        validated = DriftReport.model_validate(raw_result.structured_content)
        assert validated.status is DriftStatus.DRIFT_DETECTED

    def test_prepare_audit_keyless_mode_redacts_secrets_and_respects_drift(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _seed_mcp_repo(tmp_path)
        save_history(
            VeriShiftHistory(last_verified_commit=BASE_SHA),
            tmp_path / DEFAULT_HISTORY_FILENAME,
        )
        monkeypatch.setattr(
            "verishift.core.drift_gate._default_git_runner",
            _mock_git(diff_stdout="pyproject.toml\n"),
        )

        paused = run_prepare_audit_tool(repo_path=str(tmp_path), ignore_drift=False)
        assert isinstance(paused, PreparedAuditResult)
        assert paused.status is AuditStatus.PAUSED_DRIFT
        assert paused.user_prompt is None
        assert paused.warning is not None

        prepared = run_prepare_audit_tool(repo_path=str(tmp_path), ignore_drift=True)
        assert prepared.status is AuditStatus.DRY_RUN
        assert prepared.system_prompt is not None
        assert prepared.user_prompt is not None
        assert LEAKED_TOKEN not in prepared.user_prompt
        assert "10.1.2.3" not in prepared.user_prompt
        assert prepared.redaction.total_redactions == 2

    def test_audit_tool_dry_run_via_mcp_call_tool(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _seed_mcp_repo(tmp_path)
        monkeypatch.setattr("verishift.core.drift_gate._default_git_runner", _mock_git())

        direct = run_audit_tool(repo_path=str(tmp_path), dry_run=True, llm_provider="ollama")
        assert isinstance(direct, AuditReport)
        assert direct.status is AuditStatus.DRY_RUN
        assert direct.redaction.total_redactions == 2

        server = create_mcp_server()

        async def _call() -> Any:
            return await server.call_tool(
                "audit",
                {"repo_path": str(tmp_path), "dry_run": True},
            )

        raw_result = anyio.run(_call)
        assert not raw_result.is_error
        assert raw_result.structured_content is not None
        validated = AuditReport.model_validate(raw_result.structured_content)
        assert validated.status is AuditStatus.DRY_RUN
        assert validated.project_name == "MCP Demo"

    def test_mcp_prepare_audit_respects_checks_trend_audit_false(self, tmp_path: Path) -> None:
        (tmp_path / DEFAULT_CONFIG_FILENAME).write_text(
            'project_name: "Skip MCP"\n'
            "docs_paths:\n"
            '  - "docs/DOMAIN.md"\n'
            "checks:\n"
            "  trend_audit: false\n"
            "  security_scan: false\n",
            encoding="utf-8",
        )
        skipped = run_prepare_audit_tool(repo_path=str(tmp_path))
        assert skipped.status is AuditStatus.SKIPPED
        assert skipped.user_prompt is None
        assert skipped.warning is not None

        server = create_mcp_server()

        async def _call_sec() -> Any:
            return await server.call_tool("security_scan", {"repo_path": str(tmp_path)})

        sec_res = anyio.run(_call_sec)
        assert not sec_res.is_error
        assert sec_res.structured_content is not None
        assert sec_res.structured_content["status"] == "skipped"
