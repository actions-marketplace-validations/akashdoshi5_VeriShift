"""Automated architectural anti-deviation invariants enforced on every PR in CI.

These tests mechanically enforce the non-negotiable rules in AGENTS.md and SPEC.md
so no contributor PR or automated update can silently violate plugin isolation,
security defaults, model-agnostic LLM routing, or MCP SDK v2 standards.
"""

from __future__ import annotations

import ast
from pathlib import Path

from verishift.core.config import VeriShiftConfig

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src" / "verishift"
PLUGINS_ROOT = SRC_ROOT / "plugins"
MCP_SERVER_PATH = SRC_ROOT / "mcp_server.py"
LLM_ADAPTER_PATH = SRC_ROOT / "core" / "llm_adapter.py"

FORBIDDEN_PLUGIN_VENDOR_SDKS = frozenset(
    {
        "openai",
        "anthropic",
        "google",
        "vertexai",
        "boto3",
        "botocore",
        "ollama",
        "litellm",
    }
)


def _iter_python_files(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*.py") if p.is_file())


def _imported_modules(py_file: Path) -> list[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.append(node.module)
    return modules


def test_strict_plugin_isolation_no_cross_plugin_imports() -> None:
    """Plugins under src/verishift/plugins/<name>/ must NEVER import from another plugin."""
    plugin_dirs = sorted(
        d for d in PLUGINS_ROOT.iterdir() if d.is_dir() and not d.name.startswith("__")
    )
    assert plugin_dirs, "Expected at least one plugin directory under src/verishift/plugins/"

    violations: list[str] = []
    for plugin_dir in plugin_dirs:
        own_prefix = f"verishift.plugins.{plugin_dir.name}"
        for py_file in _iter_python_files(plugin_dir):
            for mod in _imported_modules(py_file):
                if mod == "verishift.plugins" or (
                    mod.startswith("verishift.plugins.") and not mod.startswith(own_prefix)
                ):
                    rel = py_file.relative_to(REPO_ROOT)
                    violations.append(f"{rel} imports forbidden cross-plugin module {mod!r}")

    assert not violations, "Cross-plugin import violation(s):\n" + "\n".join(violations)


def test_plugins_never_import_vendor_llm_sdks_directly() -> None:
    """All LLM calls must route through core/llm_adapter.py; plugins stay vendor-agnostic."""
    violations: list[str] = []
    for py_file in _iter_python_files(PLUGINS_ROOT):
        for mod in _imported_modules(py_file):
            top_level = mod.split(".", 1)[0]
            if top_level in FORBIDDEN_PLUGIN_VENDOR_SDKS:
                rel = py_file.relative_to(REPO_ROOT)
                violations.append(f"{rel} directly imports vendor SDK {mod!r}")

    assert not violations, "Vendor SDK leak in plugin(s):\n" + "\n".join(violations)


def test_mcp_server_uses_sdk_v2_and_never_calls_print() -> None:
    """MCP server must use official SDK v2 (`MCPServer`), never `FastMCP` or `print()`."""
    source = MCP_SERVER_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(MCP_SERVER_PATH))

    assert "FastMCP" not in source, "Deprecated v1 FastMCP is forbidden"
    assert "from mcp.server import MCPServer" in source

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "print", "Stdio MCP server must never call print()"


def test_security_defaults_and_mandatory_redaction_hook() -> None:
    """Read-only auto_pr default and pre-send redaction in llm_adapter must never regress."""
    cfg = VeriShiftConfig(project_name="Invariant Check", docs_paths=["README.md"])
    assert cfg.checks.auto_pr is False, "checks.auto_pr must stay opt-in (False by default)"
    assert cfg.checks.drift_gate is True

    adapter_source = LLM_ADAPTER_PATH.read_text(encoding="utf-8")
    assert "from verishift.core.redactor import" in adapter_source
    assert "Redactor" in adapter_source and ".redact(" in adapter_source, (
        "core/llm_adapter.py must redact all external prompts via Redactor.redact()"
    )
