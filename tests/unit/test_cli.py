"""Smoke tests for the VeriShift CLI scaffold."""

from typer.testing import CliRunner

from verishift import __version__
from verishift.cli import app

runner = CliRunner()


def test_cli_help() -> None:
    """Verify `verishift --help` exits cleanly and prints help text."""
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "Self-evolving, pluggable app improvement" in result.stdout


def test_cli_version() -> None:
    """Verify `verishift --version` prints the package version."""
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert f"verishift {__version__}" in result.stdout
