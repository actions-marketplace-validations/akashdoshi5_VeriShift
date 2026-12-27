"""VeriShift command-line interface."""

from typing import Annotated

import typer

from verishift import __version__

app = typer.Typer(
    name="verishift",
    help="Self-evolving, pluggable app improvement, security & verification engine.",
    no_args_is_help=True,
)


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
