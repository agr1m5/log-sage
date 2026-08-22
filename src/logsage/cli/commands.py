"""LogSage CLI commands.

Phase 1 only wires up the CLI skeleton and a `health` command used to
verify the package is installed and importable correctly. Log analysis
commands (`analyze`, `monitor`, `report`) are added in later phases.
"""

from __future__ import annotations

import sys

import typer
from rich.console import Console
from rich.table import Table

from logsage import __version__
from logsage.config import settings

app = typer.Typer(
    name="logsage",
    help="AI-powered cybersecurity log intelligence platform.",
    add_completion=False,
    no_args_is_help=True,
)

console = Console()


@app.command()
def health() -> None:
    """Verify LogSage is installed correctly and print current config."""
    table = Table(title=f"LogSage v{__version__} — Health Check")
    table.add_column("Check", style="bold")
    table.add_column("Status")

    table.add_row("Package import", "[green]OK[/green]")
    table.add_row("Python version", sys.version.split()[0])
    table.add_row("App name (config)", settings.app_name)
    table.add_row("Log level (config)", settings.log_level)
    table.add_row(
        "AI provider configured",
        settings.ai_provider or "[yellow]none (template fallback)[/yellow]",
    )

    console.print(table)
    console.print("[bold green]LogSage is installed correctly.[/bold green]")


@app.command()
def version() -> None:
    """Print the LogSage version."""
    console.print(f"LogSage v{__version__}")


if __name__ == "__main__":
    app()
