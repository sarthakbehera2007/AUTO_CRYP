from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


def ok(message: str) -> None:
    console.print(f"[green]{message}[/green]")


def warn(message: str) -> None:
    console.print(f"[yellow]Warning:[/yellow] {message}")


def error(message: str) -> None:
    console.print(f"[red]Error:[/red] {message}")


def panel(title: str, text: str) -> None:
    console.print(Panel(text, title=title))


def candidate_table(title: str, columns: tuple[str, ...], rows: list[tuple]) -> None:
    table = Table(title=title)
    for column in columns:
        table.add_column(column)
    for row in rows:
        table.add_row(*(str(value) for value in row))
    console.print(table)
