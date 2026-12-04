"""Output formats, format negotiation and writing (stdout or --output file, UTF-8, LF)."""

import io
import json
import sys
from collections.abc import Iterable, Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.table import Table

from qwrap.core.errors import ConfigError, UnsafeInput
from qwrap.core.safeio import read_text


class OutputFormat(StrEnum):
    JSON = "json"
    CBOM = "cbom"
    SARIF = "sarif"
    JUNIT = "junit"
    MARKDOWN = "markdown"
    TABLE = "table"


def resolve_format(
    requested: OutputFormat | None, default: OutputFormat, allowed: Iterable[OutputFormat]
) -> OutputFormat:
    chosen = requested or default
    supported = sorted(allowed)
    if chosen not in supported:
        opts = ", ".join(supported)
        raise ConfigError(f"--format {chosen} not supported here; use one of: {opts}")
    return chosen


def emit(text: str, output: Path | None) -> None:
    data = text.encode("utf-8")
    if output is None:
        click.echo(data, nl=False)
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(data)


def _flatten(data: Mapping[str, Any], prefix: str = "") -> Iterable[tuple[str, str]]:
    for key in sorted(data):
        value = data[key]
        if isinstance(value, Mapping):
            yield from _flatten(value, f"{prefix}{key}.")
        else:
            yield f"{prefix}{key}", str(value)


def render_table(columns: Iterable[str], rows: Iterable[Iterable[str]]) -> str:
    table = Table(*columns)
    for row in rows:
        table.add_row(*row)
    buffer = io.StringIO()
    Console(file=buffer, color_system=None, width=120).print(table)
    return buffer.getvalue()


def render_mapping(data: Mapping[str, Any]) -> str:
    return render_table(("key", "value"), _flatten(data))


def read_json_input(path: Path | None, max_bytes: int) -> dict[str, Any]:
    if path is not None:
        try:
            text = read_text(path, max_bytes)
        except (OSError, UnsafeInput) as exc:
            raise ConfigError(str(exc)) from exc
    else:
        raw = sys.stdin.read(max_bytes + 1)
        if len(raw.encode("utf-8")) > max_bytes:
            raise ConfigError(f"stdin exceeds size limit of {max_bytes} bytes")
        text = raw
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON input: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ConfigError("JSON input top level must be an object")
    return parsed
