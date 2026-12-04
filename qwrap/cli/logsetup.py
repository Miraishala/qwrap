"""stderr logging; color only for an interactive stderr and never when NO_COLOR is set."""

import logging
import os
import sys

import click

_LEVEL_COLORS = {logging.ERROR: "red", logging.WARNING: "yellow", logging.INFO: "cyan"}


def use_color(no_color: bool) -> bool:
    return not no_color and "NO_COLOR" not in os.environ and sys.stderr.isatty()


class _Formatter(logging.Formatter):
    def __init__(self, color: bool) -> None:
        super().__init__()
        self._color = color

    def format(self, record: logging.LogRecord) -> str:
        level = record.levelname.lower()
        if self._color:
            level = click.style(level, fg=_LEVEL_COLORS.get(record.levelno))
        return f"qwrap: {level}: {record.getMessage()}"


def configure(quiet: bool, color: bool) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_Formatter(color))
    root = logging.getLogger("qwrap")
    root.handlers[:] = [handler]
    root.setLevel(logging.ERROR if quiet else logging.INFO)
    root.propagate = False
