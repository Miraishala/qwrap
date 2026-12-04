"""Global flags, accepted before or after the subcommand (the later occurrence wins)."""

from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

import click
from click.core import ParameterSource
from pydantic import BaseModel, ConfigDict

from qwrap.cli.output import OutputFormat
from qwrap.core.config import FailOn

F = TypeVar("F", bound=Callable[..., Any])
_FLAGS_KEY = "qwrap.flags"


class Flags(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    config: Path | None = None
    format: OutputFormat | None = None
    output: Path | None = None
    offline: bool = False
    baseline: Path | None = None
    fail_on: FailOn | None = None
    rules: Path | None = None
    quiet: bool = False
    no_color: bool = False


def _store(ctx: click.Context, param: click.Parameter, value: Any) -> None:
    if param.name and ctx.get_parameter_source(param.name) is not ParameterSource.DEFAULT:
        ctx.meta.setdefault(_FLAGS_KEY, {})[param.name] = value


_FILE = click.Path(dir_okay=False, path_type=Path)
_DIR = click.Path(file_okay=False, path_type=Path)
_PATH = click.Path(path_type=Path)
_FORMATS = click.Choice([f.value for f in OutputFormat])
_FAIL_ONS = click.Choice([f.value for f in FailOn])
_OPTIONS: tuple[tuple[tuple[str, ...], dict[str, Any]], ...] = (
    (("--config",), {"type": _FILE, "help": "Path to qwrap.yaml (or qbom.yaml)."}),
    (("--format",), {"type": _FORMATS, "help": "Output format."}),
    (("--output",), {"type": _PATH, "help": "Write output to this path instead of stdout."}),
    (("--offline",), {"is_flag": True, "help": "Never touch the network."}),
    (("--baseline",), {"type": _FILE, "help": "Prior QBOM; fail only on new/worsened findings."}),
    (("--fail-on",), {"type": _FAIL_ONS, "help": "Gate threshold."}),
    (("--rules",), {"type": _DIR, "help": "Rule-set directory."}),
    (("--quiet",), {"is_flag": True, "help": "Only log errors."}),
    (("--no-color",), {"is_flag": True, "help": "Disable colored logs."}),
)


def global_options(func: F) -> F:
    for decls, kwargs in reversed(_OPTIONS):
        func = click.option(*decls, expose_value=False, callback=_store, **kwargs)(func)
    return func


def flags(ctx: click.Context) -> Flags:
    return Flags.model_validate(ctx.meta.get(_FLAGS_KEY, {}))
