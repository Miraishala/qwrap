"""Per-invocation runtime: resolved flags, config, clock and audit log."""

import functools
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Concatenate, ParamSpec, TypeVar

import click

from qwrap.cli import logsetup
from qwrap.cli.options import Flags, flags
from qwrap.core import clock
from qwrap.core.audit import AuditLog
from qwrap.core.config import Config, load_config

P = ParamSpec("P")
R = TypeVar("R")


@dataclass(frozen=True)
class Runtime:
    flags: Flags
    config: Config
    now: datetime
    audit: AuditLog


def _config_overrides(resolved: Flags) -> dict[str, Any]:
    return {"gate": {"fail_on": resolved.fail_on}} if resolved.fail_on else {}


def build(ctx: click.Context) -> Runtime:
    resolved = flags(ctx)
    logsetup.configure(quiet=resolved.quiet, color=logsetup.use_color(resolved.no_color))
    config = load_config(resolved.config, _config_overrides(resolved))
    now = clock.now()
    audit = AuditLog(config.audit.path, now)
    audit.record("command", name=ctx.command_path)
    return Runtime(flags=resolved, config=config, now=now, audit=audit)


def with_runtime(func: Callable[Concatenate[Runtime, P], R]) -> Callable[P, R]:
    @functools.wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        return func(build(click.get_current_context()), *args, **kwargs)

    return wrapper
