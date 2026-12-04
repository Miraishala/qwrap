"""Injectable clock: honours SOURCE_DATE_EPOCH (reproducible-builds.org) for deterministic runs."""

import os
from collections.abc import Mapping
from datetime import UTC, datetime

from qwrap.core.errors import ConfigError

SOURCE_DATE_EPOCH = "SOURCE_DATE_EPOCH"


def now(env: Mapping[str, str] = os.environ) -> datetime:
    epoch = env.get(SOURCE_DATE_EPOCH)
    if epoch is None:
        return datetime.now(UTC).replace(microsecond=0)
    try:
        return datetime.fromtimestamp(int(epoch), tz=UTC)
    except ValueError as exc:
        raise ConfigError(f"{SOURCE_DATE_EPOCH} must be integer seconds, got {epoch!r}") from exc
