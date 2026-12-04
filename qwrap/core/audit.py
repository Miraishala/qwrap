"""Append-only audit trail of scans, rule matches and generated changes (JSON Lines)."""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)


class AuditLog:
    """Writes to ``path`` when configured, otherwise to the stderr log stream."""

    def __init__(self, path: Path | None, run_at: datetime) -> None:
        self._path = path
        self._run_at = run_at.isoformat()
        self._seq = 0

    def record(self, event: str, **data: Any) -> None:
        self._seq += 1
        entry = {"seq": self._seq, "run_at": self._run_at, "event": event, **data}
        line = json.dumps(entry, sort_keys=True, ensure_ascii=False)
        if self._path is None:
            log.info("audit %s", line)
            return
        with self._path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(line + "\n")
