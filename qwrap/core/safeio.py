"""Guarded readers for untrusted input: bounded size, strict UTF-8, safe YAML (no object tags)."""

from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

from qwrap.core.errors import UnsafeInput


def read_text(path: Path, max_bytes: int) -> str:
    with path.open("rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise UnsafeInput(f"{path}: exceeds size limit of {max_bytes} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UnsafeInput(f"{path}: not valid UTF-8") from exc


def load_yaml(text: str) -> Any:
    return YAML(typ="safe", pure=True).load(text)
