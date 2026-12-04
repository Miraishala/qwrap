"""Bundled resource lookup for schemas, rules and templates (repo root or installed wheel)."""

from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]


def resource_dir(name: str, override: Path | None = None) -> Path:
    if override is not None:
        return override
    candidate = _REPO_ROOT / name
    if candidate.is_dir():
        return candidate
    return Path(__file__).resolve().parents[1] / "data" / name
