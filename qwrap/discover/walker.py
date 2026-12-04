"""Safe, deterministic file walker: bounded file count, no symlinks, POSIX relative paths."""

import fnmatch
import os
from collections.abc import Iterable
from pathlib import Path

from qwrap.core.errors import UnsafeInput


def _excluded(rel_posix: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatch(rel_posix, pat) for pat in patterns)


def iter_files(root: Path, exclude: tuple[str, ...], max_files: int) -> list[tuple[Path, str]]:
    """Return sorted ``(absolute_path, rel_posix)`` pairs under ``root`` without following links."""
    base = root.resolve()
    if base.is_file():
        return [(base, base.name)]
    if not base.is_dir():
        raise UnsafeInput(f"target path does not exist: {root}")

    found: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames.sort()
        cur = Path(dirpath)
        kept_dirs: list[str] = []
        for d in dirnames:
            candidate = cur / d
            if candidate.is_symlink():
                continue
            rel_dir = candidate.relative_to(base).as_posix()
            if not _excluded(rel_dir, exclude) and not _excluded(rel_dir + "/", exclude):
                kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = cur / fname
            if fpath.is_symlink():
                continue
            rel = fpath.relative_to(base).as_posix()
            if _excluded(rel, exclude):
                continue
            found.append((fpath, rel))
            if len(found) > max_files:
                raise UnsafeInput(f"{root}: exceeds max_files limit ({max_files})")
    found.sort(key=lambda item: item[1])
    return found


def is_host_port(target: str) -> bool:
    """Detect ``host:port`` network targets (excluding Windows drive paths like ``C:\\...``)."""
    if os.path.sep in target or "/" in target or Path(target).exists():
        return False
    if target.count(":") != 1:
        return False
    host, port = target.rsplit(":", 1)
    return bool(host) and port.isdigit() and 1 <= int(port) <= 65535


def normalize_rel(path: Path, root: Path | None) -> str:
    if root is not None:
        try:
            return path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            pass
    return path.name


def dedup_sorted(items: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted(set(items)))
