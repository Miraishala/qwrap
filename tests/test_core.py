"""Tests for qbom.core primitives: exit codes, clock, canonical JSON, safe I/O, audit log."""

import json
import logging
from datetime import UTC, datetime
from pathlib import Path

import pytest
from ruamel.yaml.constructor import ConstructorError

from qwrap.core import clock
from qwrap.core.audit import AuditLog
from qwrap.core.errors import ConfigError, UnsafeInput
from qwrap.core.exitcodes import ExitCode, combine
from qwrap.core.jsonio import canonical_sha512, dumps
from qwrap.core.safeio import load_yaml, read_text


@pytest.mark.parametrize(
    ("codes", "expected"),
    [
        ((), ExitCode.PASS),
        ((ExitCode.PASS,), ExitCode.PASS),
        ((ExitCode.PASS, ExitCode.GATE_FAILED), ExitCode.GATE_FAILED),
        ((ExitCode.GATE_FAILED, ExitCode.VERIFY), ExitCode.VERIFY),
        ((ExitCode.GATE_FAILED, ExitCode.SCAN), ExitCode.SCAN),
        ((ExitCode.VERIFY, ExitCode.SCAN), ExitCode.SCAN),
        ((ExitCode.SCAN, ExitCode.USAGE), ExitCode.USAGE),
    ],
)
def test_exit_code_precedence(codes: tuple[ExitCode, ...], expected: ExitCode) -> None:
    assert combine(*codes) is expected


def test_clock_honours_source_date_epoch() -> None:
    dt = clock.now({"SOURCE_DATE_EPOCH": "1796400000"})
    assert dt == datetime.fromtimestamp(1796400000, tz=UTC)


def test_clock_rejects_non_integer_epoch() -> None:
    with pytest.raises(ConfigError):
        clock.now({"SOURCE_DATE_EPOCH": "not-a-timestamp"})


def test_canonical_json_and_hash_are_order_independent() -> None:
    a = {"b": 1, "a": {"y": [1, 2], "x": "ok"}}
    b = {"a": {"x": "ok", "y": [1, 2]}, "b": 1}
    assert dumps(a) == dumps(b)
    assert dumps(a).endswith("\n")
    digest = canonical_sha512(a)
    assert digest == canonical_sha512(b)
    assert len(digest) == 128


def test_read_text_enforces_size_and_utf8(tmp_path: Path) -> None:
    big = tmp_path / "big.txt"
    big.write_bytes(b"a" * 11)
    with pytest.raises(UnsafeInput, match="size limit"):
        read_text(big, max_bytes=10)

    bad = tmp_path / "bad.txt"
    bad.write_bytes(b"\xff\xfe")
    with pytest.raises(UnsafeInput, match="UTF-8"):
        read_text(bad, max_bytes=10)

    ok = tmp_path / "ok.txt"
    ok.write_text("hello", encoding="utf-8")
    assert read_text(ok, max_bytes=10) == "hello"


def test_load_yaml_rejects_python_object_tags() -> None:
    with pytest.raises(ConstructorError):
        load_yaml("!!python/object/apply:os.system ['echo pwned']")


def test_audit_log_writes_jsonl_file(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    run_at = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)
    audit = AuditLog(path, run_at)
    audit.record("scan_started", target="infra/")
    audit.record("scan_finished", target="infra/", assets=3)

    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    first, second = (json.loads(line) for line in lines)
    assert first == {
        "event": "scan_started",
        "run_at": "2026-12-04T12:00:00+00:00",
        "seq": 1,
        "target": "infra/",
    }
    assert second["seq"] == 2 and second["assets"] == 3


def test_audit_log_falls_back_to_logger(caplog: pytest.LogCaptureFixture) -> None:
    run_at = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)
    audit = AuditLog(None, run_at)
    with caplog.at_level(logging.INFO, logger="qwrap.core.audit"):
        audit.record("command", name="qbom version")
    assert any('"event": "command"' in rec.message for rec in caplog.records)
