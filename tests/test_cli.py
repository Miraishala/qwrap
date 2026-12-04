"""CLI contract tests: subcommands, global flags, stdout/stderr, no-color, exit codes."""

import json
import subprocess
import sys
from pathlib import Path

import click
import pytest
from click.testing import CliRunner

from qwrap import __version__
from qwrap.cli import logsetup
from qwrap.cli.app import QbomGroup, cli
from qwrap.core.errors import ConfigError, QbomError
from qwrap.core.exitcodes import ExitCode


def test_all_documented_subcommands_exist() -> None:
    expected = {
        "scan",
        "enrich",
        "score",
        "recommend",
        "generate",
        "verify",
        "diff",
        "gate",
        "run",
        "rules",
        "version",
    }
    assert expected <= set(cli.commands)
    rules_group = cli.commands["rules"]
    assert isinstance(rules_group, click.Group)
    assert {"validate", "list"} <= set(rules_group.commands)


def test_version_json_stdout_clean_and_logs_on_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    res = runner.invoke(cli, ["version"], env={"SOURCE_DATE_EPOCH": "1796400000"})

    assert res.exit_code == ExitCode.PASS
    data = json.loads(res.stdout)
    assert data["tool"] == {"name": "qwrap", "version": __version__}
    assert len(data["ruleset"]["sha512"]) == 128
    assert "algorithms" in data["catalogs"]
    assert "terraform" in data["scanners"]
    assert "qwrap: info:" in res.stderr
    assert "\x1b[" not in res.stdout
    assert "\x1b[" not in res.stderr


def test_quiet_suppresses_info_logs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    res = runner.invoke(cli, ["version", "--quiet"])
    assert res.exit_code == ExitCode.PASS
    assert res.stderr == ""


def test_global_flags_work_before_and_after_subcommand(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    out_file = tmp_path / "out.json"

    res = runner.invoke(
        cli, ["--format", "table", "version", "--format", "json", "--output", str(out_file)]
    )
    assert res.exit_code == ExitCode.PASS
    assert res.stdout == ""
    assert json.loads(out_file.read_text(encoding="utf-8"))["tool"]["version"] == __version__


def test_version_table_format(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    res = runner.invoke(cli, ["version", "--format", "table"])
    assert res.exit_code == ExitCode.PASS
    assert "tool.version" in res.stdout
    assert __version__ in res.stdout


def test_unsupported_format_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    res = runner.invoke(cli, ["version", "--format", "sarif"])
    assert res.exit_code == ExitCode.USAGE
    assert res.stdout == ""
    assert "not supported" in res.stderr


def test_bad_config_exits_2(tmp_path: Path) -> None:
    runner = CliRunner()
    res = runner.invoke(cli, ["--config", str(tmp_path / "nope.yaml"), "version"])
    assert res.exit_code == ExitCode.USAGE
    assert res.stdout == ""
    assert "not found" in res.stderr


def test_usage_error_exits_2() -> None:
    runner = CliRunner()
    res = runner.invoke(cli, ["--not-a-real-flag"])
    assert res.exit_code == ExitCode.USAGE


def test_every_exit_code_maps_through_qbom_group() -> None:
    class GateFailed(QbomError):
        exit_code = ExitCode.GATE_FAILED

    class VerifyFailed(QbomError):
        exit_code = ExitCode.VERIFY

    @click.group(cls=QbomGroup)
    def harness() -> None:
        pass

    @harness.command()
    def ok() -> None:
        pass

    @harness.command()
    def gate_fail() -> None:
        raise GateFailed("over threshold")

    @harness.command()
    def config_fail() -> None:
        raise ConfigError("bad config")

    @harness.command()
    def scan_fail() -> None:
        raise QbomError("partial scan")

    @harness.command()
    def boom() -> None:
        raise RuntimeError("unexpected")

    @harness.command()
    def verify_fail() -> None:
        raise VerifyFailed("downgrade allowed")

    runner = CliRunner()
    cases = [
        ("ok", ExitCode.PASS),
        ("gate-fail", ExitCode.GATE_FAILED),
        ("config-fail", ExitCode.USAGE),
        ("scan-fail", ExitCode.SCAN),
        ("boom", ExitCode.SCAN),
        ("verify-fail", ExitCode.VERIFY),
    ]
    for cmd, code in cases:
        res = runner.invoke(harness, [cmd])
        assert res.exit_code == code, (cmd, res.exit_code, res.stderr)


def test_use_color_respects_tty_and_no_color(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    assert logsetup.use_color(no_color=False) is True
    assert logsetup.use_color(no_color=True) is False

    monkeypatch.setenv("NO_COLOR", "1")
    assert logsetup.use_color(no_color=False) is False

    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: False)
    assert logsetup.use_color(no_color=False) is False


def test_subprocess_smoke(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "qwrap", "version", "--quiet"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == ExitCode.PASS
    assert proc.stderr == ""
    assert json.loads(proc.stdout)["tool"]["version"] == __version__
