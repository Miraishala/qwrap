"""Milestone 5 tests: CI gate, baseline mode, sunsets, SARIF 2.1.0, JUnit XML, qbom run."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from click.testing import CliRunner

from qwrap.cli.app import cli
from qwrap.core.exitcodes import ExitCode

ENTERPRISE = Path(__file__).resolve().parent / "fixtures" / "enterprise"


def test_run_gate_fail_and_baseline_pass(tmp_path: Path) -> None:
    runner = CliRunner()
    env = {"SOURCE_DATE_EPOCH": "1796400000"}  # 2026-12-04
    cfg = str(ENTERPRISE / "qbom.yaml")
    baseline_path = tmp_path / "baseline.qbom.json"

    # Without baseline, critical/high findings fail the gate (exit 1)
    r1 = runner.invoke(
        cli,
        ["run", str(ENTERPRISE), "--config", cfg, "--output", str(baseline_path), "--quiet"],
        env=env,
    )
    assert r1.exit_code == ExitCode.GATE_FAILED
    assert baseline_path.is_file()

    # With identical baseline, existing debt does NOT fail the gate (exit 0)
    r2 = runner.invoke(
        cli,
        [
            "run",
            str(ENTERPRISE),
            "--config",
            cfg,
            "--baseline",
            str(baseline_path),
            "--quiet",
        ],
        env=env,
    )
    assert r2.exit_code == ExitCode.PASS, r2.stderr


def test_baseline_fails_on_new_or_worsened_finding(tmp_path: Path) -> None:
    runner = CliRunner()
    env = {"SOURCE_DATE_EPOCH": "1796400000"}
    cfg = str(ENTERPRISE / "qbom.yaml")
    base_file = tmp_path / "base.json"

    runner.invoke(
        cli,
        ["run", str(ENTERPRISE), "--config", cfg, "--output", str(base_file), "--quiet"],
        env=env,
    )
    base_data = json.loads(base_file.read_text(encoding="utf-8"))

    # Downgrade one critical finding in the baseline to medium -> current run worsened it -> exit 1
    for asset in base_data["assets"]:
        if asset["priority"] == "critical":
            asset["priority"] = "medium"
            break
    base_file.write_text(json.dumps(base_data), encoding="utf-8")

    res = runner.invoke(
        cli,
        ["run", str(ENTERPRISE), "--config", cfg, "--baseline", str(base_file), "--quiet"],
        env=env,
    )
    assert res.exit_code == ExitCode.GATE_FAILED


def test_sunset_enforcement_fails_when_clock_passes_sunset(tmp_path: Path) -> None:
    runner = CliRunner()
    cfg = str(ENTERPRISE / "qbom.yaml")
    base_file = tmp_path / "base.json"

    # Capture baseline in 2026
    runner.invoke(
        cli,
        ["run", str(ENTERPRISE), "--config", cfg, "--output", str(base_file), "--quiet"],
        env={"SOURCE_DATE_EPOCH": "1796400000"},
    )
    # Run in 2035 (past 2030-12-31 / 2033-12-31 sunset dates): even with baseline, sunset fails!
    res = runner.invoke(
        cli,
        [
            "gate",
            "--input",
            str(base_file),
            "--baseline",
            str(base_file),
            "--config",
            cfg,
            "--quiet",
        ],
        env={"SOURCE_DATE_EPOCH": "2052000000"},  # 2035-01-08
    )
    assert res.exit_code == ExitCode.GATE_FAILED
    assert "sunset" in res.stderr


def test_sarif_and_junit_outputs_are_valid() -> None:
    runner = CliRunner()
    env = {"SOURCE_DATE_EPOCH": "1796400000"}
    cfg = str(ENTERPRISE / "qbom.yaml")

    sarif_res = runner.invoke(
        cli,
        ["run", str(ENTERPRISE), "--config", cfg, "--format", "sarif", "--quiet"],
        env=env,
    )
    assert sarif_res.exit_code == ExitCode.GATE_FAILED
    sarif = json.loads(sarif_res.stdout)
    assert sarif["version"] == "2.1.0"
    run0 = sarif["runs"][0]
    assert run0["tool"]["driver"]["name"] == "qwrap"
    assert len(run0["results"]) > 0
    assert "qwrap/v1" in run0["results"][0]["partialFingerprints"]

    junit_res = runner.invoke(
        cli,
        ["run", str(ENTERPRISE), "--config", cfg, "--format", "junit", "--quiet"],
        env=env,
    )
    assert junit_res.exit_code == ExitCode.GATE_FAILED
    root = ET.fromstring(junit_res.stdout)  # noqa: S314
    suite = root.find("testsuite")
    assert suite is not None
    assert int(suite.attrib["failures"]) > 0


def test_run_partial_scan_exit_3_overrides_gate_exit_1() -> None:
    runner = CliRunner()
    env = {"SOURCE_DATE_EPOCH": "1796400000"}
    cfg = str(ENTERPRISE / "qbom.yaml")
    res = runner.invoke(
        cli,
        ["run", str(ENTERPRISE), "api.example.com:443", "--config", cfg, "--offline", "--quiet"],
        env=env,
    )
    # Decision D3: partial scan (3) takes precedence over gate failed (1)
    assert res.exit_code == ExitCode.SCAN
