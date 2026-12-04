"""Milestone 7 & 8 tests: verify (TLS + downgrade + MTU + IPsec + exit 4) and diff/drift."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from click.testing import CliRunner

from qwrap.cli.app import cli
from qwrap.core.exitcodes import ExitCode
from qwrap.discover.tls_endpoint import OpenSslCaps
from qwrap.verify import checks

ENTERPRISE = Path(__file__).resolve().parent / "fixtures" / "enterprise"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_verify_ipsec_static_pass_and_fail_exit_4(tmp_path: Path) -> None:
    runner = CliRunner()

    # Pass: generated strongSwan config with RFC 9370 + fragmentation = yes
    good = tmp_path / "good.swanctl.conf"
    good.write_text(
        "connections {\n"
        "  wan {\n"
        "    version = 2\n"
        "    fragmentation = yes\n"
        "    proposals = aes256gcm16-prfsha512-ecp384-ke1_mlkem1024\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    r_ok = runner.invoke(
        cli, ["verify", "--ipsec-config", str(good), "--profile", "cnsa2-hybrid", "--quiet"]
    )
    assert r_ok.exit_code == ExitCode.PASS, r_ok.stderr
    rep = json.loads(r_ok.stdout)
    assert rep["passed"] is True
    assert len(rep["verdictSha512"]) == 128

    # Fail: legacy IPsec missing fragmentation & RFC 9370 -> exit 4 + valid JUnit
    bad = tmp_path / "bad.swanctl.conf"
    bad.write_text(
        "connections { wan { version = 2\n proposals = aes256gcm16-sha384-ecp384 } }\n",
        encoding="utf-8",
    )
    r_fail = runner.invoke(
        cli,
        [
            "verify",
            "--ipsec-config",
            str(bad),
            "--profile",
            "cnsa2-hybrid",
            "--format",
            "junit",
            "--quiet",
        ],
    )
    assert r_fail.exit_code == ExitCode.VERIFY
    root = ET.fromstring(r_fail.stdout)  # noqa: S314
    suite = root.find("testsuite")
    assert suite is not None and int(suite.attrib["failures"]) == 2


def test_verify_tls_verdict_hash_excludes_volatile_latency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pqc_transcript = (FIXTURES / "tls_transcripts" / "pqc_hybrid.txt").read_text(encoding="utf-8")
    monkeypatch.setattr(
        checks,
        "detect_openssl",
        lambda _bin="openssl": OpenSslCaps(True, "3.5.0", True),
    )

    latencies = iter([10.5, 12.1, 40.0, 55.2])

    def fake_s_client(
        _target: str, extra_args: list[str], _timeout: float, _binary: str = "openssl"
    ) -> tuple[int, str, float]:
        if "-tls1_2" in extra_args or "X25519:P-256" in extra_args:
            return 1, "handshake failure", 5.0
        if "-msg" in extra_args:
            return 0, "ClientHello, length 1840\nServerHello, length 1720\n", 11.0
        return 0, pqc_transcript, next(latencies, 15.0)

    monkeypatch.setattr(checks, "_run_s_client", fake_s_client)

    r1 = checks.verify_tls_endpoint("gw.local:8443", "cnsa2-hybrid", True, 5.0, latency_samples=2)
    r2 = checks.verify_tls_endpoint("gw.local:8443", "cnsa2-hybrid", True, 5.0, latency_samples=2)
    assert r1.passed and r2.passed
    # Different latencies in measurements, IDENTICAL deterministic verdictSha512!
    assert r1.measurements is not None and r2.measurements is not None
    assert r1.measurements.p50Ms != r2.measurements.p50Ms
    assert r1.verdictSha512 == r2.verdictSha512
    assert r1.measurements.clientHelloBytes == 1840


def test_qbom_diff_detects_added_removed_worsened_improved_and_flags(tmp_path: Path) -> None:
    runner = CliRunner()
    env = {"SOURCE_DATE_EPOCH": "1796400000"}
    cfg = str(ENTERPRISE / "qbom.yaml")
    old_file = tmp_path / "old.json"
    new_file = tmp_path / "new.json"

    runner.invoke(
        cli,
        ["run", str(ENTERPRISE), "--config", cfg, "--output", str(old_file), "--quiet"],
        env=env,
    )
    data = json.loads(old_file.read_text(encoding="utf-8"))

    # Mutate new snapshot: worsen one asset, mark another as native, drop one asset
    mutated = json.loads(json.dumps(data))
    mutated["assets"][0]["priority"] = "medium"
    data["assets"][0]["priority"] = "critical"  # so old=critical -> new=medium (improved)
    mutated["assets"][1]["priority"] = "critical"
    data["assets"][1]["priority"] = "low"  # so old=low -> new=critical (worsened)
    mutated["assets"] = mutated["assets"][:-1]  # one removed
    old_file.write_text(json.dumps(data), encoding="utf-8")
    new_file.write_text(json.dumps(mutated), encoding="utf-8")

    res = runner.invoke(cli, ["diff", str(old_file), str(new_file), "--quiet"])
    assert res.exit_code == ExitCode.PASS, res.stderr
    diff_data = json.loads(res.stdout)
    assert len(diff_data["improved"]) == 1
    assert len(diff_data["worsened"]) == 1
    assert len(diff_data["removed"]) == 1
    assert "worsened_risk" in diff_data["driftFlags"]

    md = runner.invoke(
        cli, ["diff", str(old_file), str(new_file), "--format", "markdown", "--quiet"]
    )
    assert md.exit_code == ExitCode.PASS
    assert "# QWrap Drift Report" in md.stdout
