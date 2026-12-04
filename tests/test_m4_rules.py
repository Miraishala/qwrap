"""Milestone 4 tests: rule schema validation, matching, tie-breaking, unclassified, report."""

import json
from pathlib import Path

from click.testing import CliRunner

from qwrap.cli.app import cli
from qwrap.core.exitcodes import ExitCode
from qwrap.enrich.models import validate_qbom

ENTERPRISE = Path(__file__).resolve().parent / "fixtures" / "enterprise"


def test_rules_validate_and_list_commands() -> None:
    runner = CliRunner()
    v = runner.invoke(cli, ["rules", "validate", "--quiet"])
    assert v.exit_code == ExitCode.PASS, v.stderr
    data = json.loads(v.stdout)
    assert data["valid"] is True
    assert data["rules"] >= 10

    ls = runner.invoke(cli, ["rules", "list", "--format", "table", "--quiet"])
    assert ls.exit_code == ExitCode.PASS
    assert "QBOM-EDGE-001" in ls.stdout
    assert "QBOM-TLS-001" in ls.stdout


def test_invalid_rules_dir_fails_with_exit_2(tmp_path: Path) -> None:
    (tmp_path / "sources.yaml").write_text("version: '1.0'\nsources: {}\n", encoding="utf-8")
    (tmp_path / "bad.yaml").write_text(
        "ruleset: {version: '1.0'}\n"
        "rules:\n"
        "  - id: BAD-1\n"
        "    title: bad\n"
        "    when: {all: [{field: protocol, op: eq, value: tls1.3}]}\n"
        "    action: gateway_wrap\n"
        "    priority: 10\n"
        "    rationale: test\n"
        "    sources: [UNKNOWN-SRC]\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    res = runner.invoke(cli, ["rules", "validate", "--rules", str(tmp_path), "--quiet"])
    assert res.exit_code == ExitCode.USAGE
    assert "unknown source" in res.stderr


def test_recommend_pipeline_and_markdown_design_suggestions() -> None:
    runner = CliRunner()
    env = {"SOURCE_DATE_EPOCH": "1796400000"}
    cfg = str(ENTERPRISE / "qbom.yaml")

    scan = runner.invoke(cli, ["scan", str(ENTERPRISE), "--config", cfg, "--quiet"], env=env)
    enrich = runner.invoke(cli, ["enrich", "--config", cfg, "--quiet"], input=scan.stdout, env=env)
    score = runner.invoke(cli, ["score", "--config", cfg, "--quiet"], input=enrich.stdout, env=env)
    rec = runner.invoke(cli, ["recommend", "--config", cfg, "--quiet"], input=score.stdout, env=env)
    assert rec.exit_code == ExitCode.PASS, rec.stderr

    qbom = json.loads(rec.stdout)
    validate_qbom(qbom)
    assert qbom["metadata"]["ruleset"]["version"] == "1.0.0"

    # Managed cloud edge routes to gateway_wrap via managed_edge_policy (QBOM-EDGE-001)
    aws_lb = [
        a
        for a in qbom["assets"]
        if a["resourceType"] == "aws_lb_listener" and a["function"] == "key_exchange"
    ]
    assert aws_lb
    assert all(
        a["recommendation"]["ruleId"] == "QBOM-EDGE-001"
        and a["recommendation"]["wrapVia"] == "managed_edge_policy"
        for a in aws_lb
    )

    # Legacy IPsec routes to ipsec_tunnel (QBOM-IPSEC-001); RFC 9370 IPsec routes to none
    ipsec_broken = [
        a
        for a in qbom["assets"]
        if a["protocol"] == "ikev2" and a["quantumStatus"] == "shor_broken"
    ]
    assert ipsec_broken and all(
        a["recommendation"]["ruleId"] == "QBOM-IPSEC-001" for a in ipsec_broken
    )
    ipsec_safe = [
        a for a in qbom["assets"] if a["protocol"] == "ikev2" and a["quantumStatus"] == "safe"
    ]
    assert ipsec_safe and all(a["recommendation"]["action"] == "none" for a in ipsec_safe)

    # Markdown report includes findings, evidence, Mosca, rule citations, and out-of-scope tracks
    md = runner.invoke(
        cli,
        ["recommend", "--config", cfg, "--format", "markdown", "--quiet"],
        input=score.stdout,
        env=env,
    )
    assert md.exit_code == ExitCode.PASS
    assert "QBOM-EDGE-001" in md.stdout
    assert "Out-of-Scope / Separate Tracks" in md.stdout
    assert "Why over alternatives" in md.stdout


def test_unmatched_asset_is_emitted_as_unclassified(tmp_path: Path) -> None:
    conf = tmp_path / "nginx.conf"
    conf.write_text(
        "http { server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519; } }\n",
        encoding="utf-8",
    )
    cfg = tmp_path / "qbom.yaml"
    cfg.write_text("risk:\n  crqc_estimate_date: 2033-01-01\n", encoding="utf-8")
    runner = CliRunner()
    scan = runner.invoke(cli, ["scan", str(tmp_path), "--config", str(cfg), "--quiet"])
    enrich = runner.invoke(cli, ["enrich", "--config", str(cfg), "--quiet"], input=scan.stdout)
    score = runner.invoke(cli, ["score", "--config", str(cfg), "--quiet"], input=enrich.stdout)
    rec = runner.invoke(cli, ["recommend", "--config", str(cfg), "--quiet"], input=score.stdout)
    assert rec.exit_code == ExitCode.PASS
    qbom = json.loads(rec.stdout)
    # Exposure is unknown -> no rule matches X25519 -> emitted as unclassified!
    unclassified = [a for a in qbom["assets"] if a["classification"] == "unclassified"]
    assert len(unclassified) == 1
    assert qbom["metrics"]["unclassified"] == 1
