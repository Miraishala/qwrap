"""Milestone 3 tests: Mosca's inequality, Decimal precision, edge cases, banding."""

import datetime
import json
from decimal import Decimal
from pathlib import Path

import pytest
from click.testing import CliRunner

from qwrap.cli.app import cli
from qwrap.core.config import load_config
from qwrap.core.errors import ConfigError
from qwrap.core.exitcodes import ExitCode
from qwrap.enrich.models import BlockerRef, Priority, QbomDocument, validate_qbom
from qwrap.score.mosca import ranked_assets, score_document

ENTERPRISE = Path(__file__).resolve().parent / "fixtures" / "enterprise"


def _enriched_enterprise() -> QbomDocument:
    runner = CliRunner()
    env = {"SOURCE_DATE_EPOCH": "1796400000"}  # 2026-12-04
    scan = runner.invoke(
        cli,
        ["scan", str(ENTERPRISE), "--config", str(ENTERPRISE / "qbom.yaml"), "--quiet"],
        env=env,
    )
    enrich = runner.invoke(
        cli,
        ["enrich", "--config", str(ENTERPRISE / "qbom.yaml"), "--quiet"],
        input=scan.stdout,
        env=env,
    )
    assert enrich.exit_code == ExitCode.PASS
    return QbomDocument.model_validate(json.loads(enrich.stdout))


def test_score_requires_explicit_crqc_date(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    doc = _enriched_enterprise()
    cfg = load_config(None, {})
    with pytest.raises(ConfigError, match="crqc_estimate_date"):
        score_document(doc, cfg, datetime.date(2026, 12, 4))


def test_mosca_margin_boundary_and_blocker_max(tmp_path: Path) -> None:
    cfg_file = tmp_path / "qbom.yaml"
    cfg_file.write_text(
        "risk:\n"
        "  crqc_estimate_date: 2032-12-04\n"  # ~6.00 years from 2026-12-04
        "  shelf_life_years: 4\n"
        "  migration_years: 2\n"
        "  blocker_migration_years:\n"
        "    vendor: 4\n"
        "    hardware: 7\n",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file, {})
    doc = _enriched_enterprise()

    # Inject blockers on first asset to verify max(vendor=4, hardware=7) -> 7.00
    a0 = doc.assets[0].model_copy(
        update={
            "shelfLifeYears": doc.assets[0].shelfLifeYears.model_copy(update={"value": "4"})
            if doc.assets[0].shelfLifeYears
            else None,
            "blockers": [
                BlockerRef(type="vendor", provenance="test"),
                BlockerRef(type="hardware", provenance="test"),
            ],
        }
    )
    # Second asset has X=4, Y=2, Z=6.00 -> margin == 0.00 -> atRisk is False
    a1 = doc.assets[1].model_copy(
        update={
            "shelfLifeYears": doc.assets[1].shelfLifeYears.model_copy(update={"value": "4"})
            if doc.assets[1].shelfLifeYears
            else None,
            "blockers": [],
        }
    )
    # Third asset has unknown shelfLifeYears -> margin stays None (never guessed)
    a2 = doc.assets[2].model_copy(update={"shelfLifeYears": None, "blockers": []})

    patched = doc.model_copy(update={"assets": [a0, a1, a2]})
    scored = score_document(patched, cfg, datetime.date(2026, 12, 4))
    by_fp = {a.fingerprint: a for a in scored.assets}

    m0 = by_fp[a0.fingerprint].mosca
    assert m0 is not None and m0.y == "7.00" and m0.atRisk is True
    assert Decimal(m0.marginYears or "0") > Decimal("4")

    m1 = by_fp[a1.fingerprint].mosca
    assert m1 is not None and m1.marginYears == "0.00" and m1.atRisk is False

    m2 = by_fp[a2.fingerprint].mosca
    assert m2 is not None and m2.x is None and m2.marginYears is None and m2.atRisk is None


def test_score_cli_end_to_end_and_priority_ranking() -> None:
    runner = CliRunner()
    env = {"SOURCE_DATE_EPOCH": "1796400000"}
    scan = runner.invoke(
        cli,
        ["scan", str(ENTERPRISE), "--config", str(ENTERPRISE / "qbom.yaml"), "--quiet"],
        env=env,
    )
    enrich = runner.invoke(
        cli,
        ["enrich", "--config", str(ENTERPRISE / "qbom.yaml"), "--quiet"],
        input=scan.stdout,
        env=env,
    )
    s1 = runner.invoke(
        cli,
        ["score", "--config", str(ENTERPRISE / "qbom.yaml"), "--quiet"],
        input=enrich.stdout,
        env=env,
    )
    s2 = runner.invoke(
        cli,
        ["score", "--config", str(ENTERPRISE / "qbom.yaml"), "--quiet"],
        input=enrich.stdout,
        env=env,
    )
    assert s1.exit_code == ExitCode.PASS, s1.stderr
    assert s1.stdout == s2.stdout
    raw = json.loads(s1.stdout)
    validate_qbom(raw)
    doc = QbomDocument.model_validate(raw)
    ranked = ranked_assets(doc)
    assert ranked[0].priority is Priority.CRITICAL
    assert any(a.priority is Priority.INFO for a in ranked)
