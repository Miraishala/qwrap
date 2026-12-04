"""Tests for qbom.yaml loading, validation and precedence."""

from datetime import date
from decimal import Decimal
from pathlib import Path

import pytest

from qwrap.core.config import Blocker, FailOn, load_config
from qwrap.core.errors import ConfigError

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_packaged_defaults_have_no_risk_assumptions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    cfg = load_config(None, {})
    assert cfg.gate.fail_on is FailOn.HIGH
    assert cfg.risk.crqc_estimate_date is None
    assert cfg.risk.shelf_life_years is None
    assert cfg.risk.migration_years is None


def test_example_config_is_valid() -> None:
    cfg = load_config(REPO_ROOT / "docs" / "qbom.example.yaml", {})
    assert cfg.risk.crqc_estimate_date == date(2035, 1, 1)
    assert cfg.risk.blocker_migration_years[Blocker.HARDWARE] == Decimal("7")
    assert cfg.owners[0].team == "payments"
    assert cfg.owners[0].shelf_life_years == Decimal("10")


def test_precedence_defaults_then_file_then_cli(tmp_path: Path) -> None:
    path = tmp_path / "qbom.yaml"
    path.write_text("gate:\n  fail_on: medium\n  max_unclassified: 2\n", encoding="utf-8")

    from_file = load_config(path, {})
    assert from_file.gate.fail_on is FailOn.MEDIUM
    assert from_file.gate.max_unclassified == 2

    from_cli = load_config(path, {"gate": {"fail_on": FailOn.CRITICAL}})
    assert from_cli.gate.fail_on is FailOn.CRITICAL
    assert from_cli.gate.max_unclassified == 2


def test_missing_explicit_config_fails_with_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.yaml", {})


@pytest.mark.parametrize(
    "content",
    [
        "unknown_key: true\n",
        "- a list, not a mapping\n",
        "gate:\n  fail_on: invalid_level\n",
        "limits:\n  max_file_bytes: 0\n",
        "gate: [unclosed\n",
    ],
)
def test_invalid_config_raises_config_error(tmp_path: Path, content: str) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path, {})
