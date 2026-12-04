"""Milestone 9 golden-file determinism tests: fixed fixtures yield byte-identical deliverables."""

from pathlib import Path

from click.testing import CliRunner

from qwrap.cli.app import cli
from qwrap.core.exitcodes import ExitCode

REPO_ROOT = Path(__file__).resolve().parents[1]
ENTERPRISE = REPO_ROOT / "tests" / "fixtures" / "enterprise"
EXAMPLES = REPO_ROOT / "docs" / "examples"


def test_golden_qbom_and_markdown_are_byte_identical(tmp_path: Path) -> None:
    runner = CliRunner()
    env = {"SOURCE_DATE_EPOCH": "1796400000"}
    cfg = str(ENTERPRISE / "qbom.yaml")

    out_json = tmp_path / "qbom.json"
    r_json = runner.invoke(
        cli,
        ["run", str(ENTERPRISE), "--config", cfg, "--output", str(out_json), "--quiet"],
        env=env,
    )
    assert r_json.exit_code == ExitCode.GATE_FAILED
    assert out_json.read_bytes() == (EXAMPLES / "example.qbom.json").read_bytes()

    out_md = tmp_path / "report.md"
    r_md = runner.invoke(
        cli,
        [
            "run",
            str(ENTERPRISE),
            "--config",
            cfg,
            "--format",
            "markdown",
            "--output",
            str(out_md),
            "--quiet",
        ],
        env=env,
    )
    assert r_md.exit_code == ExitCode.GATE_FAILED
    assert out_md.read_bytes() == (EXAMPLES / "example-report.md").read_bytes()


def test_golden_generated_configs_are_byte_identical(tmp_path: Path) -> None:
    runner = CliRunner()
    out_dir = tmp_path / "gen"
    res = runner.invoke(
        cli,
        [
            "generate",
            "--policy",
            str(REPO_ROOT / "docs" / "qbom-policy.example.yaml"),
            "--output",
            str(out_dir),
            "--quiet",
        ],
    )
    assert res.exit_code == ExitCode.PASS, res.stderr

    golden_dir = EXAMPLES / "generated"
    golden_files = sorted(p.name for p in golden_dir.iterdir() if p.is_file())
    actual_files = sorted(p.name for p in out_dir.iterdir() if p.is_file())
    assert actual_files == golden_files
    for name in golden_files:
        assert (out_dir / name).read_bytes() == (golden_dir / name).read_bytes()
