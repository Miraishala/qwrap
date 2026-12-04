"""qwrap command tree. Exit codes follow qwrap.core.exitcodes.ExitCode."""

import logging
from pathlib import Path

import click

from qwrap import __version__
from qwrap.cli import logsetup
from qwrap.cli.options import flags, global_options
from qwrap.cli.output import (
    OutputFormat,
    emit,
    read_json_input,
    render_mapping,
    render_table,
    resolve_format,
)
from qwrap.cli.runtime import Runtime, with_runtime
from qwrap.core.catalogs import load_catalogs
from qwrap.core.errors import ConfigError, QbomError
from qwrap.core.exitcodes import ExitCode, combine
from qwrap.core.jsonio import dumps
from qwrap.discover import certs, envoy, ipsec, kubernetes, nginx, terraform, tls_endpoint
from qwrap.discover.runner import run_discovery
from qwrap.enrich.engine import enrich_document
from qwrap.enrich.models import QbomDocument
from qwrap.generate.engine import generate_configs, load_policy
from qwrap.normalize.cbom import to_cbom
from qwrap.recommend.engine import recommend_document
from qwrap.recommend.loader import load_ruleset
from qwrap.recommend.models import RuleSet
from qwrap.recommend.report import render_markdown
from qwrap.score.mosca import ranked_assets, score_document
from qwrap.track.diff import diff_documents, render_diff_markdown
from qwrap.track.gate import GateVerdict, evaluate_gate
from qwrap.track.junit import render_junit
from qwrap.track.sarif import render_sarif
from qwrap.verify.checks import (
    render_verify_junit,
    render_verify_markdown,
    verify_ipsec_config,
    verify_tls_endpoint,
)

log = logging.getLogger(__name__)


class QbomGroup(click.Group):
    """Maps every failure to the documented exit codes; nothing may leak out as exit 1."""

    def invoke(self, ctx: click.Context) -> object:
        resolved = flags(ctx)
        logsetup.configure(quiet=resolved.quiet, color=logsetup.use_color(resolved.no_color))
        try:
            return super().invoke(ctx)
        except (click.ClickException, click.exceptions.Exit, click.Abort):
            raise
        except QbomError as exc:
            log.error("%s", exc)
            ctx.exit(exc.exit_code)
        except Exception:
            log.exception("internal error")
            ctx.exit(ExitCode.SCAN)


@click.group(cls=QbomGroup, context_settings={"help_option_names": ["-h", "--help"]})
@global_options
def cli() -> None:
    """qwrap: deterministic Quantum-Risk BOM and NSA CNSA 2.0 PQC encapsulation CLI."""


@cli.group()
def rules() -> None:
    """Validate and inspect the rule set."""


@cli.command()
@global_options
@with_runtime
def version(rt: Runtime) -> None:
    """Tool, rule-set and scanner versions."""
    catalogs = load_catalogs()
    ruleset = load_ruleset(rt.flags.rules, rt.config.limits.max_file_bytes)
    scanners = [
        certs.scanner_info(),
        nginx.scanner_info(),
        envoy.scanner_info(),
        kubernetes.scanner_info(),
        terraform.scanner_info(),
        ipsec.scanner_info(),
        tls_endpoint.scanner_info(),
    ]
    info = {
        "tool": {"name": "qwrap", "version": __version__},
        "ruleset": {"version": ruleset.version, "sha512": ruleset.sha512},
        "catalogs": {m.name: m.version for m in catalogs.meta},
        "scanners": {s.name: s.version for s in scanners},
    }
    fmt = resolve_format(
        rt.flags.format, OutputFormat.JSON, (OutputFormat.JSON, OutputFormat.TABLE)
    )
    emit(dumps(info) if fmt is OutputFormat.JSON else render_mapping(info), rt.flags.output)


def _render_qbom(
    doc: QbomDocument,
    fmt: OutputFormat,
    ruleset: RuleSet | None = None,
    verdict: GateVerdict | None = None,
    config_uri: str = "qwrap.yaml",
) -> str:
    if fmt is OutputFormat.JSON:
        return dumps(doc.model_dump(mode="json"))
    if fmt is OutputFormat.CBOM:
        return dumps(doc.cbom)
    if fmt is OutputFormat.MARKDOWN:
        return render_markdown(doc, ruleset)
    if fmt is OutputFormat.SARIF:
        return render_sarif(doc, ruleset, config_uri)
    if fmt is OutputFormat.JUNIT:
        return render_junit(doc, verdict)
    if fmt is OutputFormat.TABLE:
        rows = [
            (
                a.locator,
                a.function.value,
                a.algorithm,
                a.quantumStatus.value,
                a.exposure.value,
                a.priority.value if a.priority else "-",
                a.recommendation.action.value if a.recommendation else a.classification,
            )
            for a in ranked_assets(doc)
        ]
        return render_table(
            ("locator", "function", "algorithm", "quantum", "exposure", "priority", "action"),
            rows,
        )
    raise ConfigError(f"format {fmt} renderer not registered yet")


@cli.command()
@click.argument("targets", nargs=-1)
@global_options
@with_runtime
def scan(rt: Runtime, targets: tuple[str, ...]) -> None:
    """Discover crypto in repos, config dirs, host:port targets and cert files -> CBOM."""
    resolved_targets = targets or rt.config.targets
    if not resolved_targets:
        raise ConfigError("no scan targets provided (pass arguments or set targets in qwrap.yaml)")
    fmt = resolve_format(
        rt.flags.format,
        OutputFormat.CBOM,
        (OutputFormat.CBOM, OutputFormat.JSON, OutputFormat.TABLE),
    )
    catalogs = load_catalogs()
    result = run_discovery(resolved_targets, rt.config, catalogs, rt.flags.offline, rt.audit)
    cbom = to_cbom(result, catalogs, rt.now)
    if fmt in (OutputFormat.CBOM, OutputFormat.JSON):
        emit(dumps(cbom), rt.flags.output)
    else:
        rows = [
            (c["bom-ref"], c["name"], c["cryptoProperties"]["assetType"])
            for c in cbom["components"]
        ]
        emit(render_table(("bom-ref", "name", "assetType"), rows), rt.flags.output)
    if result.partial:
        for err in result.errors:
            log.warning("%s", err)
        click.get_current_context().exit(ExitCode.SCAN)


@cli.command()
@click.option(
    "--input",
    "input_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="CBOM or QBOM JSON file (defaults to stdin).",
)
@global_options
@with_runtime
def enrich(rt: Runtime, input_path: Path | None) -> None:
    """Add the quantum-risk (QBOM) layer to a CycloneDX CBOM."""
    fmt = resolve_format(
        rt.flags.format,
        OutputFormat.JSON,
        (OutputFormat.JSON, OutputFormat.CBOM, OutputFormat.TABLE),
    )
    raw = read_json_input(input_path, rt.config.limits.max_file_bytes)
    catalogs = load_catalogs()
    doc = enrich_document(raw, rt.config, catalogs, rt.now)
    emit(_render_qbom(doc, fmt), rt.flags.output)


@cli.command()
@click.option(
    "--input",
    "input_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="QBOM JSON file (defaults to stdin).",
)
@global_options
@with_runtime
def score(rt: Runtime, input_path: Path | None) -> None:
    """Score assets with Mosca's inequality and rank priorities."""
    fmt = resolve_format(
        rt.flags.format,
        OutputFormat.JSON,
        (OutputFormat.JSON, OutputFormat.CBOM, OutputFormat.TABLE),
    )
    raw = read_json_input(input_path, rt.config.limits.max_file_bytes)
    doc = QbomDocument.model_validate(raw)
    scored = score_document(doc, rt.config, rt.now.date())
    emit(_render_qbom(scored, fmt), rt.flags.output)


@cli.command()
@click.option(
    "--input",
    "input_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="QBOM JSON file (defaults to stdin).",
)
@global_options
@with_runtime
def recommend(rt: Runtime, input_path: Path | None) -> None:
    """Map assets to migration actions via the versioned rule set."""
    fmt = resolve_format(
        rt.flags.format,
        OutputFormat.JSON,
        tuple(OutputFormat),
    )
    raw = read_json_input(input_path, rt.config.limits.max_file_bytes)
    doc = QbomDocument.model_validate(raw)
    ruleset = load_ruleset(rt.flags.rules, rt.config.limits.max_file_bytes)
    recommended = recommend_document(doc, ruleset, rt.audit)
    cfg_uri = rt.flags.config.as_posix() if rt.flags.config else "qwrap.yaml"
    emit(_render_qbom(recommended, fmt, ruleset, config_uri=cfg_uri), rt.flags.output)


@cli.command()
@click.option(
    "--input",
    "input_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="QBOM JSON file (defaults to stdin).",
)
@global_options
@with_runtime
def gate(rt: Runtime, input_path: Path | None) -> None:
    """CI policy gate: pass/fail on thresholds, baseline delta, unclassified cap or sunsets."""
    fmt = resolve_format(rt.flags.format, OutputFormat.JSON, tuple(OutputFormat))
    doc = QbomDocument.model_validate(read_json_input(input_path, rt.config.limits.max_file_bytes))
    baseline = (
        QbomDocument.model_validate(
            read_json_input(rt.flags.baseline, rt.config.limits.max_file_bytes)
        )
        if rt.flags.baseline
        else None
    )
    ruleset = load_ruleset(rt.flags.rules, rt.config.limits.max_file_bytes)
    verdict = evaluate_gate(doc, rt.config, rt.now.date(), baseline)
    cfg_uri = rt.flags.config.as_posix() if rt.flags.config else "qwrap.yaml"
    emit(_render_qbom(doc, fmt, ruleset, verdict, config_uri=cfg_uri), rt.flags.output)
    if not verdict.passed:
        for reason in verdict.reasons:
            log.error("gate failed: %s", reason)
        click.get_current_context().exit(ExitCode.GATE_FAILED)


@cli.command()
@click.argument("targets", nargs=-1)
@global_options
@with_runtime
def run(rt: Runtime, targets: tuple[str, ...]) -> None:
    """scan -> enrich -> score -> recommend -> gate in one step (default CI entrypoint)."""
    resolved_targets = targets or rt.config.targets
    if not resolved_targets:
        raise ConfigError("no scan targets provided (pass arguments or set targets in qwrap.yaml)")
    fmt = resolve_format(rt.flags.format, OutputFormat.JSON, tuple(OutputFormat))
    catalogs = load_catalogs()
    ruleset = load_ruleset(rt.flags.rules, rt.config.limits.max_file_bytes)
    baseline = (
        QbomDocument.model_validate(
            read_json_input(rt.flags.baseline, rt.config.limits.max_file_bytes)
        )
        if rt.flags.baseline
        else None
    )

    scan_res = run_discovery(resolved_targets, rt.config, catalogs, rt.flags.offline, rt.audit)
    cbom = to_cbom(scan_res, catalogs, rt.now)
    doc = enrich_document(cbom, rt.config, catalogs, rt.now)
    doc = score_document(doc, rt.config, rt.now.date())
    doc = recommend_document(doc, ruleset, rt.audit)
    verdict = evaluate_gate(doc, rt.config, rt.now.date(), baseline)

    cfg_uri = rt.flags.config.as_posix() if rt.flags.config else "qwrap.yaml"
    emit(_render_qbom(doc, fmt, ruleset, verdict, config_uri=cfg_uri), rt.flags.output)

    codes: list[ExitCode] = []
    if scan_res.partial:
        for err in scan_res.errors:
            log.warning("%s", err)
        codes.append(ExitCode.SCAN)
    if not verdict.passed:
        for reason in verdict.reasons:
            log.error("gate failed: %s", reason)
        codes.append(ExitCode.GATE_FAILED)
    final_code = combine(*codes)
    if final_code is not ExitCode.PASS:
        click.get_current_context().exit(final_code)


@cli.command()
@click.option(
    "--policy",
    "policy_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    required=True,
    help="Path to qwrap-policy.yaml (or qbom-policy.yaml).",
)
@global_options
@with_runtime
def generate(rt: Runtime, policy_path: Path) -> None:
    """Render templated PQC gateway, IPsec, K8s and Terraform diffs (never applies directly)."""
    fmt = resolve_format(
        rt.flags.format, OutputFormat.JSON, (OutputFormat.JSON, OutputFormat.MARKDOWN)
    )
    out_dir = rt.flags.output or Path("qwrap-generated")
    catalogs = load_catalogs()
    policy = load_policy(policy_path, rt.config.limits.max_file_bytes)
    artifacts = generate_configs(
        policy, policy_path, out_dir, catalogs, rt.audit, rt.config.limits.max_file_bytes
    )
    if fmt is OutputFormat.MARKDOWN:
        emit((out_dir / "CHANGE.md").read_text(encoding="utf-8"), None)
    else:
        manifest = {
            "outputDir": out_dir.as_posix(),
            "applied": False,
            "artifacts": [a.model_dump() for a in artifacts],
        }
        emit(dumps(manifest), None)


@rules.command("validate")
@global_options
@with_runtime
def rules_validate(rt: Runtime) -> None:
    """Validate the versioned rule set against the rule DSL schema."""
    ruleset = load_ruleset(rt.flags.rules, rt.config.limits.max_file_bytes)
    fmt = resolve_format(
        rt.flags.format, OutputFormat.JSON, (OutputFormat.JSON, OutputFormat.TABLE)
    )
    summary = {
        "valid": True,
        "version": ruleset.version,
        "sha512": ruleset.sha512,
        "rules": len(ruleset.rules),
        "sources": len(ruleset.sources),
    }
    emit(dumps(summary) if fmt is OutputFormat.JSON else render_mapping(summary), rt.flags.output)


@rules.command("list")
@global_options
@with_runtime
def rules_list(rt: Runtime) -> None:
    """Inspect all rules in deterministic precedence order."""
    ruleset = load_ruleset(rt.flags.rules, rt.config.limits.max_file_bytes)
    fmt = resolve_format(
        rt.flags.format, OutputFormat.JSON, (OutputFormat.JSON, OutputFormat.TABLE)
    )
    if fmt is OutputFormat.JSON:
        payload = {
            "version": ruleset.version,
            "sha512": ruleset.sha512,
            "rules": [
                {
                    "id": r.id,
                    "title": r.title,
                    "action": r.action.value,
                    "priority": r.priority,
                    "sources": list(r.sources),
                }
                for r in ruleset.rules
            ],
        }
        emit(dumps(payload), rt.flags.output)
    else:
        rows = [
            (r.id, str(r.priority), r.action.value, ", ".join(r.sources), r.title)
            for r in ruleset.rules
        ]
        emit(render_table(("id", "priority", "action", "sources", "title"), rows), rt.flags.output)


@cli.command()
@click.argument("target", required=False)
@click.option(
    "--profile", default="cnsa2-hybrid", show_default=True, help="Expected crypto profile."
)
@click.option(
    "--pqc-required/--allow-classical-fallback",
    default=True,
    show_default=True,
    help="Fail downgrade check if classical-only handshakes succeed.",
)
@click.option("--samples", default=5, show_default=True, type=int, help="Latency sample count.")
@click.option("--max-p95-ms", default=None, type=float, help="Optional p95 latency ceiling in ms.")
@click.option(
    "--ipsec-config",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Static offline verification of a strongSwan swanctl.conf.",
)
@global_options
@with_runtime
def verify(
    rt: Runtime,
    target: str | None,
    profile: str,
    pqc_required: bool,
    samples: int,
    max_p95_ms: float | None,
    ipsec_config: Path | None,
) -> None:
    """Verify PQC handshake, downgrade resistance, MTU/fragmentation and latency."""
    fmt = resolve_format(
        rt.flags.format,
        OutputFormat.JSON,
        (OutputFormat.JSON, OutputFormat.JUNIT, OutputFormat.MARKDOWN, OutputFormat.TABLE),
    )
    if ipsec_config is not None:
        report = verify_ipsec_config(ipsec_config, profile, rt.config.limits.max_file_bytes)
    elif target is not None:
        if rt.flags.offline:
            raise ConfigError(
                "cannot verify live TLS endpoint under --offline (use --ipsec-config)"
            )
        report = verify_tls_endpoint(
            target=target,
            profile_name=profile,
            pqc_required=pqc_required,
            timeout=float(rt.config.limits.timeout_seconds),
            latency_samples=samples,
            max_p95_ms=max_p95_ms,
        )
    else:
        raise ConfigError("provide a host:port target or --ipsec-config <path>")

    if fmt is OutputFormat.JSON:
        emit(dumps(report.model_dump(mode="json")), rt.flags.output)
    elif fmt is OutputFormat.JUNIT:
        emit(render_verify_junit(report), rt.flags.output)
    elif fmt is OutputFormat.MARKDOWN:
        emit(render_verify_markdown(report), rt.flags.output)
    else:
        rows = [(c.name, "PASS" if c.passed else "FAIL", c.detail) for c in report.checks]
        emit(render_table(("check", "result", "detail"), rows), rt.flags.output)

    if not report.passed:
        click.get_current_context().exit(ExitCode.VERIFY)


@cli.command("diff")
@click.argument("old_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("new_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@global_options
@with_runtime
def diff_cmd(rt: Runtime, old_path: Path, new_path: Path) -> None:
    """Compute QBOM drift between two runs."""
    fmt = resolve_format(
        rt.flags.format,
        OutputFormat.JSON,
        (OutputFormat.JSON, OutputFormat.MARKDOWN, OutputFormat.TABLE),
    )
    old_doc = QbomDocument.model_validate(
        read_json_input(old_path, rt.config.limits.max_file_bytes)
    )
    new_doc = QbomDocument.model_validate(
        read_json_input(new_path, rt.config.limits.max_file_bytes)
    )
    delta = diff_documents(old_doc, new_doc)
    if fmt is OutputFormat.JSON:
        emit(dumps(delta.model_dump(mode="json")), rt.flags.output)
    elif fmt is OutputFormat.MARKDOWN:
        emit(render_diff_markdown(delta), rt.flags.output)
    else:
        rows = [
            ("added", str(len(delta.added))),
            ("removed", str(len(delta.removed))),
            ("worsened", str(len(delta.worsened))),
            ("improved", str(len(delta.improved))),
            ("action_changed", str(len(delta.actionChanged))),
            ("drift_flags", ", ".join(delta.driftFlags) or "none"),
        ]
        emit(render_table(("metric", "value"), rows), rt.flags.output)


def main() -> None:
    cli.main(prog_name="qwrap")
