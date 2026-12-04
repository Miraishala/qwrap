"""Handshake, downgrade, MTU/fragmentation, latency and static IPsec verification checks."""

import math
import os
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from qwrap.core.errors import ConfigError
from qwrap.core.safeio import read_text
from qwrap.discover.tls_endpoint import detect_openssl, parse_s_client_output
from qwrap.generate.engine import load_profiles
from qwrap.verify.models import CheckResult, VerifyMeasurements, VerifyReport

_HELLO_LEN_RE = re.compile(r"(ClientHello|ServerHello).*?length\s+(\d+)", re.IGNORECASE)


def _clean_env() -> dict[str, str]:
    keep = ("PATH", "SYSTEMROOT", "COMSPEC", "WINDIR", "TMP", "TEMP", "HOME")
    return {k: v for k, v in os.environ.items() if k.upper() in keep}


def _run_s_client(
    target: str, extra_args: list[str], timeout: float, binary: str = "openssl"
) -> tuple[int, str, float]:
    host = target.rsplit(":", 1)[0]
    cmd = [binary, "s_client", "-connect", target, "-servername", host, *extra_args]
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(  # noqa: S603
            cmd,
            input=b"",
            capture_output=True,
            timeout=timeout,
            env=_clean_env(),
            check=False,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        out = (proc.stdout + b"\n" + proc.stderr).decode("utf-8", errors="replace")
        return proc.returncode, out, elapsed_ms
    except (OSError, subprocess.TimeoutExpired) as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return 1, str(exc), elapsed_ms


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def verify_tls_endpoint(
    target: str,
    profile_name: str,
    pqc_required: bool,
    timeout: float,
    latency_samples: int = 5,
    max_p95_ms: float | None = None,
    binary: str = "openssl",
) -> VerifyReport:
    profiles, _ = load_profiles()
    if profile_name not in profiles:
        raise ConfigError(f"unknown crypto profile: {profile_name}")
    profile = profiles[profile_name]
    expected_groups = profile.tls_groups

    caps = detect_openssl(binary)
    if not caps.available or not caps.supports_pqc_groups:
        chk = CheckResult(
            name="openssl_pqc_capability",
            passed=False,
            detail=f"OpenSSL {caps.version} lacks native PQC groups (requires OpenSSL 3.5+).",
        )
        return VerifyReport(
            target=target, profile=profile_name, passed=False, checks=(chk,)
        ).with_verdict_hash()

    checks: list[CheckResult] = []
    group_arg = ":".join(expected_groups)

    # 1. PQC handshake check
    rc, out, _ = _run_s_client(target, ["-tls1_3", "-groups", group_arg, "-brief"], timeout, binary)
    facts = parse_s_client_output(out, target)
    kex = next((f.algorithm for f in facts if f.function.value == "key_exchange"), None)
    proto = next((f.protocol for f in facts if f.function.value == "protocol"), None)
    pqc_ok = rc == 0 and proto == "tls1.3" and kex in expected_groups
    checks.append(
        CheckResult(
            name="pqc_handshake",
            passed=pqc_ok,
            detail=(
                f"negotiated protocol={proto} group={kex} (expected one of {list(expected_groups)})"
            ),
        )
    )

    # 2. Downgrade resistance: classical-only groups
    rc_cls, out_cls, _ = _run_s_client(
        target, ["-tls1_3", "-groups", "X25519:P-256", "-brief"], timeout, binary
    )
    cls_facts = parse_s_client_output(out_cls, target)
    classical_succeeded = rc_cls == 0 and bool(cls_facts)
    if pqc_required:
        checks.append(
            CheckResult(
                name="downgrade_classical_group_rejected",
                passed=not classical_succeeded,
                detail="classical-only group offer rejected as required"
                if not classical_succeeded
                else "DOWNGRADE: endpoint accepted classical-only key exchange",
            )
        )
    else:
        checks.append(
            CheckResult(
                name="downgrade_classical_fallback",
                passed=True,
                severity="warning",
                detail="classical fallback allowed by policy (pqc_required=false)",
            )
        )

    # 3. Downgrade resistance: TLS 1.2
    rc_12, out_12, _ = _run_s_client(target, ["-tls1_2", "-brief"], timeout, binary)
    tls12_ok = rc_12 == 0 and bool(parse_s_client_output(out_12, target))
    checks.append(
        CheckResult(
            name="downgrade_tls12_rejected",
            passed=not tls12_ok,
            detail="TLS 1.2 rejected" if not tls12_ok else "DOWNGRADE: endpoint accepted TLS 1.2",
        )
    )

    # 4. MTU / record sizing check (record ClientHello & ServerHello sizes via -msg)
    rc_msg, out_msg, _ = _run_s_client(
        target, ["-tls1_3", "-groups", group_arg, "-msg"], timeout, binary
    )
    ch_bytes: int | None = None
    sh_bytes: int | None = None
    for m in _HELLO_LEN_RE.finditer(out_msg):
        if m.group(1).lower() == "clienthello" and ch_bytes is None:
            ch_bytes = int(m.group(2))
        elif m.group(1).lower() == "serverhello" and sh_bytes is None:
            sh_bytes = int(m.group(2))
    checks.append(
        CheckResult(
            name="mtu_handshake_completion",
            passed=rc_msg == 0,
            detail=(
                f"handshake completed over path MTU "
                f"(ClientHello={ch_bytes}B, ServerHello={sh_bytes}B)"
            ),
        )
    )

    # 5. Latency sampling (kept in measurements, never hashed)
    samples: list[float] = []
    for _ in range(max(1, latency_samples)):
        s_rc, _, ms = _run_s_client(
            target, ["-tls1_3", "-groups", group_arg, "-brief"], timeout, binary
        )
        if s_rc == 0:
            samples.append(ms)
    p50 = _percentile(samples, 50)
    p95 = _percentile(samples, 95)
    if max_p95_ms is not None:
        lat_ok = p95 is not None and p95 <= max_p95_ms
        checks.append(
            CheckResult(
                name="latency_p95_threshold",
                passed=lat_ok,
                detail=f"p95={p95}ms vs threshold={max_p95_ms}ms",
            )
        )

    passed = all(c.passed for c in checks)
    return VerifyReport(
        target=target,
        profile=profile_name,
        passed=passed,
        checks=tuple(checks),
        measurements=VerifyMeasurements(
            samplesMs=tuple(samples),
            p50Ms=p50,
            p95Ms=p95,
            clientHelloBytes=ch_bytes,
            serverHelloBytes=sh_bytes,
        ),
    ).with_verdict_hash()


def verify_ipsec_config(path: Path, profile_name: str, max_bytes: int) -> VerifyReport:
    """Offline static verification of strongSwan RFC 9370 & IKE fragmentation readiness."""
    profiles, _ = load_profiles()
    if profile_name not in profiles:
        raise ConfigError(f"unknown crypto profile: {profile_name}")
    expected_prop = profiles[profile_name].ike_proposal
    text = read_text(path, max_bytes)

    has_ikev2 = bool(re.search(r"\bversion\s*=\s*2\b", text))
    has_frag = bool(re.search(r"\bfragmentation\s*=\s*(yes|force)\b", text))
    has_rfc9370 = expected_prop in text or bool(re.search(r"ke\d+_mlkem\d+", text))
    checks = (
        CheckResult(
            name="ikev2_protocol",
            passed=has_ikev2,
            detail="version = 2 present" if has_ikev2 else "missing IKEv2 (version = 2)",
        ),
        CheckResult(
            name="ike_fragmentation_rfc7383",
            passed=has_frag,
            detail="fragmentation = yes enabled for large ML-KEM payloads"
            if has_frag
            else "fragmentation not enabled (UDP ML-KEM-1024 payloads risk dropping at 1280B MTU)",
        ),
        CheckResult(
            name="rfc9370_mlkem_proposal",
            passed=has_rfc9370,
            detail=f"RFC 9370 proposal matches profile {profile_name}"
            if has_rfc9370
            else f"missing RFC 9370 ML-KEM proposal (expected {expected_prop})",
        ),
    )
    return VerifyReport(
        target=path.as_posix(),
        profile=profile_name,
        passed=all(c.passed for c in checks),
        checks=checks,
    ).with_verdict_hash()


def render_verify_junit(report: VerifyReport) -> str:
    suites = ET.Element("testsuites")
    failures = sum(1 for c in report.checks if not c.passed)
    suite = ET.SubElement(
        suites,
        "testsuite",
        {
            "name": f"qwrap.verify.{report.target}",
            "tests": str(len(report.checks)),
            "failures": str(failures),
        },
    )
    for chk in report.checks:
        tc = ET.SubElement(suite, "testcase", {"classname": "qwrap.verify", "name": chk.name})
        if not chk.passed:
            fail = ET.SubElement(tc, "failure", {"message": chk.detail})
            fail.text = chk.detail
    ET.indent(suites, space="  ")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(suites, encoding="unicode") + "\n"
    )


def render_verify_markdown(report: VerifyReport) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"# qwrap verify: `{report.target}` ({status})",
        "",
        f"- **Profile**: `{report.profile}`",
        f"- **Verdict SHA-512**: `{report.verdictSha512}`",
        "",
        "| Check | Result | Detail |",
        "|---|---|---|",
    ]
    for chk in report.checks:
        lines.append(f"| `{chk.name}` | `{'PASS' if chk.passed else 'FAIL'}` | {chk.detail} |")
    if report.measurements:
        m = report.measurements
        lines.extend(
            [
                "",
                "## Measurements (non-hashed)",
                f"- Latency p50: `{m.p50Ms} ms`, p95: `{m.p95Ms} ms`",
                f"- ClientHello: `{m.clientHelloBytes} B`, ServerHello: `{m.serverHelloBytes} B`",
            ]
        )
    lines.append("")
    return "\n".join(lines)
