"""Architectural invariants enforced on the qbom package."""

import re
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[1] / "qwrap"
_CLOUD_PROVIDERS = re.compile(
    r"\b(aws|azure|gcp|google_cloud|cloudfront|elbv2|frontdoor|cloudflare|akamai|oci|alicloud)\b",
    re.IGNORECASE,
)


def test_qbom_code_is_cloud_provider_agnostic() -> None:
    """Decision D0: cloud providers live in data packs, never in qbom/ Python code."""
    offenders: list[str] = []
    for py_file in sorted(PACKAGE_ROOT.rglob("*.py")):
        text = py_file.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if match := _CLOUD_PROVIDERS.search(line):
                rel = py_file.relative_to(PACKAGE_ROOT.parent).as_posix()
                offenders.append(f"{rel}:{lineno}: {match.group(0)}")
    assert offenders == []
