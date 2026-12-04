"""JUnit XML emitter for generic CI test reporting (Jenkins, GitLab, CircleCI, etc.)."""

import xml.etree.ElementTree as ET

from qwrap.enrich.models import QbomDocument
from qwrap.track.gate import GateVerdict


def render_junit(doc: QbomDocument, verdict: GateVerdict | None = None) -> str:
    failing = set(verdict.failing_fingerprints) if verdict else set()
    expired = set(verdict.expired_sunsets) if verdict else set()

    suites = ET.Element("testsuites")
    suite = ET.SubElement(
        suites,
        "testsuite",
        {
            "name": "qwrap",
            "tests": str(len(doc.assets)),
            "failures": str(len(failing | expired)),
        },
    )
    for asset in doc.assets:
        tc = ET.SubElement(
            suite,
            "testcase",
            {
                "classname": f"qwrap.{asset.protocol}.{asset.function.value}",
                "name": f"{asset.locator} ({asset.algorithm})",
            },
        )
        if asset.fingerprint in failing or asset.fingerprint in expired:
            action = asset.recommendation.action.value if asset.recommendation else "unclassified"
            rule_id = asset.recommendation.ruleId if asset.recommendation else "QBOM-UNCLASSIFIED"
            reason = "sunset expired" if asset.fingerprint in expired else "gate threshold exceeded"
            fail = ET.SubElement(
                tc,
                "failure",
                {"type": rule_id, "message": f"{reason}: action={action}"},
            )
            fail.text = (
                f"locator={asset.locator} algorithm={asset.algorithm} "
                f"quantumStatus={asset.quantumStatus.value} exposure={asset.exposure.value} "
                f"priority={asset.priority.value if asset.priority else 'none'}"
            )
    ET.indent(suites, space="  ")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(suites, encoding="unicode") + "\n"
    )
