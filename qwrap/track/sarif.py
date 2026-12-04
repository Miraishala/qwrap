"""SARIF 2.1.0 emitter for GitHub, GitLab and CI code-scanning platforms."""

from typing import Any

from qwrap import __version__
from qwrap.core.jsonio import dumps
from qwrap.enrich.models import Action, Priority, QbomAsset, QbomDocument
from qwrap.recommend.models import RuleSet

_SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
_LEVEL_MAP: dict[Priority | None, str] = {
    Priority.CRITICAL: "error",
    Priority.HIGH: "error",
    Priority.MEDIUM: "warning",
    Priority.LOW: "note",
    Priority.INFO: "note",
    None: "warning",
}


def _location(asset: QbomAsset, config_uri: str) -> dict[str, Any]:
    if asset.file:
        return {
            "physicalLocation": {
                "artifactLocation": {"uri": asset.file},
                "region": {"startLine": asset.line or 1},
            },
            "logicalLocations": [{"fullyQualifiedName": asset.locator, "kind": "resource"}],
        }
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": config_uri},
            "region": {"startLine": 1},
        },
        "logicalLocations": [{"fullyQualifiedName": asset.locator, "kind": "endpoint"}],
    }


def render_sarif(
    doc: QbomDocument,
    ruleset: RuleSet | None = None,
    config_uri: str = "qwrap.yaml",
) -> str:
    driver_rules: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    if ruleset:
        for rule in ruleset.rules:
            seen_rules.add(rule.id)
            driver_rules.append(
                {
                    "id": rule.id,
                    "shortDescription": {"text": rule.title},
                    "fullDescription": {"text": rule.rationale},
                    "properties": {"sources": list(rule.sources), "action": rule.action.value},
                }
            )
    driver_rules.append(
        {
            "id": "QBOM-UNCLASSIFIED",
            "shortDescription": {"text": "Asset matched no rule and requires human review"},
        }
    )

    results: list[dict[str, Any]] = []
    for asset in doc.assets:
        if asset.recommendation and asset.recommendation.action is Action.NONE:
            continue
        rule_id = asset.recommendation.ruleId if asset.recommendation else "QBOM-UNCLASSIFIED"
        if rule_id not in seen_rules and rule_id != "QBOM-UNCLASSIFIED":
            seen_rules.add(rule_id)
            driver_rules.append({"id": rule_id, "shortDescription": {"text": rule_id}})
        action = asset.recommendation.action.value if asset.recommendation else "unclassified"
        msg = (
            f"{asset.function.value} uses {asset.algorithm} ({asset.quantumStatus.value}) "
            f"on {asset.protocol} [exposure={asset.exposure.value}]: recommended action={action}"
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": _LEVEL_MAP[asset.priority],
                "message": {"text": msg},
                "locations": [_location(asset, config_uri)],
                "partialFingerprints": {"qwrap/v1": asset.fingerprint},
            }
        )

    sarif: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "qwrap",
                        "version": __version__,
                        "informationUri": "https://github.com/Miraishala/qwrap",
                        "rules": driver_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return dumps(sarif)
