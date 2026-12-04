"""Convert ScanResult into a validated, deterministic CycloneDX 1.7 CBOM."""

import json
import uuid
from datetime import datetime
from typing import Any

import jsonschema

from qwrap import __version__
from qwrap.core.catalogs import Catalogs
from qwrap.core.jsonio import canonical_sha512
from qwrap.core.resources import resource_dir
from qwrap.discover.models import CryptoFunction, DiscoveredFact, ScanResult

_CBOM_NS = uuid.UUID("6b9a2e40-8b2f-5c9b-9c3c-4f27f6a77e10")


def _prop(name: str, value: str) -> dict[str, str]:
    return {"name": name, "value": value}


def _component_for_fact(fact: DiscoveredFact, catalogs: Catalogs) -> dict[str, Any]:
    info = catalogs.resolve_algorithm(fact.algorithm)
    canonical_algo = info.name if info else fact.algorithm
    bom_ref = f"crypto:{canonical_sha512([fact.locator, fact.function.value, canonical_algo])[:16]}"

    if fact.function is CryptoFunction.PROTOCOL:
        crypto_props: dict[str, Any] = {
            "assetType": "protocol",
            "protocolProperties": {
                "type": "tls" if fact.protocol.startswith("tls") else fact.protocol,
                "version": fact.protocol.replace("tls", ""),
            },
        }
    elif fact.function is CryptoFunction.AUTHENTICATION and fact.protocol == "x509":
        crypto_props = {
            "assetType": "certificate",
            "algorithmProperties": {
                "primitive": info.cyclonedx_primitive if info else "signature",
                "classicalSecurityLevel": info.classical_bits if info else None,
                "nistQuantumSecurityLevel": info.nist_category if info else None,
                "cryptoFunctions": ["sign", "verify"],
            },
        }
    else:
        fn_map = {
            CryptoFunction.KEY_EXCHANGE: ["keyderive", "encapsulate"],
            CryptoFunction.AUTHENTICATION: ["sign", "verify"],
            CryptoFunction.SYMMETRIC: ["encrypt", "decrypt"],
            CryptoFunction.HASH: ["digest"],
        }
        crypto_props = {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": info.cyclonedx_primitive if info else "other",
                "classicalSecurityLevel": info.classical_bits if info else None,
                "nistQuantumSecurityLevel": info.nist_category if info else None,
                "cryptoFunctions": fn_map.get(fact.function, ["other"]),
            },
        }

    props: list[dict[str, str]] = [
        _prop("qbom:locator", fact.locator),
        _prop("qbom:function", fact.function.value),
        _prop("qbom:algorithm", canonical_algo),
        _prop("qbom:protocol", fact.protocol),
        _prop("qbom:scanner", fact.scanner),
        _prop("qbom:category", fact.category),
        _prop("qbom:track", fact.track.value),
        _prop("qbom:identity_continuity", fact.identity_continuity),
        _prop("qbom:evidence_raw", fact.evidence.raw),
    ]
    if fact.file is not None:
        props.append(_prop("qbom:file", fact.file))
    if fact.line is not None:
        props.append(_prop("qbom:line", str(fact.line)))
    if fact.exposure_hint is not None:
        props.append(_prop("qbom:exposure_hint", fact.exposure_hint))
    if fact.exposure_provenance is not None:
        props.append(_prop("qbom:exposure_provenance", fact.exposure_provenance))
    if fact.provider is not None:
        props.append(_prop("qbom:provider", fact.provider))
    if fact.resource_type is not None:
        props.append(_prop("qbom:resource_type", fact.resource_type))
    if fact.policy_name is not None:
        props.append(_prop("qbom:policy_name", fact.policy_name))
    if fact.wrap_via is not None:
        props.append(_prop("qbom:wrap_via", fact.wrap_via))
    if fact.blockers:
        props.append(_prop("qbom:blockers_json", json.dumps(list(fact.blockers), sort_keys=True)))
    if fact.attributes:
        props.append(_prop("qbom:attributes_json", json.dumps(fact.attributes, sort_keys=True)))

    comp: dict[str, Any] = {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": canonical_algo,
        "cryptoProperties": crypto_props,
        "properties": props,
    }
    if fact.file is not None:
        comp["evidence"] = {"occurrences": [{"location": fact.file, "line": fact.line or 1}]}
    return comp


def validate_cbom(cbom: dict[str, Any]) -> None:
    schema_path = resource_dir("schemas") / "cyclonedx-1.7-cbom.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.validate(instance=cbom, schema=schema)


def to_cbom(scan: ScanResult, catalogs: Catalogs, run_at: datetime) -> dict[str, Any]:
    components = [_component_for_fact(f, catalogs) for f in scan.facts]
    components.sort(key=lambda c: c["bom-ref"])
    serial = f"urn:uuid:{uuid.uuid5(_CBOM_NS, canonical_sha512(components))}"

    tool_components = [{"type": "application", "name": "qwrap", "version": __version__}]
    for sc in scan.scanners:
        tool_components.append(
            {"type": "library", "name": f"scanner:{sc.name}", "version": sc.version}
        )

    cbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": run_at.isoformat(),
            "tools": {"components": tool_components},
            "properties": [
                _prop("qbom:partial", "true" if scan.partial else "false"),
                _prop("qbom:errors_json", json.dumps(list(scan.errors))),
                _prop(
                    "qbom:scanners_json",
                    json.dumps([s.model_dump() for s in scan.scanners], sort_keys=True),
                ),
            ],
        },
        "components": components,
    }
    validate_cbom(cbom)
    return cbom
