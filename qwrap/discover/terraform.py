"""Cloud-agnostic Terraform scanner (raw .tf HCL2 and `terraform show -json` plans).

All cloud resource types, TLS policies and origin-leg semantics come from Catalogs.
"""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import hcl2

from qwrap.core.catalogs import Catalogs, ProviderPack, ProviderResourceSpec
from qwrap.core.redact import redact
from qwrap.core.safeio import read_text
from qwrap.discover.models import CryptoFunction, DiscoveredFact, Evidence, ScannerInfo


def scanner_info() -> ScannerInfo:
    version = getattr(hcl2, "__version__", "8.x")
    return ScannerInfo(
        name="terraform",
        version=str(version),
        capabilities=("hcl2", "plan_json", "provider_catalog_driven"),
    )


def _get_nested(mapping: dict[str, Any], dotted: str) -> Any:
    cur: Any = mapping
    for part in dotted.split("."):
        if isinstance(cur, list) and cur:
            cur = cur[0]
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    if isinstance(cur, list) and len(cur) == 1 and not isinstance(cur[0], (dict, list)):
        return cur[0]
    return cur


def _unquote(obj: Any) -> Any:
    """python-hcl2 8.x retains surrounding quotes on HCL string tokens; strip them cleanly."""
    if isinstance(obj, str) and len(obj) >= 2 and obj[0] == '"' and obj[-1] == '"':
        return obj[1:-1]
    if isinstance(obj, dict):
        return {_unquote(k): _unquote(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_unquote(item) for item in obj]
    return obj


def _iter_hcl_resources(parsed: dict[str, Any]) -> Iterator[tuple[str, str, dict[str, Any]]]:
    cleaned = _unquote(parsed)
    for block in cleaned.get("resource") or []:
        if not isinstance(block, dict):
            continue
        for rtype, instances in sorted(block.items()):
            if not isinstance(instances, dict):
                continue
            for rname, attrs in sorted(instances.items()):
                if isinstance(attrs, dict):
                    yield rtype, rname, attrs


def _iter_plan_module(module: dict[str, Any]) -> Iterator[tuple[str, str, dict[str, Any]]]:
    for res in module.get("resources") or []:
        if not isinstance(res, dict):
            continue
        rtype = res.get("type")
        rname = res.get("address") or res.get("name")
        vals = res.get("values")
        if isinstance(rtype, str) and isinstance(rname, str) and isinstance(vals, dict):
            yield rtype, rname, vals
    for child in module.get("child_modules") or []:
        if isinstance(child, dict):
            yield from _iter_plan_module(child)


def _emit_resource_facts(
    rel: str,
    pack: ProviderPack,
    spec: ProviderResourceSpec,
    rname: str,
    attrs: dict[str, Any],
) -> list[DiscoveredFact]:
    if spec.protocol_attr and spec.tls_protocols:
        proto_val = _get_nested(attrs, spec.protocol_attr)
        if proto_val is not None and str(proto_val).upper() not in {
            p.upper() for p in spec.tls_protocols
        }:
            return []

    raw_policy = _get_nested(attrs, spec.tls_policy_attr)
    policy_name = str(raw_policy) if raw_policy else spec.default_policy
    omitted = raw_policy is None
    pol = pack.tls_policies.get(policy_name)

    facts: list[DiscoveredFact] = []
    if pol is not None:
        kex_algos = pol.key_exchange
        max_proto = pol.max_protocol
        min_proto = pol.min_protocol
    else:
        kex_algos = ("ECDHE",)
        max_proto = "tls1.2"
        min_proto = "tls1.2"

    raw_ev = redact(
        f"{spec.type}.{rname} {spec.tls_policy_attr}={policy_name}"
        + (" (provider default)" if omitted else "")
    )
    extra_attrs: dict[str, Any] = {
        "policy_omitted": omitted,
        "tls_policy_attr": spec.tls_policy_attr,
        "pqc_supported": pol.pqc_supported if pol else False,
        "cnsa2_compliant": pol.cnsa2_compliant if pol else False,
    }
    for algo in kex_algos:
        facts.append(
            DiscoveredFact(
                locator=f"{rel}#{spec.type}.{rname}.kex[{algo}]",
                file=rel,
                line=1,
                function=CryptoFunction.KEY_EXCHANGE,
                algorithm=algo,
                protocol=max_proto,
                scanner="terraform",
                category=spec.category,
                exposure_hint=spec.exposure_default,
                exposure_provenance=f"asset_fact:{pack.provider}:{spec.type}",
                provider=pack.provider,
                resource_type=spec.type,
                policy_name=policy_name,
                wrap_via=spec.wrap_via,
                evidence=Evidence(scanner="terraform", raw=raw_ev, file=rel, line=1),
                attributes=extra_attrs,
            )
        )

    if min_proto != "tls1.3":
        facts.append(
            DiscoveredFact(
                locator=f"{rel}#{spec.type}.{rname}.min_protocol[{min_proto}]",
                file=rel,
                line=1,
                function=CryptoFunction.PROTOCOL,
                algorithm=min_proto.upper().replace("TLS", "TLS-"),
                protocol=min_proto,
                scanner="terraform",
                category=spec.category,
                exposure_hint=spec.exposure_default,
                exposure_provenance=f"asset_fact:{pack.provider}:{spec.type}",
                provider=pack.provider,
                resource_type=spec.type,
                policy_name=policy_name,
                wrap_via=spec.wrap_via,
                evidence=Evidence(scanner="terraform", raw=raw_ev, file=rel, line=1),
                attributes=extra_attrs,
            )
        )

    # Emit edge -> origin leg as its own separate asset so managed-edge PQ never hides classical WAN
    if spec.origin_leg is not None:
        origins = attrs.get(spec.origin_leg.block)
        origin_list = origins if isinstance(origins, list) else ([origins] if origins else [])
        for idx, origin in enumerate(origin_list):
            if not isinstance(origin, dict):
                continue
            orig_pol = pack.tls_policies.get(spec.origin_leg.default_policy)
            orig_algos = orig_pol.key_exchange if orig_pol else ("X25519",)
            orig_proto = orig_pol.max_protocol if orig_pol else "tls1.2"
            oid = str(origin.get("origin_id") or origin.get("domain_name") or idx)
            for algo in orig_algos:
                facts.append(
                    DiscoveredFact(
                        locator=f"{rel}#{spec.type}.{rname}.origin[{oid}].kex[{algo}]",
                        file=rel,
                        line=1,
                        function=CryptoFunction.KEY_EXCHANGE,
                        algorithm=algo,
                        protocol=orig_proto,
                        scanner="terraform",
                        category=spec.category,
                        exposure_hint=spec.origin_leg.exposure_default,
                        exposure_provenance=f"asset_fact:{pack.provider}:{spec.type}.origin_leg",
                        provider=pack.provider,
                        resource_type=f"{spec.type}.origin",
                        policy_name=spec.origin_leg.default_policy,
                        wrap_via=spec.origin_leg.wrap_via,
                        evidence=Evidence(
                            scanner="terraform",
                            raw=redact(f"{spec.type}.{rname} origin[{oid}] edge->origin leg"),
                            file=rel,
                            line=1,
                        ),
                        attributes={"leg": "edge_to_origin", "origin_id": oid},
                    )
                )
    return facts


def scan_file(path: Path, rel: str, max_bytes: int, catalogs: Catalogs) -> list[DiscoveredFact]:
    suffix = path.suffix.lower()
    if suffix not in {".tf", ".json"}:
        return []
    text = read_text(path, max_bytes)
    resources: list[tuple[str, str, dict[str, Any]]] = []

    if suffix == ".tf":
        try:
            parsed = hcl2.loads(text)
        except Exception:
            return []
        if isinstance(parsed, dict):
            resources = list(_iter_hcl_resources(parsed))
    else:
        if '"planned_values"' not in text:
            return []
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            return []
        root = (doc.get("planned_values") or {}).get("root_module")
        if isinstance(root, dict):
            resources = list(_iter_plan_module(root))

    facts: list[DiscoveredFact] = []
    for rtype, rname, attrs in resources:
        match = catalogs.resource_spec(rtype)
        if match is None:
            continue
        pack, spec = match
        facts.extend(_emit_resource_facts(rel, pack, spec, rname, attrs))
    return facts
