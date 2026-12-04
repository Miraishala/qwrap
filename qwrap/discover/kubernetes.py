"""Kubernetes manifest scanner (Ingress, Gateway API, TLS-terminating container images)."""

from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from qwrap.core.redact import redact
from qwrap.core.safeio import read_text
from qwrap.discover.models import CryptoFunction, DiscoveredFact, Evidence, ScannerInfo

_TLS_IMAGE_PREFIXES = ("nginx", "envoyproxy/envoy", "haproxy")


def scanner_info() -> ScannerInfo:
    return ScannerInfo(
        name="kubernetes",
        version="1.0.0",
        capabilities=("ingress", "gateway_api", "tls_workload_images"),
    )


def _load_docs(text: str) -> list[dict[str, Any]]:
    try:
        raw_docs = list(YAML(typ="safe", pure=True).load_all(text))
    except YAMLError:
        return []
    return [d for d in raw_docs if isinstance(d, dict) and "apiVersion" in d and "kind" in d]


def _scan_ingress(doc: dict[str, Any], rel: str) -> list[DiscoveredFact]:
    meta = doc.get("metadata") or {}
    name = str(meta.get("name", "unnamed"))
    ns = str(meta.get("namespace", "default"))
    annotations: dict[str, Any] = meta.get("annotations") or {}
    spec = doc.get("spec") or {}
    if not spec.get("tls"):
        return []

    protos_raw = str(
        annotations.get("nginx.ingress.kubernetes.io/ssl-protocols", "TLSv1.2 TLSv1.3")
    )
    curves_raw = str(annotations.get("nginx.ingress.kubernetes.io/ssl-ecdh-curve", "X25519:P-256"))
    facts: list[DiscoveredFact] = []
    for proto in protos_raw.split():
        facts.append(
            DiscoveredFact(
                locator=f"{rel}#Ingress/{ns}/{name}.ssl-protocols[{proto}]",
                file=rel,
                line=1,
                function=CryptoFunction.PROTOCOL,
                algorithm=proto,
                protocol=proto.lower().replace("tlsv", "tls"),
                scanner="kubernetes",
                exposure_hint="untrusted",
                exposure_provenance="asset_fact:k8s_ingress_tls",
                wrap_via="self_hosted_gateway",
                evidence=Evidence(
                    scanner="kubernetes",
                    raw=redact(f"Ingress {ns}/{name} ssl-protocols={protos_raw}"),
                    file=rel,
                    line=1,
                ),
            )
        )
    for grp in curves_raw.split(":"):
        if grp.strip():
            facts.append(
                DiscoveredFact(
                    locator=f"{rel}#Ingress/{ns}/{name}.ssl-ecdh-curve[{grp.strip()}]",
                    file=rel,
                    line=1,
                    function=CryptoFunction.KEY_EXCHANGE,
                    algorithm=grp.strip(),
                    protocol="tls1.3" if "1.3" in protos_raw else "tls1.2",
                    scanner="kubernetes",
                    exposure_hint="untrusted",
                    exposure_provenance="asset_fact:k8s_ingress_tls",
                    wrap_via="self_hosted_gateway",
                    evidence=Evidence(
                        scanner="kubernetes",
                        raw=redact(f"Ingress {ns}/{name} ssl-ecdh-curve={curves_raw}"),
                        file=rel,
                        line=1,
                    ),
                )
            )
    return facts


def _scan_gateway(doc: dict[str, Any], rel: str) -> list[DiscoveredFact]:
    meta = doc.get("metadata") or {}
    name = str(meta.get("name", "unnamed"))
    ns = str(meta.get("namespace", "default"))
    listeners = (doc.get("spec") or {}).get("listeners") or []
    facts: list[DiscoveredFact] = []
    for listener in listeners:
        if not isinstance(listener, dict):
            continue
        proto = str(listener.get("protocol", "")).upper()
        if proto not in ("HTTPS", "TLS"):
            continue
        lname = str(listener.get("name", "https"))
        tls_opts = (listener.get("tls") or {}).get("options") or {}
        groups = str(tls_opts.get("qbom.dev/key-exchange", "X25519")).split(":")
        for grp in groups:
            facts.append(
                DiscoveredFact(
                    locator=f"{rel}#Gateway/{ns}/{name}.listener[{lname}].kex[{grp}]",
                    file=rel,
                    line=1,
                    function=CryptoFunction.KEY_EXCHANGE,
                    algorithm=grp,
                    protocol="tls1.3",
                    scanner="kubernetes",
                    exposure_hint="untrusted",
                    exposure_provenance="asset_fact:k8s_gateway_listener",
                    wrap_via="self_hosted_gateway",
                    evidence=Evidence(
                        scanner="kubernetes",
                        raw=redact(f"Gateway {ns}/{name} listener={lname} groups={groups}"),
                        file=rel,
                        line=1,
                    ),
                )
            )
    return facts


def _scan_workload_images(doc: dict[str, Any], rel: str) -> list[DiscoveredFact]:
    """Decision D2: detect TLS-terminating component versions in K8s manifests."""
    meta = doc.get("metadata") or {}
    kind = str(doc["kind"])
    name = str(meta.get("name", "unnamed"))
    ns = str(meta.get("namespace", "default"))
    containers = (((doc.get("spec") or {}).get("template") or {}).get("spec") or {}).get(
        "containers"
    ) or []
    facts: list[DiscoveredFact] = []
    for c in containers:
        if not isinstance(c, dict):
            continue
        image = str(c.get("image", ""))
        repo = image.split("@", 1)[0].split(":", 1)[0].lower()
        if any(repo == p or repo.endswith("/" + p) for p in _TLS_IMAGE_PREFIXES):
            facts.append(
                DiscoveredFact(
                    locator=f"{rel}#{kind}/{ns}/{name}.container[{c.get('name', 'c')}].image",
                    file=rel,
                    line=1,
                    function=CryptoFunction.KEY_EXCHANGE,
                    algorithm="ECDHE",
                    protocol="tls1.2",
                    scanner="kubernetes",
                    wrap_via="self_hosted_gateway",
                    evidence=Evidence(
                        scanner="kubernetes",
                        raw=redact(f"{kind} {ns}/{name} image={image}"),
                        file=rel,
                        line=1,
                    ),
                    attributes={"component_image": image},
                )
            )
    return facts


def scan_file(path: Path, rel: str, max_bytes: int) -> list[DiscoveredFact]:
    if path.suffix.lower() not in {".yaml", ".yml"}:
        return []
    text = read_text(path, max_bytes)
    if "apiVersion:" not in text or "kind:" not in text:
        return []
    facts: list[DiscoveredFact] = []
    for doc in _load_docs(text):
        kind = doc.get("kind")
        if kind == "Ingress":
            facts.extend(_scan_ingress(doc, rel))
        elif kind == "Gateway":
            facts.extend(_scan_gateway(doc, rel))
        elif kind in ("Deployment", "StatefulSet", "DaemonSet"):
            facts.extend(_scan_workload_images(doc, rel))
    return facts
