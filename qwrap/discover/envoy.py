"""Envoy configuration scanner (DownstreamTlsContext / UpstreamTlsContext)."""

from pathlib import Path
from typing import Any

from ruamel.yaml.error import YAMLError

from qwrap.core.redact import redact
from qwrap.core.safeio import load_yaml, read_text
from qwrap.discover.models import CryptoFunction, DiscoveredFact, Evidence, ScannerInfo

_PROTO_MAP = {
    "TLSv1_0": ("TLS-1.0", "tls1.0"),
    "TLSv1_1": ("TLS-1.1", "tls1.1"),
    "TLSv1_2": ("TLS-1.2", "tls1.2"),
    "TLSv1_3": ("TLS-1.3", "tls1.3"),
}


def scanner_info() -> ScannerInfo:
    return ScannerInfo(name="envoy", version="1.0.0", capabilities=("tls_context_yaml",))


def _walk_tls_contexts(node: Any, path: str, out: list[tuple[str, dict[str, Any]]]) -> None:
    if isinstance(node, dict):
        if "common_tls_context" in node and isinstance(node["common_tls_context"], dict):
            out.append((path, node))
        for key in sorted(node):
            _walk_tls_contexts(node[key], f"{path}.{key}" if path else str(key), out)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            name = (
                item.get("name")
                if isinstance(item, dict) and isinstance(item.get("name"), str)
                else str(idx)
            )
            _walk_tls_contexts(item, f"{path}[{name}]", out)


def _has_xfcc(doc: Any) -> bool:
    if isinstance(doc, dict):
        if "forward_client_cert_details" in doc:
            return True
        return any(_has_xfcc(v) for v in doc.values())
    if isinstance(doc, list):
        return any(_has_xfcc(v) for v in doc)
    return False


def scan_file(path: Path, rel: str, max_bytes: int) -> list[DiscoveredFact]:
    if path.suffix.lower() not in {".yaml", ".yml"}:
        return []
    text = read_text(path, max_bytes)
    if "static_resources" not in text and "common_tls_context" not in text:
        return []
    try:
        doc = load_yaml(text)
    except YAMLError:
        return []
    if not isinstance(doc, dict):
        return []

    contexts: list[tuple[str, dict[str, Any]]] = []
    _walk_tls_contexts(doc, "", contexts)
    if not contexts:
        return []

    xfcc = _has_xfcc(doc)
    facts: list[DiscoveredFact] = []
    for ctx_path, ctx in contexts:
        tls_params = ctx["common_tls_context"].get("tls_params") or {}
        min_v = tls_params.get("tls_minimum_protocol_version", "TLSv1_2")
        max_v = tls_params.get("tls_maximum_protocol_version", "TLSv1_3")
        proto_algo, proto_norm = _PROTO_MAP.get(min_v, ("TLS-1.2", "tls1.2"))
        max_norm = _PROTO_MAP.get(max_v, ("TLS-1.3", "tls1.3"))[1]
        curves: list[str] = list(tls_params.get("ecdh_curves") or ["X25519", "P-256"])
        identity = (
            "propagated"
            if xfcc
            else ("preserved" if ctx.get("require_client_certificate") else "unknown")
        )

        facts.append(
            DiscoveredFact(
                locator=f"{rel}#{ctx_path}.tls_minimum_protocol_version",
                file=rel,
                line=1,
                function=CryptoFunction.PROTOCOL,
                algorithm=proto_algo,
                protocol=proto_norm,
                scanner="envoy",
                identity_continuity=identity,
                wrap_via="self_hosted_gateway",
                evidence=Evidence(
                    scanner="envoy",
                    raw=redact(f"tls_minimum_protocol_version: {min_v}"),
                    file=rel,
                    line=1,
                ),
            )
        )
        for curve in curves:
            facts.append(
                DiscoveredFact(
                    locator=f"{rel}#{ctx_path}.ecdh_curves[{curve}]",
                    file=rel,
                    line=1,
                    function=CryptoFunction.KEY_EXCHANGE,
                    algorithm=str(curve),
                    protocol=max_norm,
                    scanner="envoy",
                    identity_continuity=identity,
                    wrap_via="self_hosted_gateway",
                    evidence=Evidence(
                        scanner="envoy",
                        raw=redact(f"ecdh_curves: {curves}"),
                        file=rel,
                        line=1,
                    ),
                )
            )
    return facts
