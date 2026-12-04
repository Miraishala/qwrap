"""NGINX configuration scanner powered by crossplane (no regex guessing)."""

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import crossplane

from qwrap.core.redact import redact
from qwrap.core.safeio import read_text
from qwrap.discover.models import CryptoFunction, DiscoveredFact, Evidence, ScannerInfo

_DEFAULT_GROUPS = ("X25519", "P-256")
_NGINX_NAMES = re.compile(r"(nginx.*\.conf$|.*\.nginx\.conf$)")


def scanner_info() -> ScannerInfo:
    version = getattr(crossplane, "__version__", "0.5.8")
    return ScannerInfo(name="nginx", version=str(version), capabilities=("ssl_directives",))


def _matches_file(rel: str, text: str) -> bool:
    if _NGINX_NAMES.search(rel):
        return True
    return rel.endswith(".conf") and ("ssl_protocols" in text or "ssl_certificate" in text)


def _walk_servers(
    directives: list[dict[str, Any]], server_idx: list[int]
) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    for d in directives:
        name = d.get("directive")
        block = d.get("block") or []
        if name == "server":
            server_name = f"server[{server_idx[0]}]"
            for child in block:
                if child.get("directive") == "server_name" and child.get("args"):
                    server_name = f"server[{child['args'][0]}]"
                    break
            server_idx[0] += 1
            yield server_name, block
        elif block:
            yield from _walk_servers(block, server_idx)


def scan_file(path: Path, rel: str, max_bytes: int) -> list[DiscoveredFact]:
    if not rel.endswith(".conf"):
        return []
    text = read_text(path, max_bytes)
    if not _matches_file(rel, text):
        return []

    parsed = crossplane.parse(str(path), single=True, catch_errors=True)
    configs = parsed.get("config") or []
    if not configs or configs[0].get("status") != "ok":
        return []

    facts: list[DiscoveredFact] = []
    for srv_name, block in _walk_servers(configs[0].get("parsed", []), [0]):
        protocols: list[tuple[str, int, str]] = []
        groups: list[tuple[str, int, str]] = []
        has_tls = False
        verify_client = False

        for d in block:
            name = d.get("directive")
            args: list[str] = d.get("args") or []
            line = int(d.get("line", 1))
            raw = redact(f"{name} {' '.join(args)};")
            if name == "listen" and "ssl" in args or name == "ssl_certificate":
                has_tls = True
            elif name == "ssl_protocols":
                has_tls = True
                for proto in args:
                    protocols.append((proto, line, raw))
            elif name == "ssl_ecdh_curve" and args:
                has_tls = True
                for grp in args[0].split(":"):
                    if grp.strip():
                        groups.append((grp.strip(), line, raw))
            elif name == "ssl_conf_command" and len(args) >= 2 and args[0].lower() == "groups":
                has_tls = True
                for grp in args[1].split(":"):
                    if grp.strip():
                        groups.append((grp.strip(), line, raw))
            elif name == "ssl_verify_client" and args and args[0].lower() in ("on", "optional"):
                verify_client = True

        if not has_tls:
            continue

        identity = "propagated" if verify_client else "unknown"
        max_proto = "tls1.3" if any("1.3" in p[0] for p in protocols) else "tls1.2"
        for proto, line, raw in protocols:
            facts.append(
                DiscoveredFact(
                    locator=f"{rel}#{srv_name}.ssl_protocols[{proto}]",
                    file=rel,
                    line=line,
                    function=CryptoFunction.PROTOCOL,
                    algorithm=proto,
                    protocol=proto.lower().replace("tlsv", "tls"),
                    scanner="nginx",
                    identity_continuity=identity,
                    wrap_via="self_hosted_gateway",
                    evidence=Evidence(scanner="nginx", raw=raw, file=rel, line=line),
                )
            )
        if not groups:
            for grp in _DEFAULT_GROUPS:
                groups.append((grp, 1, "default OpenSSL curves (ssl_ecdh_curve unset)"))
        for grp, line, raw in groups:
            facts.append(
                DiscoveredFact(
                    locator=f"{rel}#{srv_name}.ssl_ecdh_curve[{grp}]",
                    file=rel,
                    line=line,
                    function=CryptoFunction.KEY_EXCHANGE,
                    algorithm=grp,
                    protocol=max_proto,
                    scanner="nginx",
                    identity_continuity=identity,
                    wrap_via="self_hosted_gateway",
                    evidence=Evidence(scanner="nginx", raw=raw, file=rel, line=line),
                )
            )
    return facts
