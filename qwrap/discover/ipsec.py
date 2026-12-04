"""IPsec / strongSwan configuration scanner (swanctl.conf and ipsec.conf)."""

import re
from pathlib import Path

from qwrap.core.redact import redact
from qwrap.core.safeio import read_text
from qwrap.discover.models import CryptoFunction, DiscoveredFact, Evidence, ScannerInfo

_PROPOSAL_RE = re.compile(r"^\s*(proposals|ike)\s*=\s*(.+)$", re.IGNORECASE)
_FRAG_RE = re.compile(r"^\s*fragmentation\s*=\s*(\S+)", re.IGNORECASE)
_CONN_RE = re.compile(r"^\s*(?:conn\s+(\S+)|([A-Za-z0-9_.-]+)\s*\{)\s*$")
_KEX_TOKEN = re.compile(r"^(modp\d+|ecp\d+|x25519|x448|ke\d+_[a-z0-9]+|mlkem\d+)$", re.IGNORECASE)
_HASH_TOKEN = re.compile(r"^(?:prf)?(md5|sha1|sha256|sha384|sha512)$", re.IGNORECASE)


def scanner_info() -> ScannerInfo:
    return ScannerInfo(
        name="ipsec",
        version="1.0.0",
        capabilities=("swanctl_conf", "ipsec_conf", "rfc9370_detection"),
    )


def _matches_file(rel: str, text: str) -> bool:
    name = Path(rel).name.lower()
    if name in ("swanctl.conf", "ipsec.conf") or name.endswith(".swanctl.conf"):
        return True
    return rel.endswith(".conf") and (
        "proposals" in text and ("connections" in text or "esp_proposals" in text)
    )


def scan_file(path: Path, rel: str, max_bytes: int) -> list[DiscoveredFact]:
    if not rel.endswith(".conf"):
        return []
    text = read_text(path, max_bytes)
    if not _matches_file(rel, text):
        return []

    current_conn = "default"
    frag_enabled = False
    proposal_lines: list[tuple[str, int, str, str]] = []

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if m_conn := _CONN_RE.match(line):
            name = m_conn.group(1) or m_conn.group(2)
            if name and name not in ("connections", "children", "local", "remote", "secrets"):
                current_conn = name
        if m_frag := _FRAG_RE.match(line):
            frag_enabled = m_frag.group(1).lower() in ("yes", "true", "force")
        if m_prop := _PROPOSAL_RE.match(line):
            proposal_lines.append((current_conn, lineno, m_prop.group(2).strip(), line))

    facts: list[DiscoveredFact] = []
    for conn, lineno, prop_str, raw_line in proposal_lines:
        for proposal in prop_str.split(","):
            tokens = [t.strip() for t in proposal.strip().split("-") if t.strip()]
            kex_tokens = [t for t in tokens if _KEX_TOKEN.match(t)]
            has_rfc9370 = any(
                t.lower().startswith("ke") and "mlkem" in t.lower() for t in kex_tokens
            )

            if has_rfc9370:
                hybrid_name = "-".join(kex_tokens)
                facts.append(
                    DiscoveredFact(
                        locator=f"{rel}#conn[{conn}].ike_kex[{hybrid_name}]",
                        file=rel,
                        line=lineno,
                        function=CryptoFunction.KEY_EXCHANGE,
                        algorithm=hybrid_name,
                        protocol="ikev2",
                        scanner="ipsec",
                        category="networking_vpn",
                        wrap_via="ipsec_tunnel",
                        evidence=Evidence(
                            scanner="ipsec", raw=redact(raw_line), file=rel, line=lineno
                        ),
                        attributes={"rfc9370": True, "fragmentation": frag_enabled},
                    )
                )
            else:
                for tok in kex_tokens:
                    facts.append(
                        DiscoveredFact(
                            locator=f"{rel}#conn[{conn}].ike_kex[{tok}]",
                            file=rel,
                            line=lineno,
                            function=CryptoFunction.KEY_EXCHANGE,
                            algorithm=tok,
                            protocol="ikev2",
                            scanner="ipsec",
                            category="networking_vpn",
                            wrap_via="ipsec_tunnel",
                            evidence=Evidence(
                                scanner="ipsec", raw=redact(raw_line), file=rel, line=lineno
                            ),
                            attributes={"rfc9370": False, "fragmentation": frag_enabled},
                        )
                    )

            seen_hashes: set[str] = set()
            for tok in tokens:
                if hm := _HASH_TOKEN.match(tok):
                    h_norm = hm.group(1).lower()
                    if h_norm in seen_hashes:
                        continue
                    seen_hashes.add(h_norm)
                    facts.append(
                        DiscoveredFact(
                            locator=f"{rel}#conn[{conn}].ike_hash[{h_norm}]",
                            file=rel,
                            line=lineno,
                            function=CryptoFunction.HASH,
                            algorithm=h_norm,
                            protocol="ikev2",
                            scanner="ipsec",
                            category="networking_vpn",
                            evidence=Evidence(
                                scanner="ipsec", raw=redact(raw_line), file=rel, line=lineno
                            ),
                            attributes={"fragmentation": frag_enabled},
                        )
                    )
    return facts
