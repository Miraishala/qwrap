"""Live TLS endpoint scanner (openssl s_client) and deterministic transcript parser."""

import os
import re
import subprocess
from dataclasses import dataclass

from qwrap.core.redact import redact
from qwrap.discover.models import CryptoFunction, DiscoveredFact, Evidence, ScannerInfo, TrackId

_VERSION_RE = re.compile(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)")
_PROTO_RE = re.compile(r"^\s*Protocol\s*:\s*(\S+)", re.MULTILINE)
_CIPHER_RE = re.compile(r"^\s*Cipher\s*:\s*(\S+)", re.MULTILINE)
_GROUP_RE = re.compile(
    r"^\s*(?:Server Temp Key|Negotiated TLS1\.3 group)\s*:\s*([^,\r\n]+)", re.MULTILINE
)
_SIG_RE = re.compile(r"^\s*Peer signature type\s*:\s*(\S+)", re.MULTILINE)
_MAX_OUTPUT_BYTES = 262_144


@dataclass(frozen=True)
class OpenSslCaps:
    available: bool
    version: str
    supports_pqc_groups: bool


def _clean_env() -> dict[str, str]:
    keep = ("PATH", "SYSTEMROOT", "COMSPEC", "WINDIR", "TMP", "TEMP", "HOME")
    return {k: v for k, v in os.environ.items() if k.upper() in keep}


def detect_openssl(binary: str = "openssl") -> OpenSslCaps:
    try:
        proc = subprocess.run(  # noqa: S603
            [binary, "version"],
            capture_output=True,
            text=True,
            timeout=5,
            env=_clean_env(),
            check=False,
        )
    except OSError:
        return OpenSslCaps(available=False, version="unavailable", supports_pqc_groups=False)
    out = (proc.stdout or "").strip()
    m = _VERSION_RE.search(out)
    if not m:
        return OpenSslCaps(available=True, version=out or "unknown", supports_pqc_groups=False)
    major, minor, patch = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return OpenSslCaps(
        available=True,
        version=f"{major}.{minor}.{patch}",
        supports_pqc_groups=(major, minor) >= (3, 5),
    )


def scanner_info(caps: OpenSslCaps | None = None) -> ScannerInfo:
    resolved = caps or detect_openssl()
    features: list[str] = ["tls_handshake"] if resolved.available else []
    if resolved.supports_pqc_groups:
        features.append("pqc_groups")
    return ScannerInfo(name="openssl", version=resolved.version, capabilities=tuple(features))


def _normalize_group(raw: str) -> str:
    cleaned = raw.strip().split(",")[0].strip()
    if cleaned.upper().startswith("ECDH"):
        parts = cleaned.split()
        if len(parts) >= 2:
            return parts[1].strip(",")
    return cleaned


def parse_s_client_output(text: str, target: str) -> list[DiscoveredFact]:
    """Deterministically extract protocol, kex, cipher and signature facts from a transcript."""
    proto_m = _PROTO_RE.search(text)
    if not proto_m:
        return []
    proto_raw = proto_m.group(1)
    proto_norm = proto_raw.lower().replace("tlsv", "tls")
    locator_base = f"tls://{target}"
    facts: list[DiscoveredFact] = [
        DiscoveredFact(
            locator=f"{locator_base}#protocol[{proto_norm}]",
            function=CryptoFunction.PROTOCOL,
            algorithm=proto_raw,
            protocol=proto_norm,
            scanner="openssl",
            wrap_via="self_hosted_gateway",
            evidence=Evidence(scanner="openssl", raw=redact(f"Protocol: {proto_raw}")),
        )
    ]

    if group_m := _GROUP_RE.search(text):
        grp = _normalize_group(group_m.group(1))
        facts.append(
            DiscoveredFact(
                locator=f"{locator_base}#kex[{grp}]",
                function=CryptoFunction.KEY_EXCHANGE,
                algorithm=grp,
                protocol=proto_norm,
                scanner="openssl",
                wrap_via="self_hosted_gateway",
                evidence=Evidence(scanner="openssl", raw=redact(group_m.group(0).strip())),
            )
        )

    if sig_m := _SIG_RE.search(text):
        sig = sig_m.group(1)
        facts.append(
            DiscoveredFact(
                locator=f"{locator_base}#auth[{sig}]",
                function=CryptoFunction.AUTHENTICATION,
                algorithm=sig,
                protocol=proto_norm,
                scanner="openssl",
                track=TrackId.SIGNATURES_PKI,
                evidence=Evidence(scanner="openssl", raw=redact(sig_m.group(0).strip())),
            )
        )

    if cipher_m := _CIPHER_RE.search(text):
        cipher = cipher_m.group(1)
        sym = (
            "AES-256-GCM"
            if "256_GCM" in cipher or "AES256-GCM" in cipher
            else (
                "AES-128-GCM"
                if "128_GCM" in cipher or "AES128-GCM" in cipher
                else ("CHACHA20-POLY1305" if "CHACHA20" in cipher else cipher)
            )
        )
        facts.append(
            DiscoveredFact(
                locator=f"{locator_base}#cipher[{sym}]",
                function=CryptoFunction.SYMMETRIC,
                algorithm=sym,
                protocol=proto_norm,
                scanner="openssl",
                evidence=Evidence(scanner="openssl", raw=redact(f"Cipher: {cipher}")),
            )
        )
        upper_cipher = cipher.upper()
        cipher_hash = (
            "SHA-512"
            if "SHA512" in upper_cipher
            else (
                "SHA-384"
                if "SHA384" in upper_cipher
                else (
                    "SHA-256"
                    if "SHA256" in upper_cipher
                    else ("SHA-1" if upper_cipher.endswith("SHA") else None)
                )
            )
        )
        if cipher_hash is not None:
            facts.append(
                DiscoveredFact(
                    locator=f"{locator_base}#hash[{cipher_hash}]",
                    function=CryptoFunction.HASH,
                    algorithm=cipher_hash,
                    protocol=proto_norm,
                    scanner="openssl",
                    evidence=Evidence(scanner="openssl", raw=redact(f"Cipher: {cipher}")),
                )
            )
    return facts


def scan_endpoint(
    target: str, timeout_seconds: float, binary: str = "openssl"
) -> tuple[list[DiscoveredFact], OpenSslCaps, str | None]:
    caps = detect_openssl(binary)
    if not caps.available:
        return [], caps, f"{target}: openssl binary not available"
    host = target.rsplit(":", 1)[0]
    cmd = [binary, "s_client", "-connect", target, "-servername", host, "-brief"]
    if caps.supports_pqc_groups:
        cmd.extend(["-groups", "MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:X25519:P-256"])
    try:
        proc = subprocess.run(  # noqa: S603
            cmd,
            input=b"",
            capture_output=True,
            timeout=timeout_seconds,
            env=_clean_env(),
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [], caps, f"{target}: handshake timed out after {timeout_seconds}s"
    except OSError as exc:
        return [], caps, f"{target}: {exc}"

    combined = (proc.stdout[:_MAX_OUTPUT_BYTES] + b"\n" + proc.stderr[:_MAX_OUTPUT_BYTES]).decode(
        "utf-8", errors="replace"
    )
    facts = parse_s_client_output(combined, target)
    if not facts:
        return [], caps, f"{target}: handshake failed or produced no TLS parameters"
    if not caps.supports_pqc_groups:
        return (
            facts,
            caps,
            f"{target}: partial scan (OpenSSL {caps.version} < 3.5 cannot probe PQC groups)",
        )
    return facts, caps, None
