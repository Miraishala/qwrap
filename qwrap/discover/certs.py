"""X.509 certificate scanner. Never reads or decodes private keys."""

from pathlib import Path

from cryptography import __version__ as CRYPTO_VERSION
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from qwrap.core.redact import extract_cert_pems, redact
from qwrap.core.safeio import read_text
from qwrap.discover.models import CryptoFunction, DiscoveredFact, Evidence, ScannerInfo, TrackId

_CERT_EXTS = {".pem", ".crt", ".cer"}


def scanner_info() -> ScannerInfo:
    return ScannerInfo(name="certs", version=CRYPTO_VERSION, capabilities=("x509_pem",))


def _pubkey_algo(cert: x509.Certificate) -> str:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA-{pub.key_size}"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return pub.curve.name
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519"
    return type(pub).__name__


_PQC_SIG_OIDS: dict[str, str] = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "1.2.840.113549.1.9.16.3.17": "LMS",
}


def _sig_algo(cert: x509.Certificate) -> str:
    oid = cert.signature_algorithm_oid
    if oid.dotted_string in _PQC_SIG_OIDS:
        return _PQC_SIG_OIDS[oid.dotted_string]
    name = oid._name
    if name and name != "Unknown OID":
        return name
    return oid.dotted_string


def scan_file(path: Path, rel: str, max_bytes: int) -> list[DiscoveredFact]:
    if path.suffix.lower() not in _CERT_EXTS:
        return []
    text = read_text(path, max_bytes)
    pems = extract_cert_pems(text)
    if not pems:
        return []

    facts: list[DiscoveredFact] = []
    for idx, pem in enumerate(pems):
        cert = x509.load_pem_x509_certificate(pem)
        subject = cert.subject.rfc4514_string()
        sig = _sig_algo(cert)
        pub = _pubkey_algo(cert)
        hash_algo = (
            cert.signature_hash_algorithm.name.upper()
            if cert.signature_hash_algorithm
            else None
        )
        raw = redact(f"subject={subject} pubkey={pub} sig={sig}")
        attrs: dict[str, str] = {
            "subject": subject,
            "public_key_algorithm": pub,
            "not_valid_after": cert.not_valid_after_utc.date().isoformat(),
        }
        if hash_algo:
            attrs["signature_hash"] = hash_algo
        facts.append(
            DiscoveredFact(
                locator=f"{rel}#cert[{idx}].signature",
                file=rel,
                line=1,
                function=CryptoFunction.AUTHENTICATION,
                algorithm=sig,
                protocol="x509",
                scanner="certs",
                track=TrackId.SIGNATURES_PKI,
                evidence=Evidence(scanner="certs", raw=raw, file=rel, line=1),
                attributes=attrs,
            )
        )
    return facts
