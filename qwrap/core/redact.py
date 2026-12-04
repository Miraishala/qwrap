"""Secret redaction and certificate-only PEM filtering. Private keys are never decoded."""

import re

_PEM_BLOCK = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----",
    re.DOTALL,
)
_SECRET_LINE = re.compile(
    r"(?i)(\b(?:password|passwd|secret|private[_-]?key|token|api[_-]?key|passphrase)\b\s*[:=]\s*)(\S+)"
)
_BEARER = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-+/=]+")
_PRIVATE_KEY_HEADER = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)


def extract_cert_pems(text: str) -> list[bytes]:
    """Return raw PEM bytes only for CERTIFICATE blocks; skip keys and everything else."""
    certs: list[bytes] = []
    for match in _PEM_BLOCK.finditer(text):
        if match.group(1).strip() == "CERTIFICATE":
            certs.append(match.group(0).encode("ascii"))
    return certs


def redact(text: str) -> str:
    """Redact private key blocks and secret-looking assignments before emitting evidence."""
    cleaned = _PRIVATE_KEY_HEADER.sub("[REDACTED_PRIVATE_KEY]", text)
    cleaned = _BEARER.sub(r"\1[REDACTED]", cleaned)
    return _SECRET_LINE.sub(r"\1[REDACTED]", cleaned)
