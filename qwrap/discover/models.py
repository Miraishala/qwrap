"""Typed discovery facts and scanner metadata."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CryptoFunction(StrEnum):
    KEY_EXCHANGE = "key_exchange"
    AUTHENTICATION = "authentication"
    SYMMETRIC = "symmetric"
    HASH = "hash"
    PROTOCOL = "protocol"


class TrackId(StrEnum):
    IN_SCOPE = "in_scope"
    SIGNATURES_PKI = "signatures_pki"
    FIRMWARE_HROT = "firmware_hrot"
    DATA_AT_REST = "data_at_rest"
    CODE_CRYPTO = "code_crypto"
    INSIDE_WRAPPER = "inside_wrapper"


OUT_OF_SCOPE_TRACKS: tuple[tuple[TrackId, str], ...] = (
    (
        TrackId.SIGNATURES_PKI,
        "Out of scope for gateway wrapper: migrate certificates, CAs and trust anchors separately.",
    ),
    (
        TrackId.FIRMWARE_HROT,
        "Out of scope / separate track: hardware roots of trust and firmware signing.",
    ),
    (
        TrackId.DATA_AT_REST,
        "Out of scope / separate track: storage, backups and KMS envelope encryption.",
    ),
    (
        TrackId.CODE_CRYPTO,
        "Out of scope / separate track: application-level crypto (extension point for CBOMkit).",
    ),
    (
        TrackId.INSIDE_WRAPPER,
        "Out of scope for wrapper: internal traffic behind the encapsulation boundary.",
    ),
)


class Evidence(_Model):
    scanner: str
    raw: str
    file: str | None = None
    line: int | None = None


class DiscoveredFact(_Model):
    locator: str
    function: CryptoFunction
    algorithm: str
    protocol: str
    scanner: str
    file: str | None = None
    line: int | None = None
    category: str = "web_cloud"
    exposure_hint: str | None = None
    exposure_provenance: str | None = None
    blockers: tuple[tuple[str, str], ...] = ()
    track: TrackId = TrackId.IN_SCOPE
    provider: str | None = None
    resource_type: str | None = None
    policy_name: str | None = None
    wrap_via: str | None = None
    identity_continuity: str = "unknown"
    evidence: Evidence
    attributes: dict[str, Any] = Field(default_factory=dict)

    def sort_key(self) -> tuple[str, str, str, str]:
        return (self.locator, self.function.value, self.algorithm, self.protocol)


class ScannerInfo(_Model):
    name: str
    version: str
    capabilities: tuple[str, ...] = ()


class ScanResult(_Model):
    facts: tuple[DiscoveredFact, ...]
    scanners: tuple[ScannerInfo, ...]
    partial: bool = False
    errors: tuple[str, ...] = ()
