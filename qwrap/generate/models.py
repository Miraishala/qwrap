"""Policy file and crypto profile models for qwrap generate."""

from datetime import date
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class TargetKind(StrEnum):
    NGINX = "nginx"
    ENVOY = "envoy"
    STRONGSWAN = "strongswan"
    KUBERNETES = "kubernetes"
    TERRAFORM = "terraform"


class MigrationMode(StrEnum):
    GATEWAY_WRAP = "gateway_wrap"
    NATIVE_PQC = "native_pqc"


class Topology(StrEnum):
    INGRESS = "ingress"
    PAIRED = "paired"


class IdentityMode(StrEnum):
    SPIFFE = "spiffe"
    XFCC = "xfcc"
    NONE = "none"


class ProfileSpec(_Model):
    description: str
    tls_groups: tuple[str, ...]
    tls_groups_fallback: tuple[str, ...]
    tls_ciphersuites: tuple[str, ...] = ("TLS_AES_256_GCM_SHA384",)
    tls_sigalgs: tuple[str, ...] = ("mldsa87", "ecdsa_secp384r1_sha384")
    ike_proposal: str
    esp_proposal: str
    signature_algorithm: str
    hash_algorithm: str = "SHA-512"
    firmware_signature_algorithms: tuple[str, ...] = ("LMS", "XMSS", "ML-DSA-87")
    cnsa2_compliant: bool
    compliance_note: str


class CapabilityEntry(_Model):
    supported: bool
    note: str


class WorkloadPolicy(_Model):
    name: str = Field(min_length=1, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    target: TargetKind
    mode: MigrationMode = MigrationMode.GATEWAY_WRAP
    profile: str = "cnsa2-hybrid"
    topology: Topology = Topology.INGRESS
    sunset: date
    identity: IdentityMode = IdentityMode.XFCC
    pqc_required: bool = True
    listen_port: int = Field(default=8443, ge=1, le=65535)
    server_name: str = "gateway.internal"
    upstream: str = "https://legacy-svc:443"
    upstream_host: str = "legacy-svc"
    upstream_port: int = Field(default=443, ge=1, le=65535)
    cert_path: str = "/etc/qwrap/certs/tls.crt"
    key_path: str = "/etc/qwrap/certs/tls.key"
    client_ca_path: str = "/etc/qwrap/certs/ca.crt"
    namespace: str = "pqc-gateway"
    replicas: int = Field(default=2, ge=2)
    gateway_image: str = "qwrap-pqc-gateway:latest"
    tls_secret_name: str = "pqc-gateway-tls"  # noqa: S105
    source_file: Path | None = None
    provider: str | None = None
    resource_type: str | None = None
    resource_name: str | None = None


class GenerationPolicy(_Model):
    version: str = "1.0.0"
    default_profile: str = "cnsa2-hybrid"
    workloads: tuple[WorkloadPolicy, ...] = Field(min_length=1)


class GeneratedArtifact(_Model):
    path: str
    kind: str
    workload: str
    sha512: str
