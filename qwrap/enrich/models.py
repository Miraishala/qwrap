"""Pydantic v2 models for QBOM 1.0 documents and schema validation."""

import json
from enum import StrEnum
from typing import Any

import jsonschema
from pydantic import BaseModel, ConfigDict, Field

from qwrap.core.jsonio import canonical_sha512
from qwrap.core.resources import resource_dir
from qwrap.discover.models import (
    OUT_OF_SCOPE_TRACKS,
    CryptoFunction,
    Evidence,
    ScannerInfo,
    TrackId,
)


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class QuantumStatus(StrEnum):
    SHOR_BROKEN = "shor_broken"
    GROVER_WEAKENED = "grover_weakened"
    SAFE = "safe"
    UNKNOWN = "unknown"


class ExposureValue(StrEnum):
    UNTRUSTED = "untrusted"
    TRUSTED = "trusted"
    UNKNOWN = "unknown"


class Priority(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Action(StrEnum):
    GATEWAY_WRAP = "gateway_wrap"
    LIBRARY_UPGRADE = "library_upgrade"
    NATIVE_PQC = "native_pqc"
    SIGNATURE_TRACK = "signature_track"
    NONE = "none"


class AssetStatus(StrEnum):
    OPEN = "open"
    WRAPPED = "wrapped"
    NATIVE = "native"
    ACCEPTED = "accepted"


class IdentityContinuity(StrEnum):
    PRESERVED = "preserved"
    PROPAGATED = "propagated"
    LOST = "lost"
    UNKNOWN = "unknown"


class TrackedExposure(_Model):
    value: ExposureValue
    provenance: str


class TrackedDecimal(_Model):
    value: str
    provenance: str


class BlockerRef(_Model):
    type: str
    provenance: str


class MoscaScore(_Model):
    x: str | None = None
    y: str | None = None
    z: str | None = None
    marginYears: str | None = None
    atRisk: bool | None = None


class Recommendation(_Model):
    action: Action
    ruleId: str
    sources: list[str]
    rationale: str
    alternativesRejected: dict[str, str] = Field(default_factory=dict)
    wrapVia: str | None = None


class QbomAsset(_Model):
    bomRef: str
    fingerprint: str
    locator: str
    file: str | None = None
    line: int | None = None
    function: CryptoFunction
    algorithm: str
    quantumStatus: QuantumStatus
    nistCategory: int | None = None
    cnsa2Approved: bool = False
    protocol: str
    category: str = "web_cloud"
    exposure: TrackedExposure
    shelfLifeYears: TrackedDecimal | None = None
    blockers: list[BlockerRef] = Field(default_factory=list)
    mosca: MoscaScore | None = None
    priority: Priority | None = None
    recommendation: Recommendation | None = None
    classification: str = "unclassified"
    owner: str | None = None
    status: AssetStatus = AssetStatus.OPEN
    sunsetDate: str | None = None
    identityContinuity: IdentityContinuity = IdentityContinuity.UNKNOWN
    track: TrackId = TrackId.IN_SCOPE
    provider: str | None = None
    resourceType: str | None = None
    policyName: str | None = None
    wrapVia: str | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    attributes: dict[str, Any] = Field(default_factory=dict)


class TrackSummary(_Model):
    id: str
    status: str
    assetCount: int
    note: str = ""


class QbomMetrics(_Model):
    assets: int
    byPriority: dict[str, int] = Field(default_factory=dict)
    byAction: dict[str, int] = Field(default_factory=dict)
    unclassified: int = 0


class RulesetMeta(_Model):
    version: str
    sha512: str


class ToolMeta(_Model):
    name: str
    version: str


class CatalogMetaRef(_Model):
    name: str
    version: str
    sha512: str


class QbomMetadata(_Model):
    tool: ToolMeta
    ruleset: RulesetMeta | None = None
    catalogs: list[CatalogMetaRef] = Field(default_factory=list)
    scanners: list[ScannerInfo] = Field(default_factory=list)
    parameters: dict[str, Any] = Field(default_factory=dict)
    partial: bool = False
    scanErrors: list[str] = Field(default_factory=list)
    contentSha512: str = "0" * 128


class QbomDocument(_Model):
    qbomVersion: str = "1.0.0"
    metadata: QbomMetadata
    cbom: dict[str, Any]
    assets: list[QbomAsset]
    tracks: list[TrackSummary] = Field(default_factory=list)
    metrics: QbomMetrics = Field(default_factory=lambda: QbomMetrics(assets=0))

    def finalize(self) -> "QbomDocument":
        """Sort deterministically, recompute tracks/metrics and stamp contentSha512."""
        ordered_assets = sorted(
            self.assets,
            key=lambda a: (a.locator, a.function.value, a.algorithm, a.fingerprint),
        )
        counts_by_track: dict[str, int] = {}
        by_priority: dict[str, int] = {}
        by_action: dict[str, int] = {}
        unclassified = 0

        for asset in ordered_assets:
            counts_by_track[asset.track.value] = counts_by_track.get(asset.track.value, 0) + 1
            if asset.priority is not None:
                by_priority[asset.priority.value] = by_priority.get(asset.priority.value, 0) + 1
            if asset.recommendation is not None:
                act = asset.recommendation.action.value
                by_action[act] = by_action.get(act, 0) + 1
            if asset.classification == "unclassified":
                unclassified += 1

        tracks: list[TrackSummary] = [
            TrackSummary(
                id=TrackId.IN_SCOPE.value,
                status="in_scope",
                assetCount=counts_by_track.get(TrackId.IN_SCOPE.value, 0),
                note="TLS endpoints, service-to-service traffic, gateways, IaC and IPsec.",
            )
        ]
        for tid, note in OUT_OF_SCOPE_TRACKS:
            tracks.append(
                TrackSummary(
                    id=tid.value,
                    status="out_of_scope_separate_track",
                    assetCount=counts_by_track.get(tid.value, 0),
                    note=note,
                )
            )

        metrics = QbomMetrics(
            assets=len(ordered_assets),
            byPriority=dict(sorted(by_priority.items())),
            byAction=dict(sorted(by_action.items())),
            unclassified=unclassified,
        )

        # Hash everything deterministic (excluding volatile timestamp in cbom.metadata)
        hashable = {
            "qbomVersion": self.qbomVersion,
            "assets": [a.model_dump(mode="json") for a in ordered_assets],
            "tracks": [t.model_dump(mode="json") for t in tracks],
            "metrics": metrics.model_dump(mode="json"),
            "ruleset": self.metadata.ruleset.model_dump(mode="json")
            if self.metadata.ruleset
            else None,
            "catalogs": [c.model_dump(mode="json") for c in self.metadata.catalogs],
            "parameters": self.metadata.parameters,
        }
        digest = canonical_sha512(hashable)
        meta = self.metadata.model_copy(update={"contentSha512": digest})
        return self.model_copy(
            update={
                "metadata": meta,
                "assets": ordered_assets,
                "tracks": tracks,
                "metrics": metrics,
            }
        )


def validate_qbom(doc: dict[str, Any]) -> None:
    schema_path = resource_dir("schemas") / "qbom-1.0.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.validate(instance=doc, schema=schema)
