"""Enrich a CycloneDX 1.7 CBOM (or an existing QBOM, idempotently) into a QBOM 1.0 document."""

import fnmatch
import json
from datetime import datetime
from typing import Any

from qwrap import __version__
from qwrap.core.catalogs import Catalogs
from qwrap.core.config import Config
from qwrap.core.errors import ConfigError
from qwrap.core.jsonio import canonical_sha512
from qwrap.discover.models import CryptoFunction, Evidence, ScannerInfo, TrackId
from qwrap.enrich.models import (
    AssetStatus,
    BlockerRef,
    CatalogMetaRef,
    ExposureValue,
    IdentityContinuity,
    QbomAsset,
    QbomDocument,
    QbomMetadata,
    QuantumStatus,
    ToolMeta,
    TrackedDecimal,
    TrackedExposure,
    validate_qbom,
)
from qwrap.normalize.cbom import validate_cbom


def _props_map(props: list[dict[str, str]] | None) -> dict[str, str]:
    return {p["name"]: p["value"] for p in (props or [])}


def _match_any(value: str, patterns: tuple[str, ...]) -> str | None:
    for pat in patterns:
        if fnmatch.fnmatch(value, pat):
            return pat
    return None


def _resolve_exposure(
    locator: str, file_path: str | None, hint: str | None, hint_prov: str | None, config: Config
) -> TrackedExposure:
    host_key = (
        locator.removeprefix("tls://").split("#", 1)[0] if locator.startswith("tls://") else None
    )
    b = config.boundaries

    if host_key:
        if pat := _match_any(host_key, b.untrusted_hosts):
            return TrackedExposure(
                value=ExposureValue.UNTRUSTED, provenance=f"boundary_rule:host:{pat}"
            )
        if pat := _match_any(host_key, b.trusted_hosts):
            return TrackedExposure(
                value=ExposureValue.TRUSTED, provenance=f"boundary_rule:host:{pat}"
            )

    if file_path:
        if pat := _match_any(file_path, b.untrusted_paths):
            return TrackedExposure(
                value=ExposureValue.UNTRUSTED, provenance=f"boundary_rule:path:{pat}"
            )
        if pat := _match_any(file_path, b.trusted_paths):
            return TrackedExposure(
                value=ExposureValue.TRUSTED, provenance=f"boundary_rule:path:{pat}"
            )

    if hint in (ExposureValue.UNTRUSTED.value, ExposureValue.TRUSTED.value):
        return TrackedExposure(value=ExposureValue(hint), provenance=hint_prov or "asset_fact")
    # Never guess: unresolved exposure stays unknown.
    return TrackedExposure(value=ExposureValue.UNKNOWN, provenance="unresolved")


def _resolve_owner_and_shelf_life(
    locator: str, file_path: str | None, config: Config
) -> tuple[str | None, TrackedDecimal | None]:
    target_key = file_path or locator.removeprefix("tls://").split("#", 1)[0]
    for rule in config.owners:
        if _match_any(target_key, rule.match):
            shelf = (
                TrackedDecimal(
                    value=str(rule.shelf_life_years), provenance=f"owner_map:{rule.team}"
                )
                if rule.shelf_life_years is not None
                else (
                    TrackedDecimal(
                        value=str(config.risk.shelf_life_years), provenance="config_default"
                    )
                    if config.risk.shelf_life_years is not None
                    else None
                )
            )
            return rule.team, shelf
    if config.risk.shelf_life_years is not None:
        return None, TrackedDecimal(
            value=str(config.risk.shelf_life_years), provenance="config_default"
        )
    return None, None


def extract_cbom(doc: dict[str, Any]) -> dict[str, Any]:
    if doc.get("bomFormat") == "CycloneDX":
        return doc
    inner = doc.get("cbom")
    if "qbomVersion" in doc and isinstance(inner, dict):
        return inner
    raise ConfigError("input is neither a CycloneDX CBOM nor a QBOM document")


def enrich_document(
    raw_doc: dict[str, Any],
    config: Config,
    catalogs: Catalogs,
    run_at: datetime,
) -> QbomDocument:
    cbom = extract_cbom(raw_doc)
    validate_cbom(cbom)

    meta_props = _props_map((cbom.get("metadata") or {}).get("properties"))
    partial = meta_props.get("qbom:partial") == "true"
    scan_errors: list[str] = json.loads(meta_props.get("qbom:errors_json", "[]"))
    scanners_raw: list[dict[str, Any]] = json.loads(meta_props.get("qbom:scanners_json", "[]"))
    scanners = [ScannerInfo.model_validate(s) for s in scanners_raw]

    assets: list[QbomAsset] = []
    for comp in cbom.get("components") or []:
        props = _props_map(comp.get("properties"))
        locator = props.get("qbom:locator") or comp["bom-ref"]
        fn = CryptoFunction(props.get("qbom:function", CryptoFunction.KEY_EXCHANGE.value))
        raw_algo = props.get("qbom:algorithm") or comp["name"]
        info = catalogs.resolve_algorithm(raw_algo)
        canonical_algo = info.name if info else raw_algo
        q_status = QuantumStatus(info.quantum_status) if info else QuantumStatus.UNKNOWN

        file_path = props.get("qbom:file")
        line = int(props["qbom:line"]) if "qbom:line" in props else None
        exposure = _resolve_exposure(
            locator,
            file_path,
            props.get("qbom:exposure_hint"),
            props.get("qbom:exposure_provenance"),
            config,
        )
        owner, shelf = _resolve_owner_and_shelf_life(locator, file_path, config)

        blockers_raw: list[list[str]] = json.loads(props.get("qbom:blockers_json", "[]"))
        blockers = [BlockerRef(type=b[0], provenance=b[1]) for b in blockers_raw]
        attrs: dict[str, Any] = json.loads(props.get("qbom:attributes_json", "{}"))

        # Stable SHA-512 fingerprint: logical locator + function + algorithm (no line numbers!)
        fingerprint = canonical_sha512([locator, fn.value, canonical_algo])

        category = props.get("qbom:category", "web_cloud")
        track = TrackId(props.get("qbom:track", TrackId.IN_SCOPE.value))
        identity = IdentityContinuity(
            props.get("qbom:identity_continuity", IdentityContinuity.UNKNOWN.value)
        )
        status = AssetStatus.NATIVE if q_status is QuantumStatus.SAFE else AssetStatus.OPEN
        sunset = None if status is AssetStatus.NATIVE else catalogs.cnsa_deadline(category)

        assets.append(
            QbomAsset(
                bomRef=comp["bom-ref"],
                fingerprint=fingerprint,
                locator=locator,
                file=file_path,
                line=line,
                function=fn,
                algorithm=canonical_algo,
                quantumStatus=q_status,
                nistCategory=info.nist_category if info else None,
                cnsa2Approved=info.cnsa2_approved if info else False,
                protocol=props.get("qbom:protocol", "unknown"),
                category=category,
                exposure=exposure,
                shelfLifeYears=shelf,
                blockers=blockers,
                owner=owner,
                status=status,
                sunsetDate=sunset,
                identityContinuity=identity,
                track=track,
                provider=props.get("qbom:provider"),
                resourceType=props.get("qbom:resource_type"),
                policyName=props.get("qbom:policy_name"),
                wrapVia=props.get("qbom:wrap_via"),
                evidence=[
                    Evidence(
                        scanner=props.get("qbom:scanner", "unknown"),
                        raw=props.get("qbom:evidence_raw", ""),
                        file=file_path,
                        line=line,
                    )
                ],
                attributes=attrs,
            )
        )

    params = {
        "clock": run_at.date().isoformat(),
        "crqcEstimateDate": config.risk.crqc_estimate_date.isoformat()
        if config.risk.crqc_estimate_date
        else None,
        "defaultShelfLifeYears": str(config.risk.shelf_life_years)
        if config.risk.shelf_life_years is not None
        else None,
        "defaultMigrationYears": str(config.risk.migration_years)
        if config.risk.migration_years is not None
        else None,
    }

    qbom = QbomDocument(
        metadata=QbomMetadata(
            tool=ToolMeta(name="qwrap", version=__version__),
            catalogs=[
                CatalogMetaRef(name=m.name, version=m.version, sha512=m.sha512)
                for m in catalogs.meta
            ],
            scanners=scanners,
            parameters=params,
            partial=partial,
            scanErrors=scan_errors,
        ),
        cbom=cbom,
        assets=assets,
    ).finalize()

    validate_qbom(qbom.model_dump(mode="json"))
    return qbom
