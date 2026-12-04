"""Deterministic Mosca's inequality scoring (X + Y - Z) with Decimal arithmetic."""

from datetime import date
from decimal import ROUND_HALF_UP, Decimal

from qwrap.core.config import Blocker, Config, PriorityBand
from qwrap.core.errors import ConfigError
from qwrap.enrich.models import MoscaScore, Priority, QbomAsset, QbomDocument, QuantumStatus

_QUANT = Decimal("0.01")
_DAYS_PER_YEAR = Decimal("365.25")
PRIORITY_ORDER: dict[Priority, int] = {
    Priority.CRITICAL: 0,
    Priority.HIGH: 1,
    Priority.MEDIUM: 2,
    Priority.LOW: 3,
    Priority.INFO: 4,
}


def _q(val: Decimal) -> Decimal:
    return val.quantize(_QUANT, rounding=ROUND_HALF_UP)


def _years_to_crqc(clock_date: date, crqc_date: date) -> Decimal:
    days = Decimal((crqc_date - clock_date).days)
    return _q(days / _DAYS_PER_YEAR)


def _migration_years(asset: QbomAsset, config: Config) -> Decimal | None:
    blocker_vals: list[Decimal] = []
    for bref in asset.blockers:
        try:
            b = Blocker(bref.type)
        except ValueError:
            continue
        if b in config.risk.blocker_migration_years:
            blocker_vals.append(config.risk.blocker_migration_years[b])
    if blocker_vals:
        return _q(max(blocker_vals))
    if config.risk.migration_years is not None:
        return _q(config.risk.migration_years)
    return None


def _matches_band(band: PriorityBand, asset: QbomAsset, margin: Decimal | None) -> bool:
    if band.quantum_statuses and asset.quantumStatus.value not in band.quantum_statuses:
        return False
    if band.exposures and asset.exposure.value.value not in band.exposures:
        return False
    return not (
        band.min_margin_years is not None and (margin is None or margin < band.min_margin_years)
    )


def _assign_priority(asset: QbomAsset, margin: Decimal | None, config: Config) -> Priority:
    for band in config.scoring.bands:
        if _matches_band(band, asset, margin):
            return Priority(band.priority)
    if asset.quantumStatus is QuantumStatus.SAFE:
        return Priority.INFO
    return Priority.LOW


def ranked_assets(doc: QbomDocument) -> list[QbomAsset]:
    """Return assets sorted from highest priority and largest Mosca margin down."""

    def key(a: QbomAsset) -> tuple[int, Decimal, str, str]:
        pr = PRIORITY_ORDER.get(a.priority, 99) if a.priority else 99
        margin = (
            Decimal(a.mosca.marginYears) if (a.mosca and a.mosca.marginYears) else Decimal("-999")
        )
        return (pr, -margin, a.locator, a.algorithm)

    return sorted(doc.assets, key=key)


def score_document(doc: QbomDocument, config: Config, clock_date: date) -> QbomDocument:
    if config.risk.crqc_estimate_date is None:
        raise ConfigError(
            "risk.crqc_estimate_date must be set in qbom.yaml before scoring (never defaulted)"
        )
    z = _years_to_crqc(clock_date, config.risk.crqc_estimate_date)

    scored: list[QbomAsset] = []
    for asset in doc.assets:
        x = _q(Decimal(asset.shelfLifeYears.value)) if asset.shelfLifeYears is not None else None
        y = _migration_years(asset, config)
        if x is not None and y is not None:
            margin = _q(x + y - z)
            at_risk = margin > Decimal("0")
        else:
            margin = None
            at_risk = None

        mosca = MoscaScore(
            x=str(x) if x is not None else None,
            y=str(y) if y is not None else None,
            z=str(z),
            marginYears=str(margin) if margin is not None else None,
            atRisk=at_risk,
        )
        priority = _assign_priority(asset, margin, config)
        scored.append(asset.model_copy(update={"mosca": mosca, "priority": priority}))

    params = {
        **doc.metadata.parameters,
        "clock": clock_date.isoformat(),
        "crqcEstimateDate": config.risk.crqc_estimate_date.isoformat(),
        "yearsToCrqc": str(z),
    }
    meta = doc.metadata.model_copy(update={"parameters": params})
    return doc.model_copy(update={"metadata": meta, "assets": scored}).finalize()
