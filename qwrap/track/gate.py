"""CI policy gate: thresholds, baseline delta, unclassified cap and sunset enforcement."""

from dataclasses import dataclass
from datetime import date

from qwrap.core.config import Config, FailOn
from qwrap.enrich.models import Action, AssetStatus, Priority, QbomAsset, QbomDocument
from qwrap.score.mosca import PRIORITY_ORDER

_THRESHOLD_RANK: dict[FailOn, int] = {
    FailOn.CRITICAL: PRIORITY_ORDER[Priority.CRITICAL],
    FailOn.HIGH: PRIORITY_ORDER[Priority.HIGH],
    FailOn.MEDIUM: PRIORITY_ORDER[Priority.MEDIUM],
    FailOn.ANY: PRIORITY_ORDER[Priority.LOW],
}


@dataclass(frozen=True)
class GateVerdict:
    passed: bool
    reasons: tuple[str, ...]
    failing_fingerprints: tuple[str, ...]
    expired_sunsets: tuple[str, ...]


def _is_actionable(asset: QbomAsset) -> bool:
    if asset.status in (AssetStatus.NATIVE, AssetStatus.ACCEPTED):
        return False
    return not (asset.recommendation and asset.recommendation.action is Action.NONE)


def _over_threshold(asset: QbomAsset, threshold: FailOn) -> bool:
    if not _is_actionable(asset):
        return False
    if asset.priority is None:
        return threshold is FailOn.ANY
    return PRIORITY_ORDER[asset.priority] <= _THRESHOLD_RANK[threshold]


def evaluate_gate(
    doc: QbomDocument,
    config: Config,
    clock_date: date,
    baseline: QbomDocument | None = None,
) -> GateVerdict:
    threshold = config.gate.fail_on
    base_by_fp: dict[str, QbomAsset] = (
        {a.fingerprint: a for a in baseline.assets} if baseline is not None else {}
    )

    failing: list[str] = []
    expired: list[str] = []
    reasons: list[str] = []

    for asset in doc.assets:
        if _over_threshold(asset, threshold):
            if baseline is None:
                failing.append(asset.fingerprint)
            else:
                prev = base_by_fp.get(asset.fingerprint)
                if prev is None:
                    failing.append(asset.fingerprint)
                else:
                    cur_rank = PRIORITY_ORDER.get(asset.priority, 99) if asset.priority else 99
                    prev_rank = PRIORITY_ORDER.get(prev.priority, 99) if prev.priority else 99
                    if cur_rank < prev_rank:  # lower index == higher severity (worsened)
                        failing.append(asset.fingerprint)

        if (
            config.gate.enforce_sunset
            and asset.sunsetDate
            and asset.status in (AssetStatus.WRAPPED, AssetStatus.OPEN)
            and asset.recommendation
            and asset.recommendation.action is Action.GATEWAY_WRAP
            and asset.sunsetDate < clock_date.isoformat()
        ):
            expired.append(asset.fingerprint)

    if failing:
        mode = "new or worsened vs baseline" if baseline is not None else "at or above threshold"
        reasons.append(f"{len(failing)} finding(s) {mode} (--fail-on {threshold.value})")
    if expired:
        reasons.append(f"{len(expired)} gateway_wrap asset(s) past sunset date ({clock_date})")
    if (
        config.gate.max_unclassified is not None
        and doc.metrics.unclassified > config.gate.max_unclassified
    ):
        reasons.append(
            f"{doc.metrics.unclassified} unclassified asset(s) exceed "
            f"gate.max_unclassified ({config.gate.max_unclassified})"
        )

    return GateVerdict(
        passed=not reasons,
        reasons=tuple(reasons),
        failing_fingerprints=tuple(sorted(set(failing))),
        expired_sunsets=tuple(sorted(set(expired))),
    )
