"""Deterministic rule evaluator: matches assets against RuleSet with full audit trail."""

import fnmatch
from decimal import Decimal, InvalidOperation
from typing import Any

from qwrap.core.audit import AuditLog
from qwrap.enrich.models import QbomAsset, QbomDocument, Recommendation, RulesetMeta
from qwrap.recommend.models import Rule, RuleSet


def _extract_field(asset: QbomAsset, field: str) -> Any:
    match field:
        case "algorithm":
            return asset.algorithm
        case "quantum_status":
            return asset.quantumStatus.value
        case "function":
            return asset.function.value
        case "protocol":
            return asset.protocol
        case "exposure":
            return asset.exposure.value.value
        case "shelf_life_years":
            return Decimal(asset.shelfLifeYears.value) if asset.shelfLifeYears else None
        case "blockers":
            return [b.type for b in asset.blockers]
        case "track":
            return asset.track.value
        case "wrap_via":
            return asset.wrapVia
        case "provider":
            return asset.provider
        case "category":
            return asset.category
        case "cnsa2_approved":
            return asset.cnsa2Approved
        case "at_risk":
            return asset.mosca.atRisk if asset.mosca else None
        case _:
            return None


def _to_dec(val: Any) -> Decimal | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return Decimal(str(val))
    except InvalidOperation:
        return None


def _eval_condition(asset: QbomAsset, cond: dict[str, Any]) -> bool:
    actual = _extract_field(asset, cond["field"])
    op = cond["op"]
    expected = cond["value"]

    if op == "eq":
        return bool(actual == expected)
    if op == "ne":
        return actual is not None and bool(actual != expected)
    if op == "in":
        return actual in expected
    if op == "not_in":
        return actual is not None and actual not in expected
    if op in ("gt", "gte", "lt", "lte"):
        a_dec, e_dec = _to_dec(actual), _to_dec(expected)
        if a_dec is None or e_dec is None:
            return False
        if op == "gt":
            return a_dec > e_dec
        if op == "gte":
            return a_dec >= e_dec
        if op == "lt":
            return a_dec < e_dec
        return a_dec <= e_dec
    if op == "contains_any":
        if not isinstance(actual, (list, tuple, set)):
            return False
        return any(item in actual for item in expected)
    if op == "glob":
        return isinstance(actual, str) and fnmatch.fnmatch(actual, str(expected))
    return False


def _eval_clause(asset: QbomAsset, clause: dict[str, Any]) -> bool:
    if "field" in clause:
        return _eval_condition(asset, clause)
    if "all" in clause:
        return all(_eval_clause(asset, c) for c in clause["all"])
    if "any" in clause:
        return any(_eval_clause(asset, c) for c in clause["any"])
    if "not" in clause:
        return not _eval_clause(asset, clause["not"])
    return False


def recommend_document(doc: QbomDocument, ruleset: RuleSet, audit: AuditLog) -> QbomDocument:
    updated: list[QbomAsset] = []
    for asset in doc.assets:
        matches: list[Rule] = [r for r in ruleset.rules if _eval_clause(asset, r.when)]
        if not matches:
            audit.record("rule_unclassified", fingerprint=asset.fingerprint, locator=asset.locator)
            updated.append(
                asset.model_copy(update={"recommendation": None, "classification": "unclassified"})
            )
            continue

        # ruleset.rules is pre-sorted by (-priority, -specificity, id)
        winner = matches[0]
        audit.record(
            "rule_matched",
            fingerprint=asset.fingerprint,
            locator=asset.locator,
            winner=winner.id,
            action=winner.action.value,
            candidates=[m.id for m in matches],
        )
        wrap_via = winner.wrap_via or asset.wrapVia
        rec = Recommendation(
            action=winner.action,
            ruleId=winner.id,
            sources=list(winner.sources),
            rationale=winner.rationale,
            alternativesRejected=dict(sorted(winner.alternatives.items())),
            wrapVia=wrap_via if winner.action.value == "gateway_wrap" else None,
        )
        updated.append(
            asset.model_copy(
                update={
                    "recommendation": rec,
                    "classification": "classified",
                    "wrapVia": wrap_via,
                }
            )
        )

    meta = doc.metadata.model_copy(
        update={"ruleset": RulesetMeta(version=ruleset.version, sha512=ruleset.sha512)}
    )
    return doc.model_copy(update={"metadata": meta, "assets": updated}).finalize()
