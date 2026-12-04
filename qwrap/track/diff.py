"""QBOM drift diffing between two runs: added, removed, worsened, improved, action changes."""

from pydantic import BaseModel, ConfigDict, Field

from qwrap.enrich.models import Priority, QbomAsset, QbomDocument
from qwrap.score.mosca import PRIORITY_ORDER


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AssetDelta(_Model):
    fingerprint: str
    locator: str
    algorithm: str
    oldPriority: str | None = None
    newPriority: str | None = None
    oldAction: str | None = None
    newAction: str | None = None
    oldStatus: str | None = None
    newStatus: str | None = None


class QbomDiff(_Model):
    oldSha512: str
    newSha512: str
    added: tuple[AssetDelta, ...] = ()
    removed: tuple[AssetDelta, ...] = ()
    worsened: tuple[AssetDelta, ...] = ()
    improved: tuple[AssetDelta, ...] = ()
    actionChanged: tuple[AssetDelta, ...] = ()
    driftFlags: tuple[str, ...] = Field(default_factory=tuple)


def _rank(prio: Priority | None) -> int:
    return PRIORITY_ORDER[prio] if prio is not None else 99


def _delta(old: QbomAsset | None, new: QbomAsset | None) -> AssetDelta:
    ref = new if new is not None else old
    if ref is None:
        raise ValueError("either old or new asset must be provided")
    return AssetDelta(
        fingerprint=ref.fingerprint,
        locator=ref.locator,
        algorithm=ref.algorithm,
        oldPriority=old.priority.value if (old and old.priority) else None,
        newPriority=new.priority.value if (new and new.priority) else None,
        oldAction=old.recommendation.action.value if (old and old.recommendation) else None,
        newAction=new.recommendation.action.value if (new and new.recommendation) else None,
        oldStatus=old.status.value if old else None,
        newStatus=new.status.value if new else None,
    )


def diff_documents(old: QbomDocument, new: QbomDocument) -> QbomDiff:
    old_map = {a.fingerprint: a for a in old.assets}
    new_map = {a.fingerprint: a for a in new.assets}

    added: list[AssetDelta] = []
    removed: list[AssetDelta] = []
    worsened: list[AssetDelta] = []
    improved: list[AssetDelta] = []
    action_changed: list[AssetDelta] = []

    for fp in sorted(set(new_map) - set(old_map)):
        added.append(_delta(None, new_map[fp]))
    for fp in sorted(set(old_map) - set(new_map)):
        removed.append(_delta(old_map[fp], None))
    for fp in sorted(set(old_map) & set(new_map)):
        a_old, a_new = old_map[fp], new_map[fp]
        d = _delta(a_old, a_new)
        if _rank(a_new.priority) < _rank(a_old.priority):
            worsened.append(d)
        elif _rank(a_new.priority) > _rank(a_old.priority) or (
            a_old.status.value != "native" and a_new.status.value == "native"
        ):
            improved.append(d)
        if d.oldAction != d.newAction:
            action_changed.append(d)

    flags: list[str] = []
    if any(d.newPriority in ("critical", "high") for d in added):
        flags.append("new_high_or_critical_assets")
    if worsened:
        flags.append("worsened_risk")
    if new.metrics.unclassified > old.metrics.unclassified:
        flags.append("unclassified_increased")
    old_rs = old.metadata.ruleset.sha512 if old.metadata.ruleset else None
    new_rs = new.metadata.ruleset.sha512 if new.metadata.ruleset else None
    if old_rs != new_rs:
        flags.append("ruleset_changed")
    if old.metadata.parameters != new.metadata.parameters:
        flags.append("parameters_changed")

    return QbomDiff(
        oldSha512=old.metadata.contentSha512,
        newSha512=new.metadata.contentSha512,
        added=tuple(added),
        removed=tuple(removed),
        worsened=tuple(worsened),
        improved=tuple(improved),
        actionChanged=tuple(action_changed),
        driftFlags=tuple(flags),
    )


def render_diff_markdown(diff: QbomDiff) -> str:
    lines = [
        "# QWrap Drift Report",
        "",
        f"- **Old SHA-512**: `{diff.oldSha512}`",
        f"- **New SHA-512**: `{diff.newSha512}`",
        f"- **Drift flags**: {', '.join(f'`{f}`' for f in diff.driftFlags) or '_none_'}",
        "",
        "| Added | Removed | Worsened | Improved | Action Changed |",
        "|---|---|---|---|---|",
        f"| {len(diff.added)} | {len(diff.removed)} | {len(diff.worsened)} | "
        f"{len(diff.improved)} | {len(diff.actionChanged)} |",
        "",
    ]
    for title, items in (
        ("Added", diff.added),
        ("Worsened", diff.worsened),
        ("Improved", diff.improved),
        ("Removed", diff.removed),
    ):
        if items:
            lines.append(f"## {title}")
            for it in items:
                lines.append(
                    f"- `{it.locator}` (`{it.algorithm}`): "
                    f"priority `{it.oldPriority}` -> `{it.newPriority}`, "
                    f"action `{it.oldAction}` -> `{it.newAction}`"
                )
            lines.append("")
    return "\n".join(lines)
