"""Design-suggestions and PR-summary Markdown renderer for QBOM documents."""

from qwrap.enrich.models import IdentityContinuity, Priority, QbomDocument
from qwrap.recommend.models import RuleSet
from qwrap.score.mosca import ranked_assets


def render_markdown(doc: QbomDocument, ruleset: RuleSet | None = None) -> str:
    lines: list[str] = [
        "# QWrap Quantum-Risk Summary & Design Suggestions",
        "",
        f"- **Tool**: `qwrap {doc.metadata.tool.version}`",
        f"- **Content SHA-512**: `{doc.metadata.contentSha512}`",
        f"- **Assets**: {doc.metrics.assets} (unclassified: {doc.metrics.unclassified})",
    ]
    if doc.metadata.ruleset:
        lines.append(f"- **Rule set**: `{doc.metadata.ruleset.version}`")
    if doc.metadata.parameters.get("crqcEstimateDate"):
        lines.append(
            f"- **Mosca clock / CRQC**: `{doc.metadata.parameters.get('clock')}` -> "
            f"`{doc.metadata.parameters.get('crqcEstimateDate')}` "
            f"(Z = {doc.metadata.parameters.get('yearsToCrqc')}y)"
        )
    lines.extend(["", "## Summary by Priority", ""])
    if doc.metrics.byPriority:
        lines.append("| Priority | Count |")
        lines.append("|---|---|")
        for prio in ("critical", "high", "medium", "low", "info"):
            if prio in doc.metrics.byPriority:
                lines.append(f"| `{prio}` | {doc.metrics.byPriority[prio]} |")
    else:
        lines.append("_Not scored yet._")

    lines.extend(["", "## High-Priority Design Suggestions", ""])
    high = [
        a
        for a in ranked_assets(doc)
        if a.priority in (Priority.CRITICAL, Priority.HIGH) or a.classification == "unclassified"
    ]
    if not high:
        lines.append("_No critical, high, or unclassified findings._")
    for asset in high:
        prio = asset.priority.value if asset.priority else "unscored"
        lines.append(f"### `{asset.locator}` ({prio})")
        lines.append(
            f"- **Finding**: `{asset.function.value}` uses `{asset.algorithm}` "
            f"(`{asset.quantumStatus.value}`, protocol `{asset.protocol}`, "
            f"exposure `{asset.exposure.value}` via `{asset.exposure.provenance}`)"
        )
        if asset.evidence:
            lines.append(f"- **Evidence**: `{asset.evidence[0].raw}`")
        if asset.mosca:
            lines.append(
                f"- **Mosca**: X={asset.mosca.x}y, Y={asset.mosca.y}y, Z={asset.mosca.z}y, "
                f"margin={asset.mosca.marginYears}y, at_risk={asset.mosca.atRisk}"
            )
        if asset.recommendation:
            rec = asset.recommendation
            src_labels: list[str] = []
            for sid in rec.sources:
                if ruleset and sid in ruleset.sources:
                    s = ruleset.sources[sid]
                    src_labels.append(f"[{sid}]({s.url})")
                else:
                    src_labels.append(sid)
            via = f" via `{rec.wrapVia}`" if rec.wrapVia else ""
            lines.append(
                f"- **Action**: `{rec.action.value}`{via} "
                f"(rule `{rec.ruleId}`, sources: {', '.join(src_labels)})"
            )
            lines.append(f"- **Rationale**: {rec.rationale}")
            if rec.alternativesRejected:
                alts = "; ".join(f"`{k}`: {v}" for k, v in rec.alternativesRejected.items())
                lines.append(f"- **Why over alternatives**: {alts}")
        else:
            lines.append("- **Action**: `unclassified` (requires human review; never guessed)")
        if asset.blockers:
            blist = ", ".join(f"`{b.type}` ({b.provenance})" for b in asset.blockers)
            lines.append(f"- **Blockers**: {blist}")
        if asset.identityContinuity in (IdentityContinuity.LOST, IdentityContinuity.UNKNOWN):
            ic = asset.identityContinuity.value
            lines.append(
                f"- **Identity note**: client identity continuity is `{ic}` "
                "— propagate via mTLS/SPIFFE or XFCC when terminating at a gateway."
            )
        if asset.sunsetDate:
            lines.append(
                f"- **Sunset date**: `{asset.sunsetDate}` (owner: `{asset.owner or 'unassigned'}`)"
            )
        lines.append("")

    lines.extend(["## Out-of-Scope / Separate Tracks (Not Covered by Wrapper)", ""])
    lines.append("| Track | Status | Assets | Note |")
    lines.append("|---|---|---|---|")
    for tr in doc.tracks:
        if tr.status != "in_scope":
            lines.append(f"| `{tr.id}` | `{tr.status}` | {tr.assetCount} | {tr.note} |")
    lines.append("")
    return "\n".join(lines)
