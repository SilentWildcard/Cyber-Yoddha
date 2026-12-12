"""Structured 9-section threat intelligence report generator."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from models import InvestigationResult, OperatingMode, ThreatReport


def generate_threat_report(investigation: InvestigationResult) -> ThreatReport:
    """Build a complete, exportable 9-section ThreatReport from an InvestigationResult."""
    generated_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    if investigation.mode == OperatingMode.DEMO_MODE:
        mode_notice = (
            "DEMO MODE REPORT: Generated using CyberSentinel sample intelligence because "
            "TINYFISH_API_KEY is not configured. Do not interpret demo samples as live external telemetry."
        )
    else:
        mode_notice = (
            "LIVE INTELLIGENCE MODE REPORT: Generated from passive web research executed via the "
            "configured TinyFish API adapter."
        )

    key_findings = [
        {
            "cluster_id": cluster.cluster_id,
            "headline": cluster.incident_topic,
            "primary_source": cluster.primary_source,
            "corroborating_sources": cluster.supporting_sources,
            "claim_status": cluster.claim_status.value,
            "deduplication_note": cluster.deduplicated_weight_note,
        }
        for cluster in investigation.correlation_clusters
    ]

    # Deduplicated source references preserving URLs and observation dates
    seen_urls: set[str] = set()
    source_references: list[dict[str, str]] = []
    for ev in investigation.evidence:
        if ev.source_url not in seen_urls:
            seen_urls.add(ev.source_url)
            source_references.append(
                {
                    "source_name": ev.source_name,
                    "title": ev.title,
                    "url": ev.source_url,
                    "published_at": ev.published_at or "Not specified",
                    "claim_status": ev.claim_status.value,
                }
            )
    for vuln in investigation.related_vulnerabilities:
        if vuln.source_url not in seen_urls:
            seen_urls.add(vuln.source_url)
            source_references.append(
                {
                    "source_name": "Vulnerability Reference",
                    "title": f"{vuln.cve_id}: {vuln.title}",
                    "url": vuln.source_url,
                    "published_at": vuln.published_at or "Not specified",
                    "claim_status": vuln.claim_status.value,
                }
            )

    confidence_and_limitations = {
        "operating_mode": investigation.mode.value,
        "confirmed_facts": investigation.risk_assessment.confirmed_facts_count,
        "reported_claims": investigation.risk_assessment.reported_claims_count,
        "unverified_indicators": investigation.risk_assessment.unverified_indicators_count,
        "evidence_gaps": investigation.risk_assessment.evidence_gaps,
        "passive_collection_policy": (
            "CyberSentinel performs passive defensive intelligence collection only. "
            "No active scanning, exploitation, credential attacks, or intrusive probing were performed."
        ),
    }

    return ThreatReport(
        report_id=f"rep-{uuid.uuid4().hex[:10]}",
        investigation_id=investigation.id,
        generated_at=generated_at,
        mode=investigation.mode,
        mode_notice=mode_notice,
        investigation_summary=investigation.summary,
        investigated_indicator={
            "indicator": investigation.indicator,
            "indicator_type": investigation.indicator_type.value,
            "investigated_at": investigation.created_at,
            "analyst_notes": investigation.analyst_notes or "None provided",
            "queries_executed": investigation.queries_executed,
        },
        overall_risk_assessment=investigation.risk_assessment,
        key_findings=key_findings,
        related_cves_or_threat_intel=investigation.related_vulnerabilities,
        supporting_evidence=investigation.evidence,
        source_references=source_references,
        confidence_and_limitations=confidence_and_limitations,
        defensive_recommendations=investigation.recommendations,
    )
