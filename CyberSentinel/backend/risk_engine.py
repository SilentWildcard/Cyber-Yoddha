"""Transparent, evidence-based risk assessment engine for CyberSentinel."""

from __future__ import annotations

from typing import List

from models import (
    CorrelationCluster,
    EvidenceClaimStatus,
    EvidenceItem,
    IndicatorType,
    OperatingMode,
    RelatedVulnerability,
    RiskAssessment,
    RiskBreakdownFactor,
    RiskLevel,
)


def classify_risk_level(score: int) -> RiskLevel:
    if score >= 75:
        return RiskLevel.CRITICAL
    if score >= 50:
        return RiskLevel.HIGH
    if score >= 25:
        return RiskLevel.MODERATE
    return RiskLevel.LOW


def _cluster_representative_evidence(
    cluster: CorrelationCluster,
    evidence_by_id: dict[str, EvidenceItem],
) -> List[EvidenceItem]:
    return [evidence_by_id[eid] for eid in cluster.evidence_ids if eid in evidence_by_id]


def calculate_risk_assessment(
    indicator: str,
    indicator_type: IndicatorType,
    mode: OperatingMode,
    evidence: List[EvidenceItem],
    clusters: List[CorrelationCluster],
    related_vulnerabilities: List[RelatedVulnerability],
    sources_checked_count: int,
    live_error: str | None = None,
) -> RiskAssessment:
    """Compute a transparent 0-100 risk score using deduplicated correlation clusters.

    Repeated reports of the same underlying incident are grouped into a single
    CorrelationCluster so they corroborate confidence without inflating severity
    or exploitation scores as independent incidents.
    """
    confirmed_count = sum(1 for e in evidence if e.claim_status == EvidenceClaimStatus.CONFIRMED_FACT)
    reported_count = sum(1 for e in evidence if e.claim_status == EvidenceClaimStatus.REPORTED_CLAIM)
    unverified_count = sum(1 for e in evidence if e.claim_status == EvidenceClaimStatus.UNVERIFIED_INDICATOR)

    evidence_by_id = {e.id: e for e in evidence}
    evidence_gaps: List[str] = []

    if live_error:
        evidence_gaps.append(
            f"Live collection encountered an error ({live_error}); missing results do not imply safety."
        )

    if not evidence and not related_vulnerabilities:
        evidence_gaps.extend(
            [
                f"No direct matches were returned across {sources_checked_count} checked passive intelligence adapters.",
                "Missing evidence is NOT proof of safety: zero-day, private, or newly staged threats may be unindexed.",
            ]
        )
        if mode == OperatingMode.DEMO_MODE:
            evidence_gaps.append(
                "System is operating in DEMO MODE because TINYFISH_API_KEY is not configured; live external sources were not queried."
            )

        breakdown = [
            RiskBreakdownFactor(
                factor="Vulnerability Severity",
                weight=25,
                raw_score=0.0,
                weighted_points=0.0,
                rationale="No correlated CVEs or vulnerability advisories observed.",
            ),
            RiskBreakdownFactor(
                factor="Exploitation Evidence",
                weight=25,
                raw_score=0.0,
                weighted_points=0.0,
                rationale="No confirmed exploitation or CISA KEV listing observed.",
            ),
            RiskBreakdownFactor(
                factor="Threat Intelligence Relevance",
                weight=20,
                raw_score=0.0,
                weighted_points=0.0,
                rationale="No correlated threat reports matched the submitted indicator.",
            ),
            RiskBreakdownFactor(
                factor="Source Reliability",
                weight=15,
                raw_score=0.0,
                weighted_points=0.0,
                rationale="No primary or secondary security reports to score.",
            ),
            RiskBreakdownFactor(
                factor="Recency of Evidence",
                weight=15,
                raw_score=0.0,
                weighted_points=0.0,
                rationale="No dated observations available.",
            ),
        ]
        return RiskAssessment(
            score=0,
            level=RiskLevel.LOW,
            explanation=(
                f"Score is 0/100 (LOW) based solely on zero observed threat findings for {indicator} "
                f"({indicator_type.value}). Missing evidence is not proof of safety and requires continued "
                "monitoring or live TinyFish verification if operating in DEMO MODE."
            ),
            confirmed_facts_count=0,
            reported_claims_count=0,
            unverified_indicators_count=0,
            evidence_gaps=evidence_gaps,
            breakdown=breakdown,
        )

    BASELINE_CATEGORIES = {
        "domain registration",
        "passive dns",
        "network allocation",
        "web content snapshot",
        "baseline reputation",
    }

    def _is_threat_signal(item: EvidenceItem) -> bool:
        if item.category.lower() in BASELINE_CATEGORIES:
            # Only treat a baseline item as a threat if it explicitly reports suspicious signals
            return "suspicious web indicators" in item.relevance.lower()
        blob = f"{item.title} {item.description} {item.category} {item.relevance}".lower()
        if any(
            k in blob
            for k in (
                "malicious verdict",
                "malicious_flagged",
                "phishing",
                "ransomware",
                "known exploited",
                "active exploit",
                "command-and-control",
                "malware",
                "suspicious",
                "cve-",
            )
        ):
            return True
        return item.relevance_score >= 0.45

    has_threat_signals = bool(related_vulnerabilities) or any(_is_threat_signal(e) for e in evidence)

    # 1. Vulnerability Severity (0..25) based on deduplicated CVEs and advisory severity
    max_cvss = max((v.cvss_score or 0.0 for v in related_vulnerabilities), default=0.0)
    if max_cvss > 0:
        vuln_raw = min(1.0, max_cvss / 10.0)
        vuln_rationale = f"Highest correlated CVSS base score is {max_cvss:.1f}/10.0 across {len(related_vulnerabilities)} CVE(s)."
    elif any("malware" in e.category.lower() or "c2" in e.title.lower() or "phishing" in e.description.lower() or "malicious_flagged" in e.description.lower() or "malicious verdict" in e.relevance.lower() for e in evidence):
        vuln_raw = 0.6
        vuln_rationale = "No CVE assigned, but threat indicators reference active malicious infrastructure or abuse."
    elif not has_threat_signals:
        vuln_raw = 0.0
        vuln_rationale = "Only baseline registration, DNS, or clean content telemetry observed; no vulnerability or abuse signals found."
    elif any(e.claim_status == EvidenceClaimStatus.UNVERIFIED_INDICATOR for e in evidence):
        vuln_raw = 0.2
        vuln_rationale = "Only unverified or contextual signals found; no confirmed CVE severity."
    else:
        vuln_raw = 0.35
        vuln_rationale = "Contextual security advisory signals present without an associated high-CVSS CVE."
    vuln_points = round(vuln_raw * 25.0, 1)

    # 2. Exploitation Evidence (0..25) computed per unique correlation cluster (no double counting)
    has_kev = any(v.kev_listed for v in related_vulnerabilities)
    exploitation_clusters = 0
    unverified_exploitation_only = False
    for cluster in clusters:
        members = _cluster_representative_evidence(cluster, evidence_by_id)
        text_blob = " ".join(f"{m.title} {m.description} {m.category}".lower() for m in members)
        if any(kw in text_blob for kw in ("kev", "known exploited", "active exploit", "in the wild", "ransomware", "command-and-control", "c2", "malware delivery", "malicious verdict", "phishing")):
            if cluster.claim_status == EvidenceClaimStatus.CONFIRMED_FACT:
                exploitation_clusters += 1
            elif cluster.claim_status == EvidenceClaimStatus.REPORTED_CLAIM:
                exploitation_clusters += 1
            else:
                unverified_exploitation_only = True

    if has_kev:
        exploit_raw = 1.0
        exploit_rationale = "Confirmed in CISA Known Exploited Vulnerabilities (KEV) Catalog or primary active-exploitation advisory."
    elif exploitation_clusters >= 2:
        exploit_raw = 0.88
        exploit_rationale = f"Corroborated exploitation/abuse evidence across {exploitation_clusters} independent correlation clusters."
    elif exploitation_clusters == 1:
        exploit_raw = 0.68
        exploit_rationale = "Single deduplicated incident cluster documents exploitation or malicious infrastructure abuse."
    elif unverified_exploitation_only:
        exploit_raw = 0.35
        exploit_rationale = "Only unverified claims of suspicious activity exist; requires primary corroboration."
    elif not has_threat_signals:
        exploit_raw = 0.0
        exploit_rationale = "No exploitation or malicious abuse reported across checked passive intelligence sources."
    else:
        exploit_raw = 0.15
        exploit_rationale = "No confirmed in-the-wild exploitation observed in collected advisories."
    exploit_points = round(exploit_raw * 25.0, 1)

    # 3. Threat Intelligence Relevance (0..20) averaged across unique clusters
    cluster_relevances: List[float] = []
    for cluster in clusters:
        members = _cluster_representative_evidence(cluster, evidence_by_id)
        if members:
            cluster_relevances.append(max(m.relevance_score for m in members))
    rel_raw = sum(cluster_relevances) / len(cluster_relevances) if cluster_relevances else 0.0
    if len(cluster_relevances) >= 2 and has_threat_signals:
        rel_raw = min(1.0, rel_raw * 1.08)
    rel_points = round(rel_raw * 20.0, 1)
    rel_rationale = (
        f"Evaluated across {len(clusters)} deduplicated incident cluster(s) "
        f"(repeated reports merged to prevent double-counting)."
    )

    # 4. Source Reliability (0..15) taking peak reliability per cluster and weighting confirmed facts
    cluster_reliabilities: List[float] = []
    for cluster in clusters:
        members = _cluster_representative_evidence(cluster, evidence_by_id)
        if members:
            cluster_reliabilities.append(max(m.source_reliability for m in members))
    reliability_raw = sum(cluster_reliabilities) / len(cluster_reliabilities) if cluster_reliabilities else 0.0
    if not has_threat_signals:
        reliability_raw = min(reliability_raw * 0.25, 0.25)
    elif confirmed_count == 0 and reported_count == 0 and unverified_count > 0:
        reliability_raw = min(reliability_raw, 0.45)
    reliability_points = round(reliability_raw * 15.0, 1)
    reliability_rationale = (
        f"{confirmed_count} confirmed fact(s), {reported_count} reported claim(s), "
        f"and {unverified_count} unverified indicator(s)."
    )

    # 5. Recency of Evidence (0..15)
    cluster_recencies: List[float] = []
    for cluster in clusters:
        members = _cluster_representative_evidence(cluster, evidence_by_id)
        if members:
            cluster_recencies.append(max(m.recency_score for m in members))
    recency_raw = max(cluster_recencies) if cluster_recencies else 0.0
    if not has_threat_signals:
        recency_raw = min(recency_raw * 0.25, 0.25)
    recency_points = round(recency_raw * 15.0, 1)
    recency_rationale = "Scored from the most recent corroborated advisory or observation timestamp."

    total_score = int(round(min(100.0, max(0.0, vuln_points + exploit_points + rel_points + reliability_points + recency_points))))
    level = classify_risk_level(total_score)

    if confirmed_count == 0:
        evidence_gaps.append(
            "No primary confirmed facts (e.g., CISA KEV / NVD / Vendor PSIRT) were observed; current findings rely on secondary or unverified signals."
        )
    if not related_vulnerabilities:
        evidence_gaps.append("No specific CVE identifiers were directly linked to this indicator.")
    if mode == OperatingMode.DEMO_MODE:
        evidence_gaps.append(
            "DEMO MODE active: findings reflect labelled sample threat intelligence until TINYFISH_API_KEY is configured."
        )
    evidence_gaps.append(
        "Passive assessment only: internal host telemetry, firewall logs, and asset context are required for final impact determination."
    )

    breakdown = [
        RiskBreakdownFactor(
            factor="Vulnerability Severity",
            weight=25,
            raw_score=round(vuln_raw, 2),
            weighted_points=vuln_points,
            rationale=vuln_rationale,
        ),
        RiskBreakdownFactor(
            factor="Exploitation Evidence",
            weight=25,
            raw_score=round(exploit_raw, 2),
            weighted_points=exploit_points,
            rationale=exploit_rationale,
        ),
        RiskBreakdownFactor(
            factor="Threat Intelligence Relevance",
            weight=20,
            raw_score=round(rel_raw, 2),
            weighted_points=rel_points,
            rationale=rel_rationale,
        ),
        RiskBreakdownFactor(
            factor="Source Reliability",
            weight=15,
            raw_score=round(reliability_raw, 2),
            weighted_points=reliability_points,
            rationale=reliability_rationale,
        ),
        RiskBreakdownFactor(
            factor="Recency of Evidence",
            weight=15,
            raw_score=round(recency_raw, 2),
            weighted_points=recency_points,
            rationale=recency_rationale,
        ),
    ]

    explanation = (
        f"Risk score {total_score}/100 ({level.value}) assigned across {len(clusters)} deduplicated "
        f"correlation cluster(s) representing {len(evidence)} evidence item(s). "
        f"Distinction: {confirmed_count} confirmed fact(s), {reported_count} reported claim(s), "
        f"{unverified_count} unverified indicator(s). Missing evidence is never treated as proof of safety."
    )

    return RiskAssessment(
        score=total_score,
        level=level,
        explanation=explanation,
        confirmed_facts_count=confirmed_count,
        reported_claims_count=reported_count,
        unverified_indicators_count=unverified_count,
        evidence_gaps=evidence_gaps,
        breakdown=breakdown,
    )
