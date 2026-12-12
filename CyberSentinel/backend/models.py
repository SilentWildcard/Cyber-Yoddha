"""Pydantic models and input validators for CyberSentinel (CyberYoddha)."""

from __future__ import annotations

import ipaddress
import re
from enum import Enum
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator, model_validator


CVE_REGEX = re.compile(r"^CVE-(1999|20\d{2})-\d{4,}$", re.IGNORECASE)
DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


class IndicatorType(str, Enum):
    DOMAIN = "domain"
    CVE = "cve"
    IP = "ip"
    URL = "url"


class OperatingMode(str, Enum):
    DEMO_MODE = "DEMO_MODE"
    LIVE_INTELLIGENCE_MODE = "LIVE_INTELLIGENCE_MODE"


class EvidenceClaimStatus(str, Enum):
    CONFIRMED_FACT = "CONFIRMED_FACT"
    REPORTED_CLAIM = "REPORTED_CLAIM"
    UNVERIFIED_INDICATOR = "UNVERIFIED_INDICATOR"


class ConfidenceLevel(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


def _looks_like_bare_url(value: str) -> bool:
    if "/" not in value or value.startswith(("/", "http://", "https://")):
        return False
    host_part = value.split("/", 1)[0].split(":", 1)[0]
    if DOMAIN_REGEX.match(host_part):
        return True
    try:
        ipaddress.ip_address(host_part)
        return True
    except ValueError:
        return False


def detect_indicator_type(raw_value: str) -> IndicatorType:
    """Detect indicator type from a validated or candidate indicator string."""
    value = raw_value.strip()
    if CVE_REGEX.match(value):
        return IndicatorType.CVE
    if value.lower().startswith(("http://", "https://")) or _looks_like_bare_url(value):
        return IndicatorType.URL
    try:
        ipaddress.ip_address(value)
        return IndicatorType.IP
    except ValueError:
        pass
    if DOMAIN_REGEX.match(value):
        return IndicatorType.DOMAIN
    raise ValueError(
        "Indicator must be a valid domain name, CVE identifier (e.g. CVE-2024-3400), "
        "IPv4/IPv6 address, or http(s) URL."
    )


def validate_indicator_value(value: str, expected_type: Optional[IndicatorType] = None) -> tuple[str, IndicatorType]:
    """Normalize and validate an indicator against strict passive-intel format rules."""
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Indicator cannot be empty.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("Indicator must not contain whitespace.")
    if len(cleaned) > 512:
        raise ValueError("Indicator exceeds maximum allowed length (512 characters).")

    if expected_type is None:
        detected = detect_indicator_type(cleaned)
        target_type = detected
    else:
        target_type = expected_type

    if target_type == IndicatorType.CVE:
        if not CVE_REGEX.match(cleaned):
            raise ValueError("Invalid CVE format. Expected CVE-YYYY-NNNN+ (e.g. CVE-2024-3400).")
        return cleaned.upper(), IndicatorType.CVE

    if target_type == IndicatorType.IP:
        try:
            ip_obj = ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise ValueError("Invalid IPv4 or IPv6 address.") from exc
        return str(ip_obj), IndicatorType.IP

    if target_type == IndicatorType.URL:
        candidate = cleaned if cleaned.lower().startswith(("http://", "https://")) else f"https://{cleaned}"
        parsed = urlparse(candidate)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            raise ValueError("Invalid URL. Must include http:// or https:// and a valid host.")
        hostname = parsed.hostname or ""
        is_valid_host = bool(DOMAIN_REGEX.match(hostname))
        if not is_valid_host:
            try:
                ipaddress.ip_address(hostname)
                is_valid_host = True
            except ValueError:
                is_valid_host = False
        if not is_valid_host:
            raise ValueError("URL host must be a valid domain name or IP address.")
        return candidate, IndicatorType.URL

    if target_type == IndicatorType.DOMAIN:
        # Also allow extracting host cleanly if user pasted https://domain.com with Domain selected
        if cleaned.lower().startswith(("http://", "https://")):
            parsed = urlparse(cleaned)
            cleaned = parsed.hostname or cleaned
        normalized = cleaned.lower().rstrip(".")
        if not DOMAIN_REGEX.match(normalized):
            raise ValueError("Invalid domain name format (e.g. example.com).")
        return normalized, IndicatorType.DOMAIN

    raise ValueError("Unsupported indicator type.")


class InvestigationRequest(BaseModel):
    indicator: str = Field(..., min_length=2, max_length=512)
    indicator_type: Optional[IndicatorType] = None
    analyst_notes: Optional[str] = Field(default=None, max_length=1000)

    @field_validator("indicator")
    @classmethod
    def strip_indicator(cls, v: str) -> str:
        return v.strip()

    @model_validator(mode="after")
    def validate_pair(self) -> "InvestigationRequest":
        normalized, resolved_type = validate_indicator_value(self.indicator, self.indicator_type)
        self.indicator = normalized
        self.indicator_type = resolved_type
        return self


class SourceCheck(BaseModel):
    adapter_id: str
    source_name: str
    base_url: str
    status: str
    findings_count: int = 0
    mode: OperatingMode
    note: Optional[str] = None


class EvidenceItem(BaseModel):
    id: str
    title: str
    description: str
    source_name: str
    source_url: str
    published_at: Optional[str] = None
    category: str
    confidence: ConfidenceLevel
    claim_status: EvidenceClaimStatus
    relevance: str
    relevance_score: float = Field(..., ge=0.0, le=1.0)
    source_reliability: float = Field(..., ge=0.0, le=1.0)
    recency_score: float = Field(..., ge=0.0, le=1.0)
    correlation_group_id: str
    is_demo: bool = False


class RelatedVulnerability(BaseModel):
    cve_id: str
    title: str
    cvss_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    kev_listed: bool = False
    summary: str
    source_url: str
    published_at: Optional[str] = None
    claim_status: EvidenceClaimStatus
    is_demo: bool = False


class CorrelationCluster(BaseModel):
    cluster_id: str
    incident_topic: str
    primary_source: str
    supporting_sources: List[str]
    evidence_ids: List[str]
    corroborated_count: int
    deduplicated_weight_note: str
    claim_status: EvidenceClaimStatus


class RiskBreakdownFactor(BaseModel):
    factor: str
    weight: int
    raw_score: float
    weighted_points: float
    rationale: str


class RiskAssessment(BaseModel):
    score: int = Field(..., ge=0, le=100)
    level: RiskLevel
    explanation: str
    confirmed_facts_count: int
    reported_claims_count: int
    unverified_indicators_count: int
    evidence_gaps: List[str]
    breakdown: List[RiskBreakdownFactor]


class InvestigationResult(BaseModel):
    id: str
    indicator: str
    indicator_type: IndicatorType
    mode: OperatingMode
    mode_label: str
    status: str
    created_at: str
    completed_at: str
    analyst_notes: Optional[str] = None
    queries_executed: List[str]
    sources_checked: List[SourceCheck]
    risk_assessment: RiskAssessment
    evidence: List[EvidenceItem]
    correlation_clusters: List[CorrelationCluster]
    related_vulnerabilities: List[RelatedVulnerability]
    recommendations: List[str]
    summary: str
    is_demo_preset: bool = False


class InvestigationHistoryItem(BaseModel):
    id: str
    indicator: str
    indicator_type: IndicatorType
    mode: OperatingMode
    risk_score: int
    risk_level: RiskLevel
    evidence_count: int
    vulnerabilities_count: int
    sources_analyzed_count: int
    created_at: str
    is_demo_preset: bool = False


class OverviewMetrics(BaseModel):
    total_investigations: int
    threats_identified: int
    high_risk_findings: int
    sources_analyzed: int
    severity_distribution: Dict[str, int]
    recent_activity: List[InvestigationHistoryItem]
    mode: OperatingMode
    tinyfish_configured: bool


class ThreatReport(BaseModel):
    report_id: str
    investigation_id: str
    generated_at: str
    mode: OperatingMode
    mode_notice: str
    investigation_summary: str
    investigated_indicator: Dict[str, Any]
    overall_risk_assessment: RiskAssessment
    key_findings: List[Dict[str, Any]]
    related_cves_or_threat_intel: List[RelatedVulnerability]
    supporting_evidence: List[EvidenceItem]
    source_references: List[Dict[str, str]]
    confidence_and_limitations: Dict[str, Any]
    defensive_recommendations: List[str]
