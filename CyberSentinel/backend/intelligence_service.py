"""Passive threat intelligence orchestration, source adapters, and correlation."""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse

import httpx

from models import (
    ConfidenceLevel,
    CorrelationCluster,
    EvidenceClaimStatus,
    EvidenceItem,
    IndicatorType,
    InvestigationResult,
    OperatingMode,
    RelatedVulnerability,
    SourceCheck,
)
from risk_engine import calculate_risk_assessment
from tinyfish_service import TinyFishClient, TinyFishFinding


THREAT_SOURCE_ADAPTERS: List[Dict[str, str]] = [
    {
        "adapter_id": "cisa_kev",
        "source_name": "CISA Known Exploited Vulnerabilities Catalog",
        "base_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "category": "KEV Catalog",
        "reliability": "0.98",
    },
    {
        "adapter_id": "nist_nvd",
        "source_name": "NIST National Vulnerability Database",
        "base_url": "https://nvd.nist.gov/",
        "category": "NVD Advisory",
        "reliability": "0.96",
    },
    {
        "adapter_id": "mitre_attack",
        "source_name": "MITRE ATT&CK",
        "base_url": "https://attack.mitre.org/",
        "category": "MITRE ATT&CK",
        "reliability": "0.95",
    },
    {
        "adapter_id": "vendor_advisories",
        "source_name": "Official Cybersecurity Vendor Advisories",
        "base_url": "https://msrc.microsoft.com/update-guide/",
        "category": "Vendor Advisory",
        "reliability": "0.93",
    },
    {
        "adapter_id": "security_research",
        "source_name": "Public Security Research Publications",
        "base_url": "https://www.cisa.gov/news-events/cybersecurity-advisories",
        "category": "Threat Research",
        "reliability": "0.80",
    },
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def build_research_queries(indicator: str, indicator_type: IndicatorType) -> List[str]:
    """Form passive defensive research queries tailored to the indicator type."""
    if indicator_type == IndicatorType.CVE:
        return [
            f"{indicator} site:nvd.nist.gov CVSS advisory",
            f"{indicator} site:cisa.gov known exploited vulnerabilities",
            f"{indicator} official vendor security advisory patch mitigation",
            f"{indicator} MITRE ATT&CK exploitation technique threat research",
        ]
    if indicator_type == IndicatorType.DOMAIN:
        return [
            f'"{indicator}" passive threat intelligence malware phishing advisory',
            f'"{indicator}" CISA security advisory or abuse report',
            f'"{indicator}" related CVE exploitation campaign MITRE ATT&CK',
        ]
    if indicator_type == IndicatorType.IP:
        return [
            f'"{indicator}" passive threat intelligence C2 botnet scanner report',
            f'"{indicator}" security research IOC advisory',
            f'"{indicator}" associated vulnerability exploitation campaign',
        ]
    # URL
    parsed = urlparse(indicator)
    host = parsed.hostname or indicator
    return [
        f'"{indicator}" malware distribution phishing URL threat research',
        f'"{host}" passive infrastructure reputation security advisory',
        f'"{host}" MITRE ATT&CK delivery or command-and-control campaign',
    ]


def _classify_claim_status(source_name: str, category: str, confidence: ConfidenceLevel) -> EvidenceClaimStatus:
    lower_src = f"{source_name} {category}".lower()
    if any(k in lower_src for k in ("cisa", "nist", "nvd", "kev", "vendor advisory", "psirt", "msrc", "rdap", "google public dns")):
        return EvidenceClaimStatus.CONFIRMED_FACT
    if confidence == ConfidenceLevel.LOW or "unverified" in lower_src:
        return EvidenceClaimStatus.UNVERIFIED_INDICATOR
    return EvidenceClaimStatus.REPORTED_CLAIM


def _recency_from_date(published_at: Optional[str]) -> float:
    if not published_at:
        return 0.5
    dt: Optional[datetime] = None
    cleaned = published_at.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(cleaned[:19] if len(cleaned) >= 19 else cleaned)
    except ValueError:
        for fmt in ("%b %d, %Y", "%B %d, %Y", "%Y-%m-%d", "%m/%d/%Y"):
            try:
                dt = datetime.strptime(published_at.strip(), fmt)
                break
            except ValueError:
                continue
    if dt is None:
        return 0.5
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    days_old = max(0, (datetime.now(timezone.utc) - dt).days)
    if days_old <= 30:
        return 0.98
    if days_old <= 180:
        return 0.85
    if days_old <= 365:
        return 0.72
    if days_old <= 730:
        return 0.55
    return 0.40


def correlate_evidence(evidence: List[EvidenceItem]) -> List[CorrelationCluster]:
    """Group findings sharing the same underlying incident so duplicates are not double-counted."""
    grouped: Dict[str, List[EvidenceItem]] = {}
    for item in evidence:
        grouped.setdefault(item.correlation_group_id, []).append(item)

    clusters: List[CorrelationCluster] = []
    for group_id, items in grouped.items():
        # Order primary source first: CONFIRMED_FACT > REPORTED_CLAIM > UNVERIFIED_INDICATOR
        priority = {
            EvidenceClaimStatus.CONFIRMED_FACT: 0,
            EvidenceClaimStatus.REPORTED_CLAIM: 1,
            EvidenceClaimStatus.UNVERIFIED_INDICATOR: 2,
        }
        sorted_items = sorted(items, key=lambda i: (priority[i.claim_status], -i.source_reliability))
        primary = sorted_items[0]
        supporting = [i.source_name for i in sorted_items[1:]]
        note = (
            "Independent primary finding."
            if len(sorted_items) == 1
            else f"{len(sorted_items)} sources reference the same underlying incident; counted once in risk scoring to prevent duplicate amplification."
        )
        clusters.append(
            CorrelationCluster(
                cluster_id=group_id,
                incident_topic=primary.title,
                primary_source=primary.source_name,
                supporting_sources=supporting,
                evidence_ids=[i.id for i in sorted_items],
                corroborated_count=len(sorted_items),
                deduplicated_weight_note=note,
                claim_status=primary.claim_status,
            )
        )
    return clusters


def _build_demo_dataset(indicator: str, indicator_type: IndicatorType) -> Tuple[List[EvidenceItem], List[RelatedVulnerability], List[str]]:
    """Return clearly labelled DEMO MODE sample intelligence.

    Never claims sample data is live intelligence. Uses well-documented public reference
    scenarios for demonstration presets and conservative unverified/sample handling
    for arbitrary indicators when TinyFish API credentials are absent.
    """
    upper = indicator.upper()
    lower = indicator.lower()

    # Built-in Demo Preset 1: CVE-2024-3400 (Well-known CISA KEV vulnerability for presentation demo)
    if indicator_type == IndicatorType.CVE and upper == "CVE-2024-3400":
        evidence = [
            EvidenceItem(
                id="ev-demo-3400-1",
                title="[DEMO SAMPLE] CISA KEV Entry: PAN-OS GlobalProtect Command Injection",
                description=(
                    "DEMO MODE SAMPLE: CVE-2024-3400 is listed in the CISA Known Exploited Vulnerabilities Catalog "
                    "as an OS command injection vulnerability in Palo Alto Networks PAN-OS GlobalProtect feature "
                    "subjected to active exploitation."
                ),
                source_name="CISA Known Exploited Vulnerabilities Catalog",
                source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                published_at="2024-04-12T00:00:00Z",
                category="KEV Catalog",
                confidence=ConfidenceLevel.HIGH,
                claim_status=EvidenceClaimStatus.CONFIRMED_FACT,
                relevance="Direct match to CVE-2024-3400",
                relevance_score=1.0,
                source_reliability=0.98,
                recency_score=0.78,
                correlation_group_id="cluster-cve-2024-3400-core",
                is_demo=True,
            ),
            EvidenceItem(
                id="ev-demo-3400-2",
                title="[DEMO SAMPLE] NVD Advisory Record for CVE-2024-3400 (CVSS 10.0)",
                description=(
                    "DEMO MODE SAMPLE: NIST NVD records CVE-2024-3400 with CVSS v3.1 base score 10.0 (Critical), "
                    "allowing an unauthenticated attacker to execute arbitrary code with root privileges on the firewall."
                ),
                source_name="NIST National Vulnerability Database",
                source_url="https://nvd.nist.gov/vuln/detail/CVE-2024-3400",
                published_at="2024-04-12T00:00:00Z",
                category="NVD Advisory",
                confidence=ConfidenceLevel.HIGH,
                claim_status=EvidenceClaimStatus.CONFIRMED_FACT,
                relevance="Direct match to CVE-2024-3400",
                relevance_score=1.0,
                source_reliability=0.96,
                recency_score=0.78,
                correlation_group_id="cluster-cve-2024-3400-core",
                is_demo=True,
            ),
            EvidenceItem(
                id="ev-demo-3400-3",
                title="[DEMO SAMPLE] Vendor Security Advisory & Remediation Guidance (PAN-SA-2024-0015)",
                description=(
                    "DEMO MODE SAMPLE: Official Palo Alto Networks advisory documents affected PAN-OS 10.2, 11.0, and 11.1 "
                    "versions with GlobalProtect gateway/portal enabled, fixed releases, and Threat Prevention signatures."
                ),
                source_name="Official Cybersecurity Vendor Advisories",
                source_url="https://security.paloaltonetworks.com/CVE-2024-3400",
                published_at="2024-04-14T00:00:00Z",
                category="Vendor Advisory",
                confidence=ConfidenceLevel.HIGH,
                claim_status=EvidenceClaimStatus.CONFIRMED_FACT,
                relevance="Direct vendor remediation reference",
                relevance_score=0.96,
                source_reliability=0.95,
                recency_score=0.78,
                correlation_group_id="cluster-cve-2024-3400-core",
                is_demo=True,
            ),
            EvidenceItem(
                id="ev-demo-3400-4",
                title="[DEMO SAMPLE] MITRE ATT&CK Mapping: Exploit Public-Facing Application (T1190)",
                description=(
                    "DEMO MODE SAMPLE: Threat research maps observed exploitation to MITRE ATT&CK T1190 (Exploit "
                    "Public-Facing Application) followed by T1059 (Command and Scripting Interpreter) for post-exploitation persistence."
                ),
                source_name="MITRE ATT&CK",
                source_url="https://attack.mitre.org/techniques/T1190/",
                published_at="2024-04-15T00:00:00Z",
                category="MITRE ATT&CK",
                confidence=ConfidenceLevel.HIGH,
                claim_status=EvidenceClaimStatus.REPORTED_CLAIM,
                relevance="Mapped adversary TTPs for CVE-2024-3400",
                relevance_score=0.92,
                source_reliability=0.94,
                recency_score=0.76,
                correlation_group_id="cluster-cve-2024-3400-ttps",
                is_demo=True,
            ),
            EvidenceItem(
                id="ev-demo-3400-5",
                title="[DEMO SAMPLE] Security Research Analysis of Operation MidnightEclipse",
                description=(
                    "DEMO MODE SAMPLE: Public threat research describes post-exploitation python backdoor staging "
                    "associated with CVE-2024-3400 exploitation prior to hotfix release."
                ),
                source_name="Public Security Research Publications",
                source_url="https://www.cisa.gov/news-events/cybersecurity-advisories",
                published_at="2024-04-16T00:00:00Z",
                category="Threat Research",
                confidence=ConfidenceLevel.MEDIUM,
                claim_status=EvidenceClaimStatus.REPORTED_CLAIM,
                relevance="Campaign attribution & TTP corroboration",
                relevance_score=0.88,
                source_reliability=0.82,
                recency_score=0.76,
                correlation_group_id="cluster-cve-2024-3400-ttps",
                is_demo=True,
            ),
        ]
        vulns = [
            RelatedVulnerability(
                cve_id="CVE-2024-3400",
                title="Palo Alto Networks PAN-OS GlobalProtect OS Command Injection",
                cvss_score=10.0,
                kev_listed=True,
                summary="Unauthenticated arbitrary file creation and command injection with root privileges in vulnerable PAN-OS configurations.",
                source_url="https://nvd.nist.gov/vuln/detail/CVE-2024-3400",
                published_at="2024-04-12T00:00:00Z",
                claim_status=EvidenceClaimStatus.CONFIRMED_FACT,
                is_demo=True,
            )
        ]
        recs = [
            "Immediately verify PAN-OS firewall inventory and upgrade to patched versions specified in PAN-SA-2024-0015.",
            "Enable Threat Prevention signatures (ID 95187) or follow vendor mitigation guidance if maintenance window is delayed.",
            "Audit perimeter firewall logs and configuration backups for unauthorized artifacts referenced in CISA advisories.",
            "Isolate management interfaces from untrusted networks and rotate device credentials if compromise indicators appear.",
        ]
        return evidence, vulns, recs

    # Built-in Demo Preset 2: Suspicious domain / URL / IP demonstration scenarios (RFC-safe .example / RFC 5737)
    if indicator_type == IndicatorType.DOMAIN and lower in {"cdn-auth-sync.example", "update-telemetry-node.example"}:
        evidence = [
            EvidenceItem(
                id="ev-demo-dom-1",
                title=f"[DEMO SAMPLE] Phishing & Credential-Harvesting Infrastructure Report for {indicator}",
                description=(
                    f"DEMO MODE SAMPLE: Simulated threat research report flags {indicator} as a lookalike authentication "
                    "relay domain observed delivering obfuscated JavaScript credential harvesters."
                ),
                source_name="Public Security Research Publications",
                source_url="https://www.cisa.gov/news-events/cybersecurity-advisories",
                published_at=utc_now_iso(),
                category="Threat Research",
                confidence=ConfidenceLevel.HIGH,
                claim_status=EvidenceClaimStatus.REPORTED_CLAIM,
                relevance="Direct match to investigated domain",
                relevance_score=0.95,
                source_reliability=0.82,
                recency_score=0.98,
                correlation_group_id="cluster-demo-domain-phish",
                is_demo=True,
            ),
            EvidenceItem(
                id="ev-demo-dom-2",
                title="[DEMO SAMPLE] MITRE ATT&CK T1566 / T1583.001 Infrastructure Staging Pattern",
                description=(
                    "DEMO MODE SAMPLE: Domain naming pattern and reported relay behavior align with MITRE ATT&CK "
                    "Acquire Infrastructure: Domains (T1583.001) supporting Phishing (T1566)."
                ),
                source_name="MITRE ATT&CK",
                source_url="https://attack.mitre.org/techniques/T1583/001/",
                published_at=utc_now_iso(),
                category="MITRE ATT&CK",
                confidence=ConfidenceLevel.MEDIUM,
                claim_status=EvidenceClaimStatus.REPORTED_CLAIM,
                relevance="Behavioral TTP correlation",
                relevance_score=0.84,
                source_reliability=0.94,
                recency_score=0.92,
                correlation_group_id="cluster-demo-domain-phish",
                is_demo=True,
            ),
            EvidenceItem(
                id="ev-demo-dom-3",
                title="[DEMO SAMPLE] Unverified Passive DNS Rapid-Rotation Signal",
                description=(
                    f"DEMO MODE SAMPLE: Unverified community indicator notes newly observed resolution shifts for {indicator}; "
                    "requires live DNS/WHOIS verification via TinyFish API before automated permanent blocking."
                ),
                source_name="Public Security Research Publications",
                source_url="https://attack.mitre.org/",
                published_at=utc_now_iso(),
                category="Threat Research",
                confidence=ConfidenceLevel.LOW,
                claim_status=EvidenceClaimStatus.UNVERIFIED_INDICATOR,
                relevance="Unverified infrastructure telemetry",
                relevance_score=0.65,
                source_reliability=0.55,
                recency_score=0.95,
                correlation_group_id="cluster-demo-domain-pdns",
                is_demo=True,
            ),
        ]
        recs = [
            f"Place {indicator} in DNS sinkhole/watchlist monitoring and inspect proxy logs for historical outbound lookups.",
            "Alert identity/IAM teams to audit recent sign-ins from users who accessed the domain.",
            "Enable LIVE INTELLIGENCE MODE with TINYFISH_API_KEY to verify live registrar, advisory, and URL reputation feeds.",
        ]
        return evidence, [], recs

    if indicator_type == IndicatorType.IP and indicator in {"198.51.100.42", "203.0.113.77"}:
        evidence = [
            EvidenceItem(
                id="ev-demo-ip-1",
                title=f"[DEMO SAMPLE] C2 & Automated Exploit Relay Observation for {indicator}",
                description=(
                    f"DEMO MODE SAMPLE: Simulated advisory (RFC 5737 documentation IP) correlates {indicator} with "
                    "automated scanning and secondary payload staging targeting exposed edge appliances."
                ),
                source_name="Public Security Research Publications",
                source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                published_at=utc_now_iso(),
                category="Threat Research",
                confidence=ConfidenceLevel.HIGH,
                claim_status=EvidenceClaimStatus.REPORTED_CLAIM,
                relevance="Direct IP match in sample threat feed",
                relevance_score=0.92,
                source_reliability=0.84,
                recency_score=0.96,
                correlation_group_id="cluster-demo-ip-c2",
                is_demo=True,
            ),
            EvidenceItem(
                id="ev-demo-ip-2",
                title="[DEMO SAMPLE] MITRE ATT&CK T1071 Application Layer Protocol C2 Pattern",
                description=(
                    "DEMO MODE SAMPLE: Observed HTTPS beaconing patterns correspond to MITRE ATT&CK T1071.001 "
                    "(Web Protocols) used to blend command-and-control traffic with normal egress."
                ),
                source_name="MITRE ATT&CK",
                source_url="https://attack.mitre.org/techniques/T1071/001/",
                published_at=utc_now_iso(),
                category="MITRE ATT&CK",
                confidence=ConfidenceLevel.MEDIUM,
                claim_status=EvidenceClaimStatus.REPORTED_CLAIM,
                relevance="TTP alignment with observed network activity",
                relevance_score=0.80,
                source_reliability=0.93,
                recency_score=0.90,
                correlation_group_id="cluster-demo-ip-c2",
                is_demo=True,
            ),
        ]
        recs = [
            f"Search SIEM, firewall, and NetFlow logs for any egress sessions to {indicator}.",
            "Review perimeter appliances for unpatched internet-facing services and enforce strict egress allowlisting.",
            "Configure TINYFISH_API_KEY to query live threat research and public reputation sources.",
        ]
        return evidence, [], recs

    if indicator_type == IndicatorType.URL and "cdn-auth-sync.example" in lower:
        evidence = [
            EvidenceItem(
                id="ev-demo-url-1",
                title=f"[DEMO SAMPLE] Suspicious Remote Script Hosting URL: {indicator}",
                description=(
                    "DEMO MODE SAMPLE: Sample intelligence flags this URL path as serving an unauthorized authentication "
                    "script mimic associated with credential interception."
                ),
                source_name="Public Security Research Publications",
                source_url="https://attack.mitre.org/techniques/T1059/007/",
                published_at=utc_now_iso(),
                category="Threat Research",
                confidence=ConfidenceLevel.MEDIUM,
                claim_status=EvidenceClaimStatus.REPORTED_CLAIM,
                relevance="Direct URL match in sample dataset",
                relevance_score=0.90,
                source_reliability=0.80,
                recency_score=0.95,
                correlation_group_id="cluster-demo-url-script",
                is_demo=True,
            )
        ]
        recs = [
            "Block the specific URL path at secure web gateway (SWG) / proxy controls.",
            "Inspect endpoint browser telemetry for script execution or token theft artifacts.",
            "Connect TinyFish API credentials for live URL reputation & advisory extraction.",
        ]
        return evidence, [], recs

    # For any other user-submitted indicator in DEMO MODE:
    # Do NOT fabricate fake CVE numbers, fake breaches, or fake vendor advisories.
    # Instead, honestly return an unverified demo-mode baseline note + official lookup pointers.
    if indicator_type == IndicatorType.CVE:
        evidence = [
            EvidenceItem(
                id=f"ev-demo-{uuid.uuid4().hex[:8]}",
                title=f"[DEMO MODE] Live NVD/KEV Query Deferred for {upper}",
                description=(
                    f"DEMO MODE is active (TINYFISH_API_KEY not set). CyberSentinel did not fabricate CVE details "
                    f"for {upper}. Configure TinyFish API credentials to retrieve live NVD CVSS metrics, CISA KEV status, "
                    "and official vendor advisories."
                ),
                source_name="NIST National Vulnerability Database",
                source_url=f"https://nvd.nist.gov/vuln/detail/{upper}",
                published_at=None,
                category="NVD Advisory",
                confidence=ConfidenceLevel.LOW,
                claim_status=EvidenceClaimStatus.UNVERIFIED_INDICATOR,
                relevance="Pending live verification",
                relevance_score=0.25,
                source_reliability=0.50,
                recency_score=0.40,
                correlation_group_id=f"cluster-unverified-{lower}",
                is_demo=True,
            )
        ]
        recs = [
            f"Verify {upper} directly in NVD (https://nvd.nist.gov/vuln/detail/{upper}) and the CISA KEV catalog.",
            "Add TINYFISH_API_KEY in backend/.env to enable automated live extraction across NVD, CISA, MITRE, and vendor advisories.",
        ]
        return evidence, [], recs

    # Arbitrary domain / IP / URL in DEMO MODE -> zero fabricated threat claims, honest evidence gap
    recs = [
        f"No pre-loaded demo threat match exists for {indicator}; verify via live TinyFish API or internal SIEM/EDR telemetry.",
        "Do not assume missing evidence in DEMO MODE indicates the indicator is safe.",
        "Configure TINYFISH_API_KEY in backend/.env to transition to LIVE INTELLIGENCE MODE.",
    ]
    return [], [], recs


async def _fetch_public_passive_intel(
    indicator: str,
    indicator_type: IndicatorType,
) -> List[TinyFishFinding]:
    """Query fast, unauthenticated passive public security & OSINT JSON endpoints."""
    findings: List[TinyFishFinding] = []
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        if indicator_type == IndicatorType.CVE:
            cve_id = indicator.upper()
            nvd_task = client.get(
                f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={quote(cve_id)}"
            )
            kev_task = client.get(
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
            )
            nvd_resp, kev_resp = await asyncio.gather(nvd_task, kev_task, return_exceptions=True)

            if isinstance(nvd_resp, httpx.Response) and nvd_resp.status_code == 200:
                try:
                    data = nvd_resp.json()
                    vulns = data.get("vulnerabilities") or []
                    if vulns:
                        cve_obj = vulns[0].get("cve", {})
                        descs = cve_obj.get("descriptions") or []
                        en_desc = next((d.get("value") for d in descs if d.get("lang") == "en"), "")
                        metrics = cve_obj.get("metrics") or {}
                        cvss_score = None
                        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                            arr = metrics.get(metric_key)
                            if isinstance(arr, list) and arr:
                                cvss_score = arr[0].get("cvssData", {}).get("baseScore")
                                if cvss_score is not None:
                                    break
                        findings.append(
                            TinyFishFinding(
                                title=f"NIST NVD 2.0 Record: {cve_id}" + (f" (CVSS {cvss_score})" if cvss_score is not None else ""),
                                description=en_desc or f"Official NVD record for {cve_id}.",
                                source_name="NIST National Vulnerability Database",
                                source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                                published_at=cve_obj.get("published"),
                                category="NVD Advisory",
                                confidence="HIGH",
                                relevance=f"Direct NVD API match for {cve_id}",
                                raw_metadata={"cvss_score": cvss_score},
                            )
                        )
                except Exception:
                    pass

            if isinstance(kev_resp, httpx.Response) and kev_resp.status_code == 200:
                try:
                    kev_data = kev_resp.json()
                    for entry in kev_data.get("vulnerabilities", []):
                        if str(entry.get("cveID", "")).upper() == cve_id:
                            findings.append(
                                TinyFishFinding(
                                    title=f"CISA KEV Catalog: {entry.get('vulnerabilityName', cve_id)}",
                                    description=(
                                        f"{entry.get('shortDescription', '')} "
                                        f"Vendor/Product: {entry.get('vendorProject', '')} {entry.get('product', '')}. "
                                        f"Required Action: {entry.get('requiredAction', '')} (Due: {entry.get('dueDate', 'N/A')})."
                                    ).strip(),
                                    source_name="CISA Known Exploited Vulnerabilities Catalog",
                                    source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                                    published_at=entry.get("dateAdded"),
                                    category="KEV Catalog",
                                    confidence="HIGH",
                                    relevance=f"Direct CISA KEV match for {cve_id}",
                                    raw_metadata={"kev_listed": True, "ransomware": entry.get("knownRansomwareCampaignUse")},
                                )
                            )
                            break
                except Exception:
                    pass
            return findings

        # Domain / URL / IP
        host = urlparse(indicator).hostname if indicator_type == IndicatorType.URL else indicator
        host = (host or indicator).lower()

        if indicator_type in {IndicatorType.DOMAIN, IndicatorType.URL}:
            rdap_url = f"https://rdap.org/domain/{quote(host)}"
            doh_url = f"https://dns.google/resolve?name={quote(host)}&type=A"
            urlscan_q = f'domain:{host}'
            tasks = [
                client.get(rdap_url),
                client.get(doh_url),
                client.get(f"https://urlscan.io/api/v1/search/?q={quote(urlscan_q)}&size=5"),
            ]
            rdap_resp, doh_resp, urlscan_resp = await asyncio.gather(*tasks, return_exceptions=True)

            if isinstance(rdap_resp, httpx.Response) and rdap_resp.status_code == 200:
                try:
                    rdap = rdap_resp.json()
                    events = {ev.get("eventAction"): ev.get("eventDate") for ev in rdap.get("events", []) if isinstance(ev, dict)}
                    statuses = ", ".join(rdap.get("status", [])[:4]) or "active"
                    reg_date = events.get("registration")
                    exp_date = events.get("expiration")
                    registrar = ""
                    for ent in rdap.get("entities", []):
                        if "registrar" in (ent.get("roles") or []):
                            vcard = ent.get("vcardArray") or []
                            if len(vcard) > 1:
                                for item in vcard[1]:
                                    if isinstance(item, list) and item[0] == "fn":
                                        registrar = str(item[3])
                                        break
                    findings.append(
                        TinyFishFinding(
                            title=f"RDAP Registration Record: {host}",
                            description=(
                                f"Domain status: {statuses}. "
                                f"{f'Registrar: {registrar}. ' if registrar else ''}"
                                f"Registered: {reg_date or 'N/A'}, Expires: {exp_date or 'N/A'}."
                            ),
                            source_name="ICANN RDAP Registry",
                            source_url=rdap_url,
                            published_at=events.get("last changed") or reg_date,
                            category="Domain Registration",
                            confidence="HIGH",
                            relevance="Baseline domain registration record",
                        )
                    )
                except Exception:
                    pass

            if isinstance(doh_resp, httpx.Response) and doh_resp.status_code == 200:
                try:
                    doh = doh_resp.json()
                    answers = [a.get("data") for a in doh.get("Answer", []) if a.get("type") == 1]
                    if answers:
                        findings.append(
                            TinyFishFinding(
                                title=f"Passive DNS A-Record Resolution: {host}",
                                description=f"Resolved IPv4 address(es): {', '.join(answers[:5])} (DNS status={doh.get('Status')}).",
                                source_name="Google Public DNS (DoH)",
                                source_url=doh_url,
                                published_at=utc_now_iso(),
                                category="Passive DNS",
                                confidence="HIGH",
                                relevance="Baseline passive DNS resolution",
                            )
                        )
                except Exception:
                    pass

            if isinstance(urlscan_resp, httpx.Response) and urlscan_resp.status_code == 200:
                try:
                    us = urlscan_resp.json()
                    results = us.get("results") or []
                    if results:
                        malicious_hits = [
                            r for r in results
                            if (r.get("verdicts") or {}).get("overall", {}).get("malicious")
                            or ((r.get("verdicts") or {}).get("overall", {}).get("score") or 0) > 0
                        ]
                        sample = malicious_hits[0] if malicious_hits else results[0]
                        page = sample.get("page") or {}
                        task_info = sample.get("task") or {}
                        verdict = (sample.get("verdicts") or {}).get("overall") or {}
                        is_mal = bool(malicious_hits)
                        report_url = sample.get("result") or f"https://urlscan.io/search/#{quote(urlscan_q)}"
                        findings.append(
                            TinyFishFinding(
                                title=(
                                    f"URLscan.io Malicious Verdict for {host}"
                                    if is_mal
                                    else f"URLscan.io Public Scan History for {host} ({len(results)} recent scan(s))"
                                ),
                                description=(
                                    f"URLscan observed page {page.get('url', host)} (IP: {page.get('ip', 'N/A')}, "
                                    f"ASN: {page.get('asnname', 'N/A')}). Overall score: {verdict.get('score', 0)}, "
                                    f"verdict={'malicious_flagged' if is_mal else 'clean'}, tags={verdict.get('tags', [])}."
                                ),
                                source_name="Public Security Research Publications",
                                source_url=report_url,
                                published_at=task_info.get("time"),
                                category="Threat Research" if is_mal else "Baseline Reputation",
                                confidence="HIGH" if is_mal else "MEDIUM",
                                relevance="Malicious URLscan verdict" if is_mal else "Baseline URLscan scan history (clean)",
                            )
                        )
                except Exception:
                    pass

        elif indicator_type == IndicatorType.IP:
            rdap_ip_url = f"https://rdap.org/ip/{quote(host)}"
            urlscan_q = f"page.ip:{host}"
            rdap_resp, urlscan_resp = await asyncio.gather(
                client.get(rdap_ip_url),
                client.get(f"https://urlscan.io/api/v1/search/?q={quote(urlscan_q)}&size=5"),
                return_exceptions=True,
            )
            if isinstance(rdap_resp, httpx.Response) and rdap_resp.status_code == 200:
                try:
                    rdap = rdap_resp.json()
                    findings.append(
                        TinyFishFinding(
                            title=f"RDAP IP Network Allocation: {host}",
                            description=(
                                f"Network: {rdap.get('name', 'N/A')} ({rdap.get('startAddress', '')} - {rdap.get('endAddress', '')}), "
                                f"Country: {rdap.get('country', 'N/A')}."
                            ),
                            source_name="ICANN RDAP Registry",
                            source_url=rdap_ip_url,
                            published_at=utc_now_iso(),
                            category="Network Allocation",
                            confidence="HIGH",
                            relevance="Baseline IP registration record",
                        )
                    )
                except Exception:
                    pass

            if isinstance(urlscan_resp, httpx.Response) and urlscan_resp.status_code == 200:
                try:
                    us = urlscan_resp.json()
                    results = us.get("results") or []
                    if results:
                        malicious_hits = [
                            r for r in results
                            if (r.get("verdicts") or {}).get("overall", {}).get("malicious")
                        ]
                        sample = malicious_hits[0] if malicious_hits else results[0]
                        page = sample.get("page") or {}
                        is_mal = bool(malicious_hits)
                        findings.append(
                            TinyFishFinding(
                                title=(
                                    f"URLscan.io Malicious Host Activity on {host}"
                                    if is_mal
                                    else f"URLscan.io Passive Host History for {host} ({len(results)} scan(s))"
                                ),
                                description=f"Observed domain {page.get('domain', 'N/A')} hosted on {host}; verdict={'malicious_flagged' if is_mal else 'clean'}.",
                                source_name="Public Security Research Publications",
                                source_url=sample.get("result") or f"https://urlscan.io/search/#{quote(urlscan_q)}",
                                published_at=(sample.get("task") or {}).get("time"),
                                category="Threat Research" if is_mal else "Baseline Reputation",
                                confidence="HIGH" if is_mal else "MEDIUM",
                                relevance="Malicious URLscan verdict" if is_mal else "Baseline URLscan host history",
                            )
                        )
                except Exception:
                    pass

    return findings


def _convert_live_findings(
    findings: List[TinyFishFinding],
) -> Tuple[List[EvidenceItem], List[RelatedVulnerability]]:
    """Map TinyFish & passive public intel findings into EvidenceItems and RelatedVulnerabilities."""
    import re

    cve_pattern = re.compile(r"CVE-(?:1999|20\d{2})-\d{4,}", re.IGNORECASE)
    evidence: List[EvidenceItem] = []
    vulns_by_id: Dict[str, RelatedVulnerability] = {}
    baseline_cats = {"Domain Registration", "Passive DNS", "Network Allocation", "Web Content Snapshot", "Baseline Reputation"}

    for idx, f in enumerate(findings):
        try:
            conf = ConfidenceLevel(f.confidence.upper())
        except ValueError:
            conf = ConfidenceLevel.MEDIUM

        claim_status = _classify_claim_status(f.source_name, f.category, conf)
        reliability = 0.95 if claim_status == EvidenceClaimStatus.CONFIRMED_FACT else (0.78 if claim_status == EvidenceClaimStatus.REPORTED_CLAIM else 0.45)
        recency = _recency_from_date(f.published_at)
        is_baseline = f.category in baseline_cats and "suspicious" not in f.relevance.lower() and "malicious" not in f.relevance.lower()
        rel_score = 0.22 if is_baseline else 0.85

        # Correlate by extracted CVE if present, otherwise by normalized topic slug
        matched_cves = sorted({m.upper() for m in cve_pattern.findall(f"{f.title} {f.description} {f.source_url}")})
        group_key = f"cluster-cve-{matched_cves[0].lower()}" if matched_cves else f"cluster-topic-{abs(hash(f.title.lower()[:48])) % 100000}"

        ev = EvidenceItem(
            id=f"ev-live-{idx + 1}-{uuid.uuid4().hex[:6]}",
            title=f.title,
            description=f.description,
            source_name=f.source_name,
            source_url=f.source_url,
            published_at=f.published_at,
            category=f.category,
            confidence=conf,
            claim_status=claim_status,
            relevance=f.relevance,
            relevance_score=rel_score,
            source_reliability=reliability,
            recency_score=recency,
            correlation_group_id=group_key,
            is_demo=False,
        )
        evidence.append(ev)

        for cve_id in matched_cves:
            if cve_id not in vulns_by_id:
                cvss_val = f.raw_metadata.get("cvss_score")
                try:
                    cvss_float = float(cvss_val) if cvss_val is not None else None
                except (TypeError, ValueError):
                    cvss_float = None
                vulns_by_id[cve_id] = RelatedVulnerability(
                    cve_id=cve_id,
                    title=f.title,
                    cvss_score=cvss_float,
                    kev_listed="kev" in f"{f.source_name} {f.category} {f.description}".lower() or bool(f.raw_metadata.get("kev_listed")),
                    summary=f.description[:320],
                    source_url=f.source_url,
                    published_at=f.published_at,
                    claim_status=claim_status,
                    is_demo=False,
                )
            else:
                # Merge KEV flag or CVSS if a second source confirms it
                existing = vulns_by_id[cve_id]
                if "kev" in f"{f.source_name} {f.category} {f.description}".lower() or f.raw_metadata.get("kev_listed"):
                    existing.kev_listed = True
                if existing.cvss_score is None and f.raw_metadata.get("cvss_score") is not None:
                    try:
                        existing.cvss_score = float(f.raw_metadata["cvss_score"])
                    except (TypeError, ValueError):
                        pass

    return evidence, list(vulns_by_id.values())


class IntelligenceService:
    """Coordinates passive threat investigation workflow across adapters."""

    def __init__(self, tinyfish_client: TinyFishClient) -> None:
        self.tinyfish_client = tinyfish_client

    async def run_investigation(
        self,
        indicator: str,
        indicator_type: IndicatorType,
        analyst_notes: Optional[str] = None,
        is_demo_preset: bool = False,
    ) -> InvestigationResult:
        created_at = utc_now_iso()
        queries = build_research_queries(indicator, indicator_type)
        tinyfish_configured = self.tinyfish_client.is_configured()

        mode = OperatingMode.LIVE_INTELLIGENCE_MODE if tinyfish_configured else OperatingMode.DEMO_MODE
        mode_label = (
            "LIVE INTELLIGENCE MODE (TinyFish API)"
            if mode == OperatingMode.LIVE_INTELLIGENCE_MODE
            else "DEMO MODE (Sample Intelligence — TinyFish API Key Not Configured)"
        )

        live_error: Optional[str] = None
        evidence: List[EvidenceItem] = []
        related_vulns: List[RelatedVulnerability] = []
        recommendations: List[str] = []

        if mode == OperatingMode.LIVE_INTELLIGENCE_MODE:
            tf_result, passive_findings = await asyncio.gather(
                self.tinyfish_client.research(
                    indicator=indicator,
                    indicator_type=indicator_type.value,
                    queries=queries,
                    sources=THREAT_SOURCE_ADAPTERS,
                ),
                _fetch_public_passive_intel(indicator, indicator_type),
            )
            combined_findings = [*passive_findings, *tf_result.findings]
            live_error = tf_result.error if not combined_findings else None
            evidence, related_vulns = _convert_live_findings(combined_findings)
            if live_error:
                recommendations = [
                    f"Resolve TinyFish API connectivity issue ({live_error}) and re-run investigation.",
                    "Manually review CISA KEV, NIST NVD, and vendor advisories while live extraction is unavailable.",
                ]
            elif not evidence:
                recommendations = [
                    f"No threat findings were returned for {indicator}; maintain baseline monitoring.",
                    "Corroborate with internal EDR, DNS, and firewall telemetry before clearing the indicator.",
                ]
            else:
                recommendations = [
                    "Prioritize remediation for any confirmed facts, malicious verdicts, or CISA KEV-listed vulnerabilities.",
                    "Search internal telemetry (SIEM, proxy, DNS, EDR) for historical activity involving this indicator.",
                    "Validate all findings against primary vendor advisories before emergency containment changes.",
                ]
        else:
            evidence, related_vulns, recommendations = _build_demo_dataset(indicator, indicator_type)

        clusters = correlate_evidence(evidence)

        sources_checked: List[SourceCheck] = []
        for adapter in THREAT_SOURCE_ADAPTERS:
            adapter_count = sum(
                1
                for ev in evidence
                if ev.source_name == adapter["source_name"] or ev.category == adapter["category"]
            )
            if mode == OperatingMode.LIVE_INTELLIGENCE_MODE:
                status = "error" if live_error else ("matched" if adapter_count > 0 else "checked_no_match")
                note = live_error if live_error else "Passive web research via TinyFish API"
            else:
                status = "demo_matched" if adapter_count > 0 else "demo_checked"
                note = "DEMO MODE adapter (sample intelligence only)"

            sources_checked.append(
                SourceCheck(
                    adapter_id=adapter["adapter_id"],
                    source_name=adapter["source_name"],
                    base_url=adapter["base_url"],
                    status=status,
                    findings_count=adapter_count,
                    mode=mode,
                    note=note,
                )
            )

        risk_assessment = calculate_risk_assessment(
            indicator=indicator,
            indicator_type=indicator_type,
            mode=mode,
            evidence=evidence,
            clusters=clusters,
            related_vulnerabilities=related_vulns,
            sources_checked_count=len(sources_checked),
            live_error=live_error,
        )

        completed_at = utc_now_iso()
        summary = (
            f"[{mode.value}] Completed passive threat investigation for {indicator_type.value.upper()} "
            f"`{indicator}`. Risk assessed at {risk_assessment.score}/100 ({risk_assessment.level.value}) "
            f"across {len(clusters)} deduplicated correlation cluster(s) and {len(evidence)} evidence item(s)."
        )

        return InvestigationResult(
            id=f"inv-{uuid.uuid4().hex[:12]}",
            indicator=indicator,
            indicator_type=indicator_type,
            mode=mode,
            mode_label=mode_label,
            status="completed_with_warnings" if live_error else "completed",
            created_at=created_at,
            completed_at=completed_at,
            analyst_notes=analyst_notes,
            queries_executed=queries,
            sources_checked=sources_checked,
            risk_assessment=risk_assessment,
            evidence=evidence,
            correlation_clusters=clusters,
            related_vulnerabilities=related_vulns,
            recommendations=recommendations,
            summary=summary,
            is_demo_preset=is_demo_preset,
        )
