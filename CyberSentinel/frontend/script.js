/* CyberSentinel (CyberYoddha) SOC Frontend Controller */

(() => {
  const IS_GITHUB_PAGES = window.location.hostname.endsWith(".github.io");
  const SAVED_API_BASE = localStorage.getItem("cybersentinel_api_base");
  const DEFAULT_API_BASE =
    window.location.protocol === "file:"
      ? "http://127.0.0.1:8000"
      : window.location.origin;

  const state = {
    apiBase: SAVED_API_BASE || DEFAULT_API_BASE,
    staticMode: (IS_GITHUB_PAGES || window.location.protocol === "file:") && !SAVED_API_BASE,
    activeSection: "overview",
    overview: null,
    history: [],
    currentInvestigation: null,
    currentReport: null,
    intelFeed: { threat_findings: [], vulnerabilities: [] },
    sourcesInfo: null,
    healthInfo: null,
  };

  const SECTION_TITLES = {
    overview: "Command Overview",
    "new-investigation": "Threat Investigation Engine",
    "threat-intel": "Threat Intelligence Repository",
    "vulnerability-intel": "Vulnerability & CVE Intelligence",
    history: "Investigation History",
    reports: "Threat Intelligence Reports",
    settings: "Agent & TinyFish Settings",
  };

  const $ = (id) => document.getElementById(id);

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeUrl(url) {
    try {
      const parsed = new URL(url);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        return parsed.href;
      }
    } catch {
      return "#";
    }
    return "#";
  }

  function formatDate(iso) {
    if (!iso) return "Unspecified";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function renderIcons() {
    if (window.lucide && typeof window.lucide.createIcons === "function") {
      window.lucide.createIcons();
    }
  }

  function showAlert(message) {
    $("global-alert-text").textContent = message;
    $("global-alert").classList.remove("hidden");
  }

  function hideAlert() {
    $("global-alert").classList.add("hidden");
  }

  /* ---------------- Static GitHub Pages Standalone Engine ---------------- */
  const STATIC_STORAGE_KEY = "cybersentinel_static_investigations_v1";
  const STATIC_ADAPTERS = [
    {
      adapter_id: "cisa_kev",
      source_name: "CISA Known Exploited Vulnerabilities Catalog",
      base_url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
      category: "KEV Catalog",
      reliability: "0.98",
    },
    {
      adapter_id: "nist_nvd",
      source_name: "NIST National Vulnerability Database",
      base_url: "https://nvd.nist.gov/",
      category: "NVD Advisory",
      reliability: "0.96",
    },
    {
      adapter_id: "mitre_attack",
      source_name: "MITRE ATT&CK",
      base_url: "https://attack.mitre.org/",
      category: "MITRE ATT&CK",
      reliability: "0.95",
    },
    {
      adapter_id: "vendor_advisories",
      source_name: "Official Cybersecurity Vendor Advisories",
      base_url: "https://msrc.microsoft.com/update-guide/",
      category: "Vendor Advisory",
      reliability: "0.93",
    },
    {
      adapter_id: "security_research",
      source_name: "Public Security Research Publications",
      base_url: "https://www.cisa.gov/news-events/cybersecurity-advisories",
      category: "Threat Research",
      reliability: "0.80",
    },
  ];

  function staticDetectType(indicator, explicitType) {
    if (explicitType) return explicitType;
    const v = indicator.trim();
    if (/^CVE-(1999|20\d{2})-\d{4,}$/i.test(v)) return "cve";
    if (/^https?:\/\//i.test(v) || (/^[^\s/]+\.[^\s/]+\/.+/.test(v) && !v.startsWith("/"))) return "url";
    if (/^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(v) || v.includes(":")) return "ip";
    return "domain";
  }

  function staticBuildQueries(indicator, indType) {
    if (indType === "cve") {
      return [
        `${indicator} site:nvd.nist.gov CVSS advisory`,
        `${indicator} site:cisa.gov known exploited vulnerabilities`,
        `${indicator} official vendor security advisory patch mitigation`,
        `${indicator} MITRE ATT&CK exploitation technique threat research`,
      ];
    }
    if (indType === "domain") {
      return [
        `"${indicator}" passive threat intelligence malware phishing advisory`,
        `"${indicator}" CISA security advisory or abuse report`,
        `"${indicator}" related CVE exploitation campaign MITRE ATT&CK`,
      ];
    }
    if (indType === "ip") {
      return [
        `"${indicator}" passive threat intelligence C2 botnet scanner report`,
        `"${indicator}" security research IOC advisory`,
        `"${indicator}" associated vulnerability exploitation campaign`,
      ];
    }
    return [
      `"${indicator}" malware distribution phishing URL threat research`,
      `"${indicator}" passive infrastructure reputation security advisory`,
      `"${indicator}" MITRE ATT&CK delivery or command-and-control campaign`,
    ];
  }

  function staticDemoPayload(indicator, indType) {
    const now = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const upper = indicator.toUpperCase();
    const lower = indicator.toLowerCase();

    if (indType === "cve" && upper === "CVE-2024-3400") {
      return {
        evidence: [
          {
            id: "ev-demo-3400-1",
            title: "[DEMO SAMPLE] CISA KEV Entry: PAN-OS GlobalProtect Command Injection",
            description:
              "DEMO MODE SAMPLE: CVE-2024-3400 is listed in the CISA Known Exploited Vulnerabilities Catalog as an OS command injection vulnerability in Palo Alto Networks PAN-OS GlobalProtect feature subjected to active exploitation.",
            source_name: "CISA Known Exploited Vulnerabilities Catalog",
            source_url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            published_at: "2024-04-12T00:00:00Z",
            category: "KEV Catalog",
            confidence: "HIGH",
            claim_status: "CONFIRMED_FACT",
            relevance: "Direct match to CVE-2024-3400",
            relevance_score: 1.0,
            source_reliability: 0.98,
            recency_score: 0.78,
            correlation_group_id: "cluster-cve-2024-3400-core",
            is_demo: true,
          },
          {
            id: "ev-demo-3400-2",
            title: "[DEMO SAMPLE] NVD Advisory Record for CVE-2024-3400 (CVSS 10.0)",
            description:
              "DEMO MODE SAMPLE: NIST NVD records CVE-2024-3400 with CVSS v3.1 base score 10.0 (Critical), allowing an unauthenticated attacker to execute arbitrary code with root privileges on the firewall.",
            source_name: "NIST National Vulnerability Database",
            source_url: "https://nvd.nist.gov/vuln/detail/CVE-2024-3400",
            published_at: "2024-04-12T00:00:00Z",
            category: "NVD Advisory",
            confidence: "HIGH",
            claim_status: "CONFIRMED_FACT",
            relevance: "Direct match to CVE-2024-3400",
            relevance_score: 1.0,
            source_reliability: 0.96,
            recency_score: 0.78,
            correlation_group_id: "cluster-cve-2024-3400-core",
            is_demo: true,
          },
          {
            id: "ev-demo-3400-3",
            title: "[DEMO SAMPLE] Vendor Security Advisory & Remediation Guidance (PAN-SA-2024-0015)",
            description:
              "DEMO MODE SAMPLE: Official Palo Alto Networks advisory documents affected PAN-OS 10.2, 11.0, and 11.1 versions with GlobalProtect gateway/portal enabled, fixed releases, and Threat Prevention signatures.",
            source_name: "Official Cybersecurity Vendor Advisories",
            source_url: "https://security.paloaltonetworks.com/CVE-2024-3400",
            published_at: "2024-04-14T00:00:00Z",
            category: "Vendor Advisory",
            confidence: "HIGH",
            claim_status: "CONFIRMED_FACT",
            relevance: "Direct vendor remediation reference",
            relevance_score: 0.96,
            source_reliability: 0.95,
            recency_score: 0.78,
            correlation_group_id: "cluster-cve-2024-3400-core",
            is_demo: true,
          },
          {
            id: "ev-demo-3400-4",
            title: "[DEMO SAMPLE] MITRE ATT&CK Mapping: Exploit Public-Facing Application (T1190)",
            description:
              "DEMO MODE SAMPLE: Threat research maps observed exploitation to MITRE ATT&CK T1190 (Exploit Public-Facing Application) followed by T1059 (Command and Scripting Interpreter).",
            source_name: "MITRE ATT&CK",
            source_url: "https://attack.mitre.org/techniques/T1190/",
            published_at: "2024-04-15T00:00:00Z",
            category: "MITRE ATT&CK",
            confidence: "HIGH",
            claim_status: "REPORTED_CLAIM",
            relevance: "Mapped adversary TTPs for CVE-2024-3400",
            relevance_score: 0.92,
            source_reliability: 0.94,
            recency_score: 0.76,
            correlation_group_id: "cluster-cve-2024-3400-ttps",
            is_demo: true,
          },
          {
            id: "ev-demo-3400-5",
            title: "[DEMO SAMPLE] Security Research Analysis of Operation MidnightEclipse",
            description:
              "DEMO MODE SAMPLE: Public threat research describes post-exploitation python backdoor staging associated with CVE-2024-3400 exploitation prior to hotfix release.",
            source_name: "Public Security Research Publications",
            source_url: "https://www.cisa.gov/news-events/cybersecurity-advisories",
            published_at: "2024-04-16T00:00:00Z",
            category: "Threat Research",
            confidence: "MEDIUM",
            claim_status: "REPORTED_CLAIM",
            relevance: "Campaign attribution & TTP corroboration",
            relevance_score: 0.88,
            source_reliability: 0.82,
            recency_score: 0.76,
            correlation_group_id: "cluster-cve-2024-3400-ttps",
            is_demo: true,
          },
        ],
        vulns: [
          {
            cve_id: "CVE-2024-3400",
            title: "Palo Alto Networks PAN-OS GlobalProtect OS Command Injection",
            cvss_score: 10.0,
            kev_listed: true,
            summary:
              "Unauthenticated arbitrary file creation and command injection with root privileges in vulnerable PAN-OS configurations.",
            source_url: "https://nvd.nist.gov/vuln/detail/CVE-2024-3400",
            published_at: "2024-04-12T00:00:00Z",
            claim_status: "CONFIRMED_FACT",
            is_demo: true,
          },
        ],
        recs: [
          "Immediately verify PAN-OS firewall inventory and upgrade to patched versions specified in PAN-SA-2024-0015.",
          "Enable Threat Prevention signatures (ID 95187) or follow vendor mitigation guidance if maintenance window is delayed.",
          "Audit perimeter firewall logs and configuration backups for unauthorized artifacts referenced in CISA advisories.",
          "Isolate management interfaces from untrusted networks and rotate device credentials if compromise indicators appear.",
        ],
      };
    }

    if (indType === "domain" && (lower === "cdn-auth-sync.example" || lower === "update-telemetry-node.example")) {
      return {
        evidence: [
          {
            id: "ev-demo-dom-1",
            title: `[DEMO SAMPLE] Phishing & Credential-Harvesting Infrastructure Report for ${indicator}`,
            description: `DEMO MODE SAMPLE: Simulated threat research report flags ${indicator} as a lookalike authentication relay domain observed delivering obfuscated JavaScript credential harvesters.`,
            source_name: "Public Security Research Publications",
            source_url: "https://www.cisa.gov/news-events/cybersecurity-advisories",
            published_at: now,
            category: "Threat Research",
            confidence: "HIGH",
            claim_status: "REPORTED_CLAIM",
            relevance: "Direct match to investigated domain",
            relevance_score: 0.95,
            source_reliability: 0.82,
            recency_score: 0.98,
            correlation_group_id: "cluster-demo-domain-phish",
            is_demo: true,
          },
          {
            id: "ev-demo-dom-2",
            title: "[DEMO SAMPLE] MITRE ATT&CK T1566 / T1583.001 Infrastructure Staging Pattern",
            description:
              "DEMO MODE SAMPLE: Domain naming pattern and reported relay behavior align with MITRE ATT&CK Acquire Infrastructure: Domains (T1583.001) supporting Phishing (T1566).",
            source_name: "MITRE ATT&CK",
            source_url: "https://attack.mitre.org/techniques/T1583/001/",
            published_at: now,
            category: "MITRE ATT&CK",
            confidence: "MEDIUM",
            claim_status: "REPORTED_CLAIM",
            relevance: "Behavioral TTP correlation",
            relevance_score: 0.84,
            source_reliability: 0.94,
            recency_score: 0.92,
            correlation_group_id: "cluster-demo-domain-phish",
            is_demo: true,
          },
          {
            id: "ev-demo-dom-3",
            title: "[DEMO SAMPLE] Unverified Passive DNS Rapid-Rotation Signal",
            description: `DEMO MODE SAMPLE: Unverified community indicator notes newly observed resolution shifts for ${indicator}; requires live verification via FastAPI + TinyFish API.`,
            source_name: "Public Security Research Publications",
            source_url: "https://attack.mitre.org/",
            published_at: now,
            category: "Threat Research",
            confidence: "LOW",
            claim_status: "UNVERIFIED_INDICATOR",
            relevance: "Unverified infrastructure telemetry",
            relevance_score: 0.65,
            source_reliability: 0.55,
            recency_score: 0.95,
            correlation_group_id: "cluster-demo-domain-pdns",
            is_demo: true,
          },
        ],
        vulns: [],
        recs: [
          `Place ${indicator} in DNS sinkhole/watchlist monitoring and inspect proxy logs for historical outbound lookups.`,
          "Alert identity/IAM teams to audit recent sign-ins from users who accessed the domain.",
          "Connect a FastAPI backend with TINYFISH_API_KEY in Settings for live external OSINT verification.",
        ],
      };
    }

    if (indType === "ip" && (indicator === "198.51.100.42" || indicator === "203.0.113.77")) {
      return {
        evidence: [
          {
            id: "ev-demo-ip-1",
            title: `[DEMO SAMPLE] C2 & Automated Exploit Relay Observation for ${indicator}`,
            description: `DEMO MODE SAMPLE: Simulated advisory (RFC 5737 documentation IP) correlates ${indicator} with automated scanning and secondary payload staging targeting exposed edge appliances.`,
            source_name: "Public Security Research Publications",
            source_url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            published_at: now,
            category: "Threat Research",
            confidence: "HIGH",
            claim_status: "REPORTED_CLAIM",
            relevance: "Direct IP match in sample threat feed",
            relevance_score: 0.92,
            source_reliability: 0.84,
            recency_score: 0.96,
            correlation_group_id: "cluster-demo-ip-c2",
            is_demo: true,
          },
          {
            id: "ev-demo-ip-2",
            title: "[DEMO SAMPLE] MITRE ATT&CK T1071 Application Layer Protocol C2 Pattern",
            description:
              "DEMO MODE SAMPLE: Observed HTTPS beaconing patterns correspond to MITRE ATT&CK T1071.001 (Web Protocols).",
            source_name: "MITRE ATT&CK",
            source_url: "https://attack.mitre.org/techniques/T1071/001/",
            published_at: now,
            category: "MITRE ATT&CK",
            confidence: "MEDIUM",
            claim_status: "REPORTED_CLAIM",
            relevance: "TTP alignment with observed network activity",
            relevance_score: 0.8,
            source_reliability: 0.93,
            recency_score: 0.9,
            correlation_group_id: "cluster-demo-ip-c2",
            is_demo: true,
          },
        ],
        vulns: [],
        recs: [
          `Search SIEM, firewall, and NetFlow logs for any egress sessions to ${indicator}.`,
          "Review perimeter appliances for unpatched internet-facing services and enforce strict egress allowlisting.",
          "Configure a FastAPI backend with TINYFISH_API_KEY to query live reputation sources.",
        ],
      };
    }

    if (indType === "url" && lower.includes("cdn-auth-sync.example")) {
      return {
        evidence: [
          {
            id: "ev-demo-url-1",
            title: `[DEMO SAMPLE] Suspicious Remote Script Hosting URL: ${indicator}`,
            description:
              "DEMO MODE SAMPLE: Sample intelligence flags this URL path as serving an unauthorized authentication script mimic associated with credential interception.",
            source_name: "Public Security Research Publications",
            source_url: "https://attack.mitre.org/techniques/T1059/007/",
            published_at: now,
            category: "Threat Research",
            confidence: "MEDIUM",
            claim_status: "REPORTED_CLAIM",
            relevance: "Direct URL match in sample dataset",
            relevance_score: 0.9,
            source_reliability: 0.8,
            recency_score: 0.95,
            correlation_group_id: "cluster-demo-url-script",
            is_demo: true,
          },
        ],
        vulns: [],
        recs: [
          "Block the specific URL path at secure web gateway (SWG) / proxy controls.",
          "Inspect endpoint browser telemetry for script execution or token theft artifacts.",
          "Connect FastAPI + TinyFish API credentials for live URL reputation extraction.",
        ],
      };
    }

    if (indType === "cve") {
      return {
        evidence: [
          {
            id: `ev-demo-${Math.random().toString(16).slice(2, 10)}`,
            title: `[DEMO MODE] Live NVD/KEV Query Deferred for ${upper}`,
            description: `Static GitHub Pages DEMO MODE is active. CyberSentinel did not fabricate CVE details for ${upper}. Connect a FastAPI backend configured with TINYFISH_API_KEY to retrieve live NVD CVSS metrics, CISA KEV status, and vendor advisories.`,
            source_name: "NIST National Vulnerability Database",
            source_url: `https://nvd.nist.gov/vuln/detail/${upper}`,
            published_at: null,
            category: "NVD Advisory",
            confidence: "LOW",
            claim_status: "UNVERIFIED_INDICATOR",
            relevance: "Pending live verification",
            relevance_score: 0.25,
            source_reliability: 0.5,
            recency_score: 0.4,
            correlation_group_id: `cluster-unverified-${lower}`,
            is_demo: true,
          },
        ],
        vulns: [],
        recs: [
          `Verify ${upper} directly in NVD (https://nvd.nist.gov/vuln/detail/${upper}) and the CISA KEV catalog.`,
          "Connect a live CyberSentinel FastAPI backend with TINYFISH_API_KEY in Settings.",
        ],
      };
    }

    return {
      evidence: [],
      vulns: [],
      recs: [
        `No pre-loaded demo threat match exists for ${indicator}; verify via live TinyFish API or internal SIEM/EDR telemetry.`,
        "Do not assume missing evidence in DEMO MODE indicates the indicator is safe.",
        "Configure a live FastAPI backend URL in Settings to enable LIVE INTELLIGENCE MODE.",
      ],
    };
  }

  async function staticFetchBrowserPassiveIntel(normalized, indType) {
    if (!["domain", "url", "ip"].includes(indType)) return [];
    let host = normalized;
    if (indType === "url") {
      try {
        host = new URL(normalized).hostname;
      } catch {
        return [];
      }
    }
    if (!host || host.endsWith(".example")) return [];

    const now = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const findings = [];
    const fetchJson = async (url) => {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 5000);
      try {
        const resp = await fetch(url, { signal: ctrl.signal });
        if (!resp.ok) return null;
        return await resp.json();
      } catch {
        return null;
      } finally {
        clearTimeout(timer);
      }
    };

    if (indType === "ip") {
      const rdapUrl = `https://rdap.org/ip/${encodeURIComponent(host)}`;
      const rdap = await fetchJson(rdapUrl);
      if (rdap) {
        findings.push({
          id: `ev-static-rdap-${Math.random().toString(16).slice(2, 8)}`,
          title: `RDAP IP Network Allocation: ${host}`,
          description: `Network: ${rdap.name || "N/A"} (${rdap.startAddress || ""} - ${rdap.endAddress || ""}), Country: ${rdap.country || "N/A"}.`,
          source_name: "ICANN RDAP Registry",
          source_url: rdapUrl,
          published_at: now,
          category: "Network Allocation",
          confidence: "HIGH",
          claim_status: "CONFIRMED_FACT",
          relevance: "Baseline IP registration record",
          relevance_score: 0.22,
          source_reliability: 0.95,
          recency_score: 0.95,
          correlation_group_id: `cluster-rdap-${host}`,
          is_demo: false,
        });
      }
      return findings;
    }

    const rdapUrl = `https://rdap.org/domain/${encodeURIComponent(host)}`;
    const dohUrl = `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`;
    const [rdap, doh] = await Promise.all([fetchJson(rdapUrl), fetchJson(dohUrl)]);

    if (rdap) {
      const events = Object.fromEntries((rdap.events || []).map((e) => [e.eventAction, e.eventDate]));
      const statuses = (rdap.status || []).slice(0, 4).join(", ") || "active";
      findings.push({
        id: `ev-static-rdap-${Math.random().toString(16).slice(2, 8)}`,
        title: `RDAP Registration Record: ${host}`,
        description: `Domain status: ${statuses}. Registered: ${events.registration || "N/A"}, Expires: ${events.expiration || "N/A"}.`,
        source_name: "ICANN RDAP Registry",
        source_url: rdapUrl,
        published_at: events["last changed"] || events.registration || now,
        category: "Domain Registration",
        confidence: "HIGH",
        claim_status: "CONFIRMED_FACT",
        relevance: "Baseline domain registration record",
        relevance_score: 0.22,
        source_reliability: 0.95,
        recency_score: 0.85,
        correlation_group_id: `cluster-rdap-${host}`,
        is_demo: false,
      });
    }

    if (doh && Array.isArray(doh.Answer)) {
      const ips = doh.Answer.filter((a) => a.type === 1).map((a) => a.data).slice(0, 5);
      if (ips.length > 0) {
        findings.push({
          id: `ev-static-doh-${Math.random().toString(16).slice(2, 8)}`,
          title: `Passive DNS A-Record Resolution: ${host}`,
          description: `Resolved IPv4 address(es): ${ips.join(", ")} (DNS status=${doh.Status}).`,
          source_name: "Google Public DNS (DoH)",
          source_url: dohUrl,
          published_at: now,
          category: "Passive DNS",
          confidence: "HIGH",
          claim_status: "CONFIRMED_FACT",
          relevance: "Baseline passive DNS resolution",
          relevance_score: 0.2,
          source_reliability: 0.95,
          recency_score: 0.98,
          correlation_group_id: `cluster-dns-${host}`,
          is_demo: false,
        });
      }
    }

    return findings;
  }

  function staticBuildInvestigation(indicator, explicitType, analystNotes, isDemoPreset, extraLiveEvidence = []) {
    const indType = staticDetectType(indicator, explicitType);
    let normalized = indicator.trim();
    if (indType === "cve") normalized = normalized.toUpperCase();
    else if (indType === "domain") {
      if (/^https?:\/\//i.test(normalized)) {
        try { normalized = new URL(normalized).hostname; } catch {}
      }
      normalized = normalized.toLowerCase().replace(/\.$/, "");
    } else if (indType === "url" && !/^https?:\/\//i.test(normalized)) {
      normalized = `https://${normalized}`;
    }
    const createdAt = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const queries = staticBuildQueries(normalized, indType);
    const demoData = staticDemoPayload(normalized, indType);
    const evidence = [...extraLiveEvidence, ...demoData.evidence];
    const vulns = demoData.vulns;
    const recs = extraLiveEvidence.length > 0 && demoData.evidence.length === 0
      ? [
          `Baseline passive DNS and RDAP records were retrieved for ${normalized} without threat matches in this browser session.`,
          "Connect the local FastAPI backend (127.0.0.1:8000) in Settings for TinyFish Web Agent inspection and URLscan.io threat verdicts.",
          "Missing threat evidence is not proof of safety; corroborate with internal proxy/EDR telemetry.",
        ]
      : demoData.recs;

    // Correlate & deduplicate
    const grouped = {};
    evidence.forEach((ev) => {
      if (!grouped[ev.correlation_group_id]) grouped[ev.correlation_group_id] = [];
      grouped[ev.correlation_group_id].push(ev);
    });
    const priority = { CONFIRMED_FACT: 0, REPORTED_CLAIM: 1, UNVERIFIED_INDICATOR: 2 };
    const clusters = Object.entries(grouped).map(([gid, items]) => {
      const sorted = [...items].sort((a, b) => priority[a.claim_status] - priority[b.claim_status] || b.source_reliability - a.source_reliability);
      const primary = sorted[0];
      return {
        cluster_id: gid,
        incident_topic: primary.title,
        primary_source: primary.source_name,
        supporting_sources: sorted.slice(1).map((i) => i.source_name),
        evidence_ids: sorted.map((i) => i.id),
        corroborated_count: sorted.length,
        deduplicated_weight_note:
          sorted.length === 1
            ? "Independent primary finding."
            : `${sorted.length} sources reference the same underlying incident; counted once in risk scoring to prevent duplicate amplification.`,
        claim_status: primary.claim_status,
      };
    });

    const confirmed = evidence.filter((e) => e.claim_status === "CONFIRMED_FACT").length;
    const reported = evidence.filter((e) => e.claim_status === "REPORTED_CLAIM").length;
    const unverified = evidence.filter((e) => e.claim_status === "UNVERIFIED_INDICATOR").length;

    let riskAssessment;
    if (evidence.length === 0 && vulns.length === 0) {
      riskAssessment = {
        score: 0,
        level: "LOW",
        explanation: `Score is 0/100 (LOW) based solely on zero observed threat findings for ${normalized} (${indType}). Missing evidence is not proof of safety and requires continued monitoring or live TinyFish verification.`,
        confirmed_facts_count: 0,
        reported_claims_count: 0,
        unverified_indicators_count: 0,
        evidence_gaps: [
          `No direct matches were returned across ${STATIC_ADAPTERS.length} checked passive intelligence adapters.`,
          "Missing evidence is NOT proof of safety: zero-day, private, or newly staged threats may be unindexed.",
          "Static GitHub Pages DEMO MODE is active; live external sources were not queried.",
        ],
        breakdown: [
          { factor: "Vulnerability Severity", weight: 25, raw_score: 0, weighted_points: 0, rationale: "No correlated CVEs or vulnerability advisories observed." },
          { factor: "Exploitation Evidence", weight: 25, raw_score: 0, weighted_points: 0, rationale: "No confirmed exploitation or CISA KEV listing observed." },
          { factor: "Threat Intelligence Relevance", weight: 20, raw_score: 0, weighted_points: 0, rationale: "No correlated threat reports matched the submitted indicator." },
          { factor: "Source Reliability", weight: 15, raw_score: 0, weighted_points: 0, rationale: "No primary or secondary security reports to score." },
          { factor: "Recency of Evidence", weight: 15, raw_score: 0, weighted_points: 0, rationale: "No dated observations available." },
        ],
      };
    } else {
      const evMap = Object.fromEntries(evidence.map((e) => [e.id, e]));
      const baselineCats = new Set(["domain registration", "passive dns", "network allocation", "web content snapshot", "baseline reputation"]);
      const hasThreatSignals = vulns.length > 0 || evidence.some((e) => {
        if (baselineCats.has(e.category.toLowerCase())) {
          return /suspicious web indicators/i.test(e.relevance);
        }
        const blob = `${e.title} ${e.description} ${e.category} ${e.relevance}`.toLowerCase();
        if (/(malicious verdict|malicious_flagged|phishing|ransomware|known exploited|active exploit|command-and-control|malware|suspicious|cve-)/.test(blob)) return true;
        return e.relevance_score >= 0.45;
      });
      const maxCvss = Math.max(0, ...vulns.map((v) => v.cvss_score || 0));
      const vulnRaw = maxCvss > 0 ? Math.min(1, maxCvss / 10) : evidence.some((e) => /malware|c2|phishing|malicious/i.test(`${e.category} ${e.title} ${e.description}`)) ? 0.6 : !hasThreatSignals ? 0 : unverified === evidence.length ? 0.2 : 0.35;
      const vulnPts = Math.round(vulnRaw * 250) / 10;

      const hasKev = vulns.some((v) => v.kev_listed);
      let expClusters = 0;
      let unverifiedExp = false;
      clusters.forEach((c) => {
        const txt = c.evidence_ids.map((id) => `${evMap[id].title} ${evMap[id].description} ${evMap[id].category}`.toLowerCase()).join(" ");
        if (/(kev|known exploited|active exploit|in the wild|ransomware|command-and-control|c2|malware delivery|phishing|malicious)/.test(txt)) {
          if (c.claim_status === "UNVERIFIED_INDICATOR") unverifiedExp = true;
          else expClusters += 1;
        }
      });
      const expRaw = hasKev ? 1.0 : expClusters >= 2 ? 0.88 : expClusters === 1 ? 0.68 : unverifiedExp ? 0.35 : !hasThreatSignals ? 0 : 0.15;
      const expPts = Math.round(expRaw * 250) / 10;

      const relVals = clusters.map((c) => Math.max(...c.evidence_ids.map((id) => evMap[id].relevance_score)));
      let relRaw = relVals.reduce((a, b) => a + b, 0) / relVals.length;
      if (relVals.length >= 2 && hasThreatSignals) relRaw = Math.min(1, relRaw * 1.08);
      const relPts = Math.round(relRaw * 200) / 10;

      const srcVals = clusters.map((c) => Math.max(...c.evidence_ids.map((id) => evMap[id].source_reliability)));
      let srcRaw = srcVals.reduce((a, b) => a + b, 0) / srcVals.length;
      if (!hasThreatSignals) srcRaw = Math.min(srcRaw * 0.25, 0.25);
      else if (confirmed === 0 && reported === 0 && unverified > 0) srcRaw = Math.min(srcRaw, 0.45);
      const srcPts = Math.round(srcRaw * 150) / 10;

      let recRaw = Math.max(...clusters.map((c) => Math.max(...c.evidence_ids.map((id) => evMap[id].recency_score))));
      if (!hasThreatSignals) recRaw = Math.min(recRaw * 0.25, 0.25);
      const recPts = Math.round(recRaw * 150) / 10;

      const score = Math.min(100, Math.max(0, Math.round(vulnPts + expPts + relPts + srcPts + recPts)));
      const level = score >= 75 ? "CRITICAL" : score >= 50 ? "HIGH" : score >= 25 ? "MODERATE" : "LOW";
      const gaps = [];
      if (confirmed === 0) gaps.push("No primary confirmed facts (e.g., CISA KEV / NVD / Vendor PSIRT) were observed; current findings rely on secondary or unverified signals.");
      if (vulns.length === 0) gaps.push("No specific CVE identifiers were directly linked to this indicator.");
      gaps.push("Static GitHub Pages DEMO MODE active: findings reflect labelled sample threat intelligence until connected to a live FastAPI + TinyFish backend.");
      gaps.push("Passive assessment only: internal host telemetry, firewall logs, and asset context are required for final impact determination.");

      riskAssessment = {
        score,
        level,
        explanation: `Risk score ${score}/100 (${level}) assigned across ${clusters.length} deduplicated correlation cluster(s) representing ${evidence.length} evidence item(s). Distinction: ${confirmed} confirmed fact(s), ${reported} reported claim(s), ${unverified} unverified indicator(s). Missing evidence is never treated as proof of safety.`,
        confirmed_facts_count: confirmed,
        reported_claims_count: reported,
        unverified_indicators_count: unverified,
        evidence_gaps: gaps,
        breakdown: [
          { factor: "Vulnerability Severity", weight: 25, raw_score: Number(vulnRaw.toFixed(2)), weighted_points: vulnPts, rationale: maxCvss > 0 ? `Highest correlated CVSS base score is ${maxCvss.toFixed(1)}/10.0.` : "Assessed from advisory and abuse indicators." },
          { factor: "Exploitation Evidence", weight: 25, raw_score: Number(expRaw.toFixed(2)), weighted_points: expPts, rationale: hasKev ? "Confirmed in CISA KEV sample entry." : "Evaluated per deduplicated incident cluster." },
          { factor: "Threat Intelligence Relevance", weight: 20, raw_score: Number(relRaw.toFixed(2)), weighted_points: relPts, rationale: `Evaluated across ${clusters.length} deduplicated incident cluster(s).` },
          { factor: "Source Reliability", weight: 15, raw_score: Number(srcRaw.toFixed(2)), weighted_points: srcPts, rationale: `${confirmed} confirmed fact(s), ${reported} reported claim(s), ${unverified} unverified.` },
          { factor: "Recency of Evidence", weight: 15, raw_score: Number(recRaw.toFixed(2)), weighted_points: recPts, rationale: "Scored from most recent observation timestamp." },
        ],
      };
    }

    const sourcesChecked = STATIC_ADAPTERS.map((a) => {
      const cnt = evidence.filter((e) => e.source_name === a.source_name || e.category === a.category).length;
      return {
        adapter_id: a.adapter_id,
        source_name: a.source_name,
        base_url: a.base_url,
        status: cnt > 0 ? "demo_matched" : "demo_checked",
        findings_count: cnt,
        mode: "DEMO_MODE",
        note: "Static GitHub Pages DEMO MODE (sample intelligence only)",
      };
    });

    return {
      id: `inv-${Math.random().toString(16).slice(2, 14)}`,
      indicator: normalized,
      indicator_type: indType,
      mode: "DEMO_MODE",
      mode_label: "DEMO MODE (Static GitHub Pages — Sample Intelligence)",
      status: "completed",
      created_at: createdAt,
      completed_at: createdAt,
      analyst_notes: analystNotes || null,
      queries_executed: queries,
      sources_checked: sourcesChecked,
      risk_assessment: riskAssessment,
      evidence,
      correlation_clusters: clusters,
      related_vulnerabilities: vulns,
      recommendations: recs,
      summary: `[DEMO_MODE] Completed passive threat investigation for ${indType.toUpperCase()} \`${normalized}\`. Risk assessed at ${riskAssessment.score}/100 (${riskAssessment.level}) across ${clusters.length} deduplicated correlation cluster(s) and ${evidence.length} evidence item(s).`,
      is_demo_preset: Boolean(isDemoPreset),
    };
  }

  function staticGetStore() {
    try {
      const raw = localStorage.getItem(STATIC_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {
      // Ignore storage parse failure and reseed
    }
    const seed = [
      staticBuildInvestigation(
        "CVE-2024-3400",
        "cve",
        "Initial GitHub Pages presentation seed (DEMO MODE sample intelligence).",
        true
      ),
    ];
    localStorage.setItem(STATIC_STORAGE_KEY, JSON.stringify(seed));
    return seed;
  }

  function staticSaveStore(items) {
    localStorage.setItem(STATIC_STORAGE_KEY, JSON.stringify(items));
  }

  async function staticHandleRequest(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const cleanPath = path.split("?")[0];
    const items = staticGetStore();

    if (cleanPath === "/api/health") {
      return {
        status: "healthy",
        service: "CyberSentinel (Static GitHub Pages Mode)",
        mode: "DEMO_MODE",
        tinyfish: {
          configured: false,
          mode: "DEMO_MODE",
          endpoint: "Static Browser Demo Engine (No Backend Attached)",
          auth_header: "Authorization (Backend Required)",
          timeout_seconds: 20,
          key_present: false,
        },
        stored_investigations: items.length,
      };
    }

    if (cleanPath === "/api/overview") {
      const distribution = { LOW: 0, MODERATE: 0, HIGH: 0, CRITICAL: 0 };
      let threats = 0;
      let highRisk = 0;
      let sources = 0;
      items.forEach((inv) => {
        distribution[inv.risk_assessment.level] = (distribution[inv.risk_assessment.level] || 0) + 1;
        if (inv.evidence.length > 0 || inv.risk_assessment.score >= 25) threats += 1;
        if (inv.risk_assessment.level === "HIGH" || inv.risk_assessment.level === "CRITICAL") highRisk += 1;
        sources += inv.sources_checked.length;
      });
      return {
        total_investigations: items.length,
        threats_identified: threats,
        high_risk_findings: highRisk,
        sources_analyzed: sources,
        severity_distribution: distribution,
        recent_activity: items.slice(0, 8).map((inv) => ({
          id: inv.id,
          indicator: inv.indicator,
          indicator_type: inv.indicator_type,
          mode: inv.mode,
          risk_score: inv.risk_assessment.score,
          risk_level: inv.risk_assessment.level,
          evidence_count: inv.evidence.length,
          vulnerabilities_count: inv.related_vulnerabilities.length,
          sources_analyzed_count: inv.sources_checked.length,
          created_at: inv.created_at,
          is_demo_preset: inv.is_demo_preset,
        })),
        mode: "DEMO_MODE",
        tinyfish_configured: false,
      };
    }

    if (cleanPath === "/api/sources") {
      return { mode: "DEMO_MODE", tinyfish: { configured: false }, adapters: STATIC_ADAPTERS };
    }

    if (cleanPath === "/api/investigations/demo" && method === "POST") {
      const qs = new URLSearchParams(path.split("?")[1] || "");
      const preset = qs.get("preset") || "cve";
      const map = {
        cve: ["CVE-2024-3400", "cve", "Demo preset: CISA KEV critical firewall vulnerability"],
        domain: ["cdn-auth-sync.example", "domain", "Demo preset: suspicious lookalike authentication domain"],
        ip: ["198.51.100.42", "ip", "Demo preset: RFC 5737 C2 infrastructure indicator"],
        url: ["https://cdn-auth-sync.example/v2/session.js", "url", "Demo preset: malicious script staging URL"],
      };
      const [ind, typ, note] = map[preset] || map.cve;
      const res = staticBuildInvestigation(ind, typ, note, true);
      staticSaveStore([res, ...items]);
      return res;
    }

    if (cleanPath === "/api/investigations" && method === "POST") {
      const body = JSON.parse(options.body || "{}");
      const err = validateIndicatorClient(body.indicator || "", body.indicator_type || null);
      if (err) throw new Error(err);
      const indType = staticDetectType(body.indicator, body.indicator_type || null);
      let normalized = body.indicator.trim();
      if (indType === "url" && !/^https?:\/\//i.test(normalized)) normalized = `https://${normalized}`;
      const extraEvidence = await staticFetchBrowserPassiveIntel(normalized, indType);
      const res = staticBuildInvestigation(body.indicator, body.indicator_type || null, body.analyst_notes, false, extraEvidence);
      staticSaveStore([res, ...items]);
      return res;
    }

    if (cleanPath === "/api/investigations" && method === "GET") {
      return items.map((inv) => ({
        id: inv.id,
        indicator: inv.indicator,
        indicator_type: inv.indicator_type,
        mode: inv.mode,
        risk_score: inv.risk_assessment.score,
        risk_level: inv.risk_assessment.level,
        evidence_count: inv.evidence.length,
        vulnerabilities_count: inv.related_vulnerabilities.length,
        sources_analyzed_count: inv.sources_checked.length,
        created_at: inv.created_at,
        is_demo_preset: inv.is_demo_preset,
      }));
    }

    if (cleanPath === "/api/intelligence/feed") {
      const threat_findings = [];
      const vulnerabilities = [];
      items.forEach((inv) => {
        inv.evidence.forEach((ev) =>
          threat_findings.push({ investigation_id: inv.id, indicator: inv.indicator, indicator_type: inv.indicator_type, mode: inv.mode, ...ev })
        );
        inv.related_vulnerabilities.forEach((v) =>
          vulnerabilities.push({ investigation_id: inv.id, indicator: inv.indicator, mode: inv.mode, ...v })
        );
      });
      return { total_investigations: items.length, threat_findings, vulnerabilities };
    }

    const reportMatch = cleanPath.match(/^\/api\/investigations\/([^/]+)\/report$/);
    if (reportMatch) {
      const inv = items.find((i) => i.id === decodeURIComponent(reportMatch[1]));
      if (!inv) throw new Error("Investigation not found.");
      const seen = new Set();
      const refs = [];
      inv.evidence.forEach((ev) => {
        if (!seen.has(ev.source_url)) {
          seen.add(ev.source_url);
          refs.push({
            source_name: ev.source_name,
            title: ev.title,
            url: ev.source_url,
            published_at: ev.published_at || "Not specified",
            claim_status: ev.claim_status,
          });
        }
      });
      return {
        report_id: `rep-${Math.random().toString(16).slice(2, 12)}`,
        investigation_id: inv.id,
        generated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
        mode: inv.mode,
        mode_notice: "STATIC GITHUB PAGES DEMO REPORT: Generated in browser DEMO MODE using sample intelligence.",
        investigation_summary: inv.summary,
        investigated_indicator: {
          indicator: inv.indicator,
          indicator_type: inv.indicator_type,
          investigated_at: inv.created_at,
          analyst_notes: inv.analyst_notes || "None provided",
          queries_executed: inv.queries_executed,
        },
        overall_risk_assessment: inv.risk_assessment,
        key_findings: inv.correlation_clusters.map((c) => ({
          cluster_id: c.cluster_id,
          headline: c.incident_topic,
          primary_source: c.primary_source,
          corroborating_sources: c.supporting_sources,
          claim_status: c.claim_status,
          deduplication_note: c.deduplicated_weight_note,
        })),
        related_cves_or_threat_intel: inv.related_vulnerabilities,
        supporting_evidence: inv.evidence,
        source_references: refs,
        confidence_and_limitations: {
          operating_mode: inv.mode,
          confirmed_facts: inv.risk_assessment.confirmed_facts_count,
          reported_claims: inv.risk_assessment.reported_claims_count,
          unverified_indicators: inv.risk_assessment.unverified_indicators_count,
          evidence_gaps: inv.risk_assessment.evidence_gaps,
          passive_collection_policy:
            "CyberSentinel performs passive defensive intelligence collection only. No active scanning, exploitation, credential attacks, or intrusive probing were performed.",
        },
        defensive_recommendations: inv.recommendations,
      };
    }

    if (cleanPath === "/api/ml/health") {
      return {
        available: false,
        status: "unavailable",
        error: "ML URL classification requires the CyberSentinel FastAPI backend + ML service (ports 8000/8001). Static GitHub Pages mode does not run Python scikit-learn.",
      };
    }

    if (cleanPath === "/api/ml/predict" && method === "POST") {
      const body = JSON.parse(options.body || "{}");
      return {
        available: false,
        model_status: "unavailable",
        url: body.url || "",
        error: "ML URL classification is unavailable in Static GitHub Pages Mode. Connect the local FastAPI backend (127.0.0.1:8000) and ML service (127.0.0.1:8001) in Settings.",
      };
    }

    const itemMatch = cleanPath.match(/^\/api\/investigations\/([^/]+)$/);
    if (itemMatch) {
      const targetId = decodeURIComponent(itemMatch[1]);
      if (method === "DELETE") {
        const next = items.filter((i) => i.id !== targetId);
        staticSaveStore(next);
        return { deleted: true, id: targetId };
      }
      const inv = items.find((i) => i.id === targetId);
      if (!inv) throw new Error("Investigation not found.");
      return inv;
    }

    throw new Error(`Unsupported endpoint in static mode: ${cleanPath}`);
  }

  async function apiFetch(path, options = {}) {
    if (state.staticMode) {
      return staticHandleRequest(path, options);
    }

    const url = `${state.apiBase.replace(/\/$/, "")}${path}`;
    try {
      const response = await fetch(url, {
        headers: {
          "Content-Type": "application/json",
          ...(options.headers || {}),
        },
        ...options,
      });

      if (!response.ok) {
        // If hosted on a static origin without a saved custom backend and /api returns 404, degrade gracefully
        if (response.status === 404 && !localStorage.getItem("cybersentinel_api_base")) {
          state.staticMode = true;
          return staticHandleRequest(path, options);
        }
        let detail = `Request failed (${response.status})`;
        try {
          const body = await response.json();
          if (typeof body.detail === "string") {
            detail = body.detail;
          } else if (Array.isArray(body.detail) && body.detail[0]?.msg) {
            detail = body.detail[0].msg;
          }
        } catch {
          // Keep generic error message
        }
        throw new Error(detail);
      }
      return response.json();
    } catch (err) {
      if (!localStorage.getItem("cybersentinel_api_base") && err instanceof TypeError) {
        state.staticMode = true;
        return staticHandleRequest(path, options);
      }
      throw err;
    }
  }

  function updateGlobalModeBadge(healthOrOverview) {
    const badge = $("global-mode-badge");
    const text = $("global-mode-text");
    badge.classList.remove("mode-demo", "mode-live", "mode-offline");

    if (!healthOrOverview) {
      badge.classList.add("mode-offline");
      text.textContent = "BACKEND OFFLINE";
      return;
    }

    if (healthOrOverview.mode === "LIVE_INTELLIGENCE_MODE") {
      badge.classList.add("mode-live");
      text.textContent = "LIVE INTELLIGENCE MODE";
    } else if (state.staticMode) {
      badge.classList.add("mode-demo");
      text.textContent = "DEMO MODE (GITHUB PAGES)";
    } else {
      badge.classList.add("mode-demo");
      text.textContent = "DEMO MODE (SAMPLE INTEL)";
    }
  }

  function switchSection(sectionId) {
    state.activeSection = sectionId;
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.section === sectionId);
    });
    document.querySelectorAll(".view-section").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `section-${sectionId}`);
    });
    $("view-title").textContent = SECTION_TITLES[sectionId] || "CyberSentinel";

    if (sectionId === "overview") loadOverview();
    if (sectionId === "threat-intel") loadThreatIntel();
    if (sectionId === "vulnerability-intel") loadVulnerabilityIntel();
    if (sectionId === "history") loadHistory();
    if (sectionId === "reports") loadReportsList();
    if (sectionId === "settings") loadSettings();
  }

  /* ---------------- Client-Side Indicator Validation ---------------- */
  function validateIndicatorClient(raw, explicitType) {
    const val = raw.trim();
    if (!val) return "Please enter a Domain, CVE, IP address, or URL.";
    if (/\s/.test(val)) return "Indicator must not contain spaces.";

    const cveRe = /^CVE-(1999|20\d{2})-\d{4,}$/i;
    const ipv4Re = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
    const ipv6Re = /^[0-9a-fA-F:]+$/;
    const domainRe = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;
    const bareUrlRe = /^[^\s/]+\.[^\s/]+\/.+/;

    if (explicitType === "cve" && !cveRe.test(val)) {
      return "Invalid CVE identifier. Example: CVE-2024-3400";
    }
    if (explicitType === "ip" && !ipv4Re.test(val) && !(val.includes(":") && ipv6Re.test(val))) {
      return "Invalid IPv4 or IPv6 address.";
    }
    if (explicitType === "domain") {
      let dom = val;
      if (/^https?:\/\//i.test(dom)) {
        try { dom = new URL(dom).hostname; } catch {}
      }
      if (!domainRe.test(dom.replace(/\.$/, ""))) {
        return "Invalid domain format. Example: example.com";
      }
    }
    if (explicitType === "url") {
      const candidate = /^https?:\/\//i.test(val) ? val : `https://${val}`;
      try {
        const u = new URL(candidate);
        if (!["http:", "https:"].includes(u.protocol) || (!domainRe.test(u.hostname) && !ipv4Re.test(u.hostname))) {
          return "URL must have a valid domain or IP host.";
        }
      } catch {
        return "Invalid URL format.";
      }
    }
    if (!explicitType) {
      const looksUrl = /^https?:\/\//i.test(val) || bareUrlRe.test(val);
      const looksCve = cveRe.test(val);
      const looksIp = ipv4Re.test(val) || (val.includes(":") && ipv6Re.test(val));
      const looksDomain = domainRe.test(val.replace(/\.$/, ""));
      if (!looksUrl && !looksCve && !looksIp && !looksDomain) {
        return "Enter a valid Domain, CVE-YYYY-NNNN+, IPv4/IPv6, or http(s) URL.";
      }
    }
    return null;
  }

  /* ---------------- Overview ---------------- */
  async function loadOverview() {
    try {
      const data = await apiFetch("/api/overview");
      state.overview = data;
      updateGlobalModeBadge(data);

      $("kpi-total").textContent = data.total_investigations;
      $("kpi-threats").textContent = data.threats_identified;
      $("kpi-high-risk").textContent = data.high_risk_findings;
      $("kpi-sources").textContent = data.sources_analyzed;

      renderSeverityDistribution(data.severity_distribution, data.total_investigations);
      renderRecentActivity(data.recent_activity);
    } catch (err) {
      updateGlobalModeBadge(null);
      showAlert(`Unable to load overview from backend (${state.apiBase}): ${err.message}`);
    }
  }

  function renderSeverityDistribution(dist, total) {
    $("dist-total-chip").textContent = `${total} record${total === 1 ? "" : "s"}`;
    const levels = ["CRITICAL", "HIGH", "MODERATE", "LOW"];

    const stacked = $("severity-stacked-bar");
    stacked.innerHTML = "";
    if (total > 0) {
      levels.forEach((lvl) => {
        const count = dist[lvl] || 0;
        if (count > 0) {
          const seg = document.createElement("div");
          seg.className = `stack-seg ${lvl}`;
          seg.style.width = `${(count / total) * 100}%`;
          seg.title = `${lvl}: ${count}`;
          stacked.appendChild(seg);
        }
      });
    }

    const bars = $("severity-bars");
    bars.innerHTML = levels
      .map((lvl) => {
        const count = dist[lvl] || 0;
        const pct = total > 0 ? Math.round((count / total) * 100) : 0;
        return `
          <div class="sev-row">
            <span class="severity-badge ${lvl}">${lvl}</span>
            <div class="sev-track"><div class="sev-fill ${lvl}" style="width:${pct}%"></div></div>
            <span class="sev-count">${count} (${pct}%)</span>
          </div>
        `;
      })
      .join("");
  }

  function renderRecentActivity(items) {
    const container = $("recent-activity-list");
    if (!items || items.length === 0) {
      container.innerHTML = `<div class="empty-state">No investigations stored yet. Run an investigation to populate metrics.</div>`;
      return;
    }

    container.innerHTML = items
      .map(
        (item) => `
        <div class="activity-item" data-inv-id="${escapeHtml(item.id)}" role="button" tabindex="0">
          <div class="activity-main">
            <span class="activity-indicator">${escapeHtml(item.indicator)}</span>
            <span class="activity-meta">${escapeHtml(item.indicator_type.toUpperCase())} &bull; ${escapeHtml(formatDate(item.created_at))}</span>
          </div>
          <div class="activity-right">
            <span class="chip ${item.mode === "LIVE_INTELLIGENCE_MODE" ? "chip-live" : "chip-demo"}">
              ${item.mode === "LIVE_INTELLIGENCE_MODE" ? "LIVE" : "DEMO"}
            </span>
            <span class="severity-badge ${item.risk_level}">${item.risk_score}/100 ${item.risk_level}</span>
          </div>
        </div>
      `
      )
      .join("");

    container.querySelectorAll(".activity-item").forEach((el) => {
      const openHandler = () => openInvestigationById(el.dataset.invId);
      el.addEventListener("click", openHandler);
      el.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          openHandler();
        }
      });
    });
  }

  /* ---------------- Investigation Execution & Rendering ---------------- */
  function setLoaderActive(active) {
    const loader = $("investigation-loader");
    const submitBtn = $("start-investigation-btn");
    submitBtn.disabled = active;
    loader.classList.toggle("hidden", !active);

    const steps = Array.from(document.querySelectorAll("#pipeline-steps .p-step"));
    steps.forEach((s) => s.classList.remove("active", "done"));
    if (active && steps.length) {
      steps[0].classList.add("active");
    }
  }

  async function animateLoaderProgress(promise) {
    const steps = Array.from(document.querySelectorAll("#pipeline-steps .p-step"));
    const labels = [
      "Validating indicator & classifying indicator type...",
      "Forming passive defensive research queries...",
      "Collecting intelligence from security source adapters...",
      "Correlating & deduplicating incident clusters...",
      "Calculating transparent risk score & generating report...",
    ];
    let idx = 0;
    const timer = setInterval(() => {
      if (idx < steps.length) {
        if (idx > 0) {
          steps[idx - 1].classList.remove("active");
          steps[idx - 1].classList.add("done");
        }
        steps[idx].classList.add("active");
        $("loader-step-text").textContent = labels[idx];
        idx += 1;
      }
    }, 220);

    try {
      return await promise;
    } finally {
      clearInterval(timer);
      steps.forEach((s) => {
        s.classList.remove("active");
        s.classList.add("done");
      });
    }
  }

  async function submitInvestigation(event) {
    event.preventDefault();
    hideAlert();

    const indicatorInput = $("indicator-input");
    const typeSelect = $("indicator-type-select");
    const hint = $("indicator-validation-msg");
    const raw = indicatorInput.value;
    const explicitType = typeSelect.value || null;

    const clientError = validateIndicatorClient(raw, explicitType);
    if (clientError) {
      indicatorInput.classList.add("input-invalid");
      hint.textContent = clientError;
      hint.classList.add("error");
      return;
    }

    indicatorInput.classList.remove("input-invalid");
    hint.textContent = "Supports Domain, CVE-YYYY-NNNN+, IPv4/IPv6, or http(s) URL.";
    hint.classList.remove("error");

    setLoaderActive(true);
    try {
      const payload = {
        indicator: raw.trim(),
        indicator_type: explicitType,
        analyst_notes: $("analyst-notes-input").value.trim() || null,
      };
      const result = await animateLoaderProgress(
        apiFetch("/api/investigations", {
          method: "POST",
          body: JSON.stringify(payload),
        })
      );
      renderInvestigationResult(result);
      loadOverview();
    } catch (err) {
      showAlert(`Investigation failed: ${err.message}`);
    } finally {
      setLoaderActive(false);
    }
  }

  async function runDemoPreset(preset = "cve") {
    hideAlert();
    switchSection("new-investigation");
    setLoaderActive(true);
    try {
      const result = await animateLoaderProgress(
        apiFetch(`/api/investigations/demo?preset=${encodeURIComponent(preset)}`, {
          method: "POST",
        })
      );
      $("indicator-input").value = result.indicator;
      $("indicator-type-select").value = result.indicator_type;
      renderInvestigationResult(result);
      loadOverview();
    } catch (err) {
      showAlert(`Demo investigation failed: ${err.message}`);
    } finally {
      setLoaderActive(false);
    }
  }

  async function openInvestigationById(investigationId) {
    hideAlert();
    try {
      const result = await apiFetch(`/api/investigations/${encodeURIComponent(investigationId)}`);
      switchSection("new-investigation");
      renderInvestigationResult(result);
    } catch (err) {
      showAlert(`Could not load investigation: ${err.message}`);
    }
  }

  function renderEvidenceCardHtml(ev, extraContext = "") {
    const urlHref = safeUrl(ev.source_url);
    return `
      <article class="evidence-card">
        <div class="ev-top">
          <h4 class="ev-title">${escapeHtml(ev.title)}</h4>
          <span class="claim-pill ${ev.claim_status}">${escapeHtml(ev.claim_status.replace(/_/g, " "))}</span>
        </div>
        <p class="ev-desc">${escapeHtml(ev.description)}</p>
        <div class="ev-meta">
          <span class="chip">${escapeHtml(ev.category)}</span>
          <span class="chip">Confidence: ${escapeHtml(ev.confidence)}</span>
          <span class="chip">${escapeHtml(ev.relevance)}</span>
          ${ev.is_demo ? `<span class="chip chip-demo">DEMO SAMPLE</span>` : ""}
          ${extraContext}
        </div>
        <div class="ev-footer">
          <span>${escapeHtml(ev.source_name)} &bull; ${escapeHtml(formatDate(ev.published_at))}</span>
          <a class="ev-link" href="${escapeHtml(urlHref)}" target="_blank" rel="noopener noreferrer">
            Source <i data-lucide="external-link"></i>
          </a>
        </div>
      </article>
    `;
  }

  function renderInvestigationResult(result) {
    state.currentInvestigation = result;
    const container = $("investigation-result-container");
    container.classList.remove("hidden");

    const isLive = result.mode === "LIVE_INTELLIGENCE_MODE";
    const banner = $("result-mode-banner");
    banner.className = `result-banner panel ${isLive ? "live" : "demo"}`;
    banner.innerHTML = `
      <div>
        <strong>${escapeHtml(result.mode_label)}</strong>
        <div class="panel-sub">${escapeHtml(result.summary)}</div>
      </div>
      <span class="chip mono">${escapeHtml(result.id)}</span>
    `;

    $("result-indicator-subtitle").textContent = `${result.indicator_type.toUpperCase()} • ${result.indicator}`;
    const risk = result.risk_assessment;
    const badge = $("result-risk-badge");
    badge.className = `severity-badge ${risk.level}`;
    badge.textContent = risk.level;

    $("result-risk-score").textContent = risk.score;
    const gaugeFill = $("risk-gauge-fill");
    const circumference = 314.16;
    const offset = circumference - (risk.score / 100) * circumference;
    const levelColor = {
      LOW: "var(--cyan)",
      MODERATE: "var(--blue)",
      HIGH: "var(--amber)",
      CRITICAL: "var(--red)",
    }[risk.level];
    gaugeFill.style.stroke = levelColor;
    gaugeFill.style.strokeDashoffset = String(offset);

    $("result-risk-explanation").textContent = risk.explanation;
    $("tally-confirmed").textContent = risk.confirmed_facts_count;
    $("tally-reported").textContent = risk.reported_claims_count;
    $("tally-unverified").textContent = risk.unverified_indicators_count;

    $("result-risk-breakdown").innerHTML = risk.breakdown
      .map((b) => {
        const pct = b.weight > 0 ? Math.min(100, Math.round((b.weighted_points / b.weight) * 100)) : 0;
        return `
          <div class="breakdown-item">
            <div class="breakdown-top">
              <span>${escapeHtml(b.factor)}</span>
              <span class="mono">${b.weighted_points} / ${b.weight} pts</span>
            </div>
            <div class="breakdown-bar"><div style="width:${pct}%"></div></div>
            <div class="breakdown-rationale">${escapeHtml(b.rationale)}</div>
          </div>
        `;
      })
      .join("");

    const gapsBox = $("result-evidence-gaps");
    if (risk.evidence_gaps && risk.evidence_gaps.length > 0) {
      gapsBox.classList.remove("hidden");
      gapsBox.innerHTML = `
        <strong>Confidence Limits &amp; Evidence Gaps (Missing evidence &ne; proof of safety):</strong>
        <ul>${risk.evidence_gaps.map((g) => `<li>${escapeHtml(g)}</li>`).join("")}</ul>
      `;
    } else {
      gapsBox.classList.add("hidden");
    }

    $("result-queries-list").innerHTML = result.queries_executed
      .map((q) => `<li>${escapeHtml(q)}</li>`)
      .join("");

    $("result-sources-list").innerHTML = result.sources_checked
      .map(
        (s) => `
        <div class="source-row">
          <div>
            <a href="${escapeHtml(safeUrl(s.base_url))}" target="_blank" rel="noopener noreferrer">${escapeHtml(s.source_name)}</a>
            <div class="activity-meta">${escapeHtml(s.note || "")}</div>
          </div>
          <span class="chip mono">${escapeHtml(s.status)} (${s.findings_count})</span>
        </div>
      `
      )
      .join("");

    const clustersGrid = $("result-clusters-grid");
    if (result.correlation_clusters.length === 0) {
      clustersGrid.innerHTML = `<div class="empty-state">No correlated incident clusters formed for this indicator.</div>`;
    } else {
      clustersGrid.innerHTML = result.correlation_clusters
        .map(
          (c) => `
          <article class="cluster-card">
            <div class="ev-top">
              <h4 class="ev-title">${escapeHtml(c.incident_topic)}</h4>
              <span class="claim-pill ${c.claim_status}">${escapeHtml(c.claim_status.replace(/_/g, " "))}</span>
            </div>
            <div class="ev-meta">
              <span class="chip">Primary: ${escapeHtml(c.primary_source)}</span>
              <span class="chip">${c.corroborated_count} source(s) grouped</span>
            </div>
            <p class="ev-desc">${escapeHtml(c.deduplicated_weight_note)}</p>
          </article>
        `
        )
        .join("");
    }

    const evGrid = $("result-evidence-grid");
    if (result.evidence.length === 0) {
      evGrid.innerHTML = `<div class="empty-state">No direct evidence items returned across checked passive adapters.</div>`;
    } else {
      evGrid.innerHTML = result.evidence.map((ev) => renderEvidenceCardHtml(ev)).join("");
    }

    const vulnsList = $("result-vulns-list");
    if (result.related_vulnerabilities.length === 0) {
      vulnsList.innerHTML = `<div class="empty-state">No CVE identifiers directly associated with this indicator.</div>`;
    } else {
      vulnsList.innerHTML = result.related_vulnerabilities
        .map(
          (v) => `
          <div class="vuln-card">
            <div class="vuln-card-top">
              <strong class="mono">${escapeHtml(v.cve_id)}</strong>
              <div class="btn-group">
                ${v.cvss_score !== null ? `<span class="severity-badge CRITICAL">CVSS ${v.cvss_score.toFixed(1)}</span>` : ""}
                ${v.kev_listed ? `<span class="severity-badge HIGH">CISA KEV</span>` : ""}
              </div>
            </div>
            <div>${escapeHtml(v.title)}</div>
            <p class="ev-desc">${escapeHtml(v.summary)}</p>
            <a class="ev-link" href="${escapeHtml(safeUrl(v.source_url))}" target="_blank" rel="noopener noreferrer">
              Official Reference <i data-lucide="external-link"></i>
            </a>
          </div>
        `
        )
        .join("");
    }

    $("result-recs-list").innerHTML = result.recommendations
      .map((rec) => `<li>${escapeHtml(rec)}</li>`)
      .join("");

    loadMlAnalysisForResult(result);
    renderIcons();
  }

  async function loadMlAnalysisForResult(result) {
    const panel = $("result-ml-panel");
    const statusChip = $("ml-model-status-chip");
    const classBadge = $("ml-classification-badge");
    const body = $("ml-panel-body");

    if (!panel || !body) return;

    if (result.indicator_type !== "url") {
      panel.classList.add("hidden");
      return;
    }

    panel.classList.remove("hidden");
    statusChip.className = "chip mono";
    statusChip.textContent = "ANALYZING...";
    classBadge.classList.add("hidden");
    body.innerHTML = `<div class="panel-sub">Running local static URL feature extraction via Random Forest ML service...</div>`;

    try {
      const ml = await apiFetch("/api/ml/predict", {
        method: "POST",
        body: JSON.stringify({ url: result.indicator }),
      });

      if (!ml.available) {
        statusChip.className = "chip chip-demo mono";
        statusChip.textContent = "ML UNAVAILABLE";
        body.innerHTML = `
          <div class="gaps-box">
            <strong>Model Status: Unavailable</strong>
            <p style="margin: 6px 0 0;">${escapeHtml(ml.error || "ML prediction service is currently offline. Existing CVSS and OSINT investigation results remain unaffected.")}</p>
          </div>
        `;
        return;
      }

      const isMalicious = ml.classification === "Potentially Malicious";
      statusChip.className = "chip chip-live mono";
      statusChip.textContent = `READY • v${ml.model_version}`;
      classBadge.className = `ml-pred-badge ${isMalicious ? "ml-flagged" : "ml-benign"}`;
      classBadge.textContent = `ML Prediction: ${ml.classification}`;
      classBadge.classList.remove("hidden");

      const probs = ml.probabilities || {};
      const benignPct = Math.round((probs["Benign"] ?? 0) * 1000) / 10;
      const malPct = Math.round((probs["Potentially Malicious"] ?? 0) * 1000) / 10;
      const features = ml.features || {};

      const featureRows = [
        ["URL Length", features.url_length],
        ["Hostname Length", features.hostname_length],
        ["Path Length", features.path_length],
        ["Dots", features.num_dots],
        ["Subdomains", features.num_subdomains],
        ["Hyphens", features.num_hyphens],
        ["Digits", features.num_digits],
        ["Special Chars", features.num_special_chars],
        ["HTTPS Used", features.is_https === 1 ? "Yes (1)" : "No (0)"],
        ["Query Params", features.query_param_count],
        ["IP Hostname", features.has_ip_hostname === 1 ? "Yes (1)" : "No (0)"],
        ["Path Depth", features.path_depth],
      ];

      body.innerHTML = `
        <div class="ml-disclaimer">
          <strong>Statistical ML Prediction Only:</strong> This Random Forest output evaluates static URL structure and is <strong>not</strong> a definitive security verdict or severity rating. It remains independent of the CVSS &amp; OSINT Risk Assessment above.
        </div>
        <p class="risk-explanation">${escapeHtml(ml.explanation || "")}</p>
        <div class="breakdown-list">
          <div class="breakdown-item">
            <div class="breakdown-top">
              <span>Potentially Malicious Probability</span>
              <span class="mono">${malPct}%</span>
            </div>
            <div class="breakdown-bar"><div style="width:${Math.min(100, malPct)}%"></div></div>
          </div>
          <div class="breakdown-item">
            <div class="breakdown-top">
              <span>Benign Probability</span>
              <span class="mono">${benignPct}%</span>
            </div>
            <div class="breakdown-bar"><div style="width:${Math.min(100, benignPct)}%"></div></div>
          </div>
        </div>
        <div class="subblock">
          <h3>Extracted URL Characteristics (Static Local Analysis)</h3>
          <div class="report-kv-grid">
            ${featureRows
              .map(
                ([label, val]) => `
                <div class="kv-box">
                  <span>${escapeHtml(label)}</span>
                  <strong class="mono">${escapeHtml(val ?? "N/A")}</strong>
                </div>
              `
              )
              .join("")}
          </div>
        </div>
        ${
          Array.isArray(ml.limitations) && ml.limitations.length
            ? `<div class="gaps-box">
                <strong>ML Scope &amp; Limitations:</strong>
                <ul>${ml.limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join("")}</ul>
              </div>`
            : ""
        }
      `;
    } catch (err) {
      statusChip.className = "chip chip-demo mono";
      statusChip.textContent = "ML ERROR";
      body.innerHTML = `
        <div class="gaps-box">
          <strong>ML Service Unavailable:</strong> ${escapeHtml(err.message)}. Existing threat intelligence and CVSS risk assessment remain unaffected.
        </div>
      `;
    }
  }

  /* ---------------- Threat & Vulnerability Intelligence ---------------- */
  async function loadThreatIntel() {
    try {
      const [feed, sources] = await Promise.all([
        apiFetch("/api/intelligence/feed"),
        apiFetch("/api/sources"),
      ]);
      state.intelFeed = feed;
      state.sourcesInfo = sources;

      $("intel-adapter-strip").innerHTML = sources.adapters
        .map(
          (a) => `
          <div class="adapter-card">
            <strong>${escapeHtml(a.source_name)}</strong>
            <span class="chip">${escapeHtml(a.category)}</span>
            <div><a href="${escapeHtml(safeUrl(a.base_url))}" target="_blank" rel="noopener noreferrer">${escapeHtml(a.base_url)}</a></div>
          </div>
        `
        )
        .join("");

      renderFilteredThreatIntel();
    } catch (err) {
      showAlert(`Failed to load Threat Intelligence feed: ${err.message}`);
    }
  }

  function renderFilteredThreatIntel() {
    const query = $("intel-filter-input").value.trim().toLowerCase();
    const claim = $("intel-claim-filter").value;

    const filtered = (state.intelFeed.threat_findings || []).filter((item) => {
      if (claim && item.claim_status !== claim) return false;
      if (query) {
        const hay = `${item.title} ${item.description} ${item.source_name} ${item.indicator}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });

    const grid = $("threat-intel-grid");
    if (filtered.length === 0) {
      grid.innerHTML = `<div class="empty-state">No stored threat intelligence findings match the current filter.</div>`;
      return;
    }

    grid.innerHTML = filtered
      .map((item) =>
        renderEvidenceCardHtml(
          item,
          `<span class="chip mono">Indicator: ${escapeHtml(item.indicator)}</span>`
        )
      )
      .join("");
    renderIcons();
  }

  async function loadVulnerabilityIntel() {
    try {
      const feed = await apiFetch("/api/intelligence/feed");
      state.intelFeed = feed;
      const container = $("vuln-intel-container");
      const vulns = feed.vulnerabilities || [];

      if (vulns.length === 0) {
        container.innerHTML = `<div class="empty-state">No CVEs recorded yet. Investigate a CVE or run the CVE demo preset to populate vulnerability intelligence.</div>`;
        return;
      }

      container.innerHTML = vulns
        .map(
          (v) => `
          <div class="vuln-card">
            <div class="vuln-card-top">
              <div>
                <strong class="mono">${escapeHtml(v.cve_id)}</strong>
                <span class="chip mono">From: ${escapeHtml(v.indicator)}</span>
              </div>
              <div class="btn-group">
                ${v.cvss_score !== null ? `<span class="severity-badge CRITICAL">CVSS ${v.cvss_score.toFixed(1)}</span>` : ""}
                ${v.kev_listed ? `<span class="severity-badge HIGH">CISA KEV</span>` : ""}
                <span class="claim-pill ${v.claim_status}">${escapeHtml(v.claim_status.replace(/_/g, " "))}</span>
              </div>
            </div>
            <strong>${escapeHtml(v.title)}</strong>
            <p class="ev-desc">${escapeHtml(v.summary)}</p>
            <div class="ev-footer">
              <span>Published: ${escapeHtml(formatDate(v.published_at))}</span>
              <a class="ev-link" href="${escapeHtml(safeUrl(v.source_url))}" target="_blank" rel="noopener noreferrer">
                Reference <i data-lucide="external-link"></i>
              </a>
            </div>
          </div>
        `
        )
        .join("");
      renderIcons();
    } catch (err) {
      showAlert(`Failed to load Vulnerability Intelligence: ${err.message}`);
    }
  }

  /* ---------------- History ---------------- */
  async function loadHistory() {
    try {
      const items = await apiFetch("/api/investigations?limit=100");
      state.history = items;
      const tbody = $("history-table-body");

      if (items.length === 0) {
        tbody.innerHTML = `<tr><td colspan="8"><div class="empty-state">No investigations found in SQLite storage.</div></td></tr>`;
        return;
      }

      tbody.innerHTML = items
        .map(
          (item) => `
          <tr>
            <td class="mono"><strong>${escapeHtml(item.indicator)}</strong></td>
            <td><span class="chip">${escapeHtml(item.indicator_type.toUpperCase())}</span></td>
            <td>
              <span class="chip ${item.mode === "LIVE_INTELLIGENCE_MODE" ? "chip-live" : "chip-demo"}">
                ${item.mode === "LIVE_INTELLIGENCE_MODE" ? "LIVE" : "DEMO"}
              </span>
            </td>
            <td><span class="severity-badge ${item.risk_level}">${item.risk_score}/100 ${item.risk_level}</span></td>
            <td class="mono">${item.evidence_count}</td>
            <td class="mono">${item.vulnerabilities_count}</td>
            <td>${escapeHtml(formatDate(item.created_at))}</td>
            <td>
              <div class="btn-group">
                <button class="btn btn-ghost btn-xs hist-open-btn" data-id="${escapeHtml(item.id)}" type="button">Inspect</button>
                <button class="btn btn-secondary btn-xs hist-rep-btn" data-id="${escapeHtml(item.id)}" type="button">Report</button>
                <button class="btn btn-danger btn-xs hist-del-btn" data-id="${escapeHtml(item.id)}" type="button" aria-label="Delete investigation">
                  <i data-lucide="trash-2"></i>
                </button>
              </div>
            </td>
          </tr>
        `
        )
        .join("");

      tbody.querySelectorAll(".hist-open-btn").forEach((btn) =>
        btn.addEventListener("click", () => openInvestigationById(btn.dataset.id))
      );
      tbody.querySelectorAll(".hist-rep-btn").forEach((btn) =>
        btn.addEventListener("click", () => openReportForInvestigation(btn.dataset.id))
      );
      tbody.querySelectorAll(".hist-del-btn").forEach((btn) =>
        btn.addEventListener("click", async () => {
          try {
            await apiFetch(`/api/investigations/${encodeURIComponent(btn.dataset.id)}`, { method: "DELETE" });
            loadHistory();
            loadOverview();
          } catch (err) {
            showAlert(`Failed to delete investigation: ${err.message}`);
          }
        })
      );
      renderIcons();
    } catch (err) {
      showAlert(`Failed to load history: ${err.message}`);
    }
  }

  /* ---------------- Reports ---------------- */
  async function loadReportsList() {
    try {
      const items = await apiFetch("/api/investigations?limit=100");
      state.history = items;
      const select = $("report-select");

      if (items.length === 0) {
        select.innerHTML = `<option value="">No investigations available</option>`;
        $("report-document").innerHTML = `<div class="empty-state">Run an investigation first to generate a Threat Report.</div>`;
        return;
      }

      const preferredId = state.currentInvestigation?.id || items[0].id;
      select.innerHTML = items
        .map(
          (i) =>
            `<option value="${escapeHtml(i.id)}">${escapeHtml(i.indicator)} (${i.indicator_type.toUpperCase()}) — ${i.risk_score}/100 ${i.risk_level} [${i.mode === "LIVE_INTELLIGENCE_MODE" ? "LIVE" : "DEMO"}]</option>`
        )
        .join("");
      select.value = preferredId;
      await fetchAndRenderReport(select.value);
    } catch (err) {
      showAlert(`Failed to load report list: ${err.message}`);
    }
  }

  async function openReportForInvestigation(investigationId) {
    switchSection("reports");
    try {
      await fetchAndRenderReport(investigationId);
      const select = $("report-select");
      if (select.querySelector(`option[value="${CSS.escape(investigationId)}"]`)) {
        select.value = investigationId;
      }
    } catch (err) {
      showAlert(`Failed to generate report: ${err.message}`);
    }
  }

  async function fetchAndRenderReport(investigationId) {
    if (!investigationId) return;
    const report = await apiFetch(`/api/investigations/${encodeURIComponent(investigationId)}/report`);
    state.currentReport = report;
    renderReportDocument(report);
  }

  function renderReportDocument(report) {
    const doc = $("report-document");
    const ind = report.investigated_indicator;
    const risk = report.overall_risk_assessment;
    const conf = report.confidence_and_limitations;

    doc.innerHTML = `
      <div class="panel-header">
        <div>
          <h2>CYBERSENTINEL THREAT INTELLIGENCE REPORT</h2>
          <p class="panel-sub mono">Report ID: ${escapeHtml(report.report_id)} &bull; Generated: ${escapeHtml(formatDate(report.generated_at))}</p>
        </div>
        <span class="chip ${report.mode === "LIVE_INTELLIGENCE_MODE" ? "chip-live" : "chip-demo"}">${escapeHtml(report.mode)}</span>
      </div>

      <div class="gaps-box">
        <strong>Operating Mode Notice:</strong> ${escapeHtml(report.mode_notice)}
      </div>

      <section class="report-section">
        <h3>1. Investigation Summary</h3>
        <p>${escapeHtml(report.investigation_summary)}</p>
      </section>

      <section class="report-section">
        <h3>2. Investigated Indicator</h3>
        <div class="report-kv-grid">
          <div class="kv-box"><span>Indicator</span><strong class="mono">${escapeHtml(ind.indicator)}</strong></div>
          <div class="kv-box"><span>Type</span><strong>${escapeHtml(String(ind.indicator_type).toUpperCase())}</strong></div>
          <div class="kv-box"><span>Investigated At</span><strong>${escapeHtml(formatDate(ind.investigated_at))}</strong></div>
          <div class="kv-box"><span>Analyst Notes</span><strong>${escapeHtml(ind.analyst_notes)}</strong></div>
        </div>
      </section>

      <section class="report-section">
        <h3>3. Overall Risk Assessment</h3>
        <p><span class="severity-badge ${risk.level}">${risk.score}/100 ${risk.level}</span> &mdash; ${escapeHtml(risk.explanation)}</p>
        <div class="breakdown-list">
          ${risk.breakdown
            .map(
              (b) => `
              <div class="breakdown-item">
                <div class="breakdown-top"><span>${escapeHtml(b.factor)}</span><span class="mono">${b.weighted_points} / ${b.weight} pts</span></div>
                <div class="breakdown-rationale">${escapeHtml(b.rationale)}</div>
              </div>
            `
            )
            .join("")}
        </div>
      </section>

      <section class="report-section">
        <h3>4. Key Findings (Deduplicated Correlation Clusters)</h3>
        ${
          report.key_findings.length === 0
            ? `<p class="panel-sub">No correlated findings recorded.</p>`
            : `<ul>${report.key_findings
                .map(
                  (f) =>
                    `<li><strong>${escapeHtml(f.headline)}</strong> [${escapeHtml(f.claim_status)}] &mdash; Primary: ${escapeHtml(f.primary_source)}. <em>${escapeHtml(f.deduplication_note)}</em></li>`
                )
                .join("")}</ul>`
        }
      </section>

      <section class="report-section">
        <h3>5. Related CVEs or Threat Intelligence</h3>
        ${
          report.related_cves_or_threat_intel.length === 0
            ? `<p class="panel-sub">No CVE identifiers directly linked.</p>`
            : `<ul>${report.related_cves_or_threat_intel
                .map(
                  (v) =>
                    `<li><strong class="mono">${escapeHtml(v.cve_id)}</strong> (${v.cvss_score !== null ? `CVSS ${v.cvss_score}` : "CVSS N/A"}${v.kev_listed ? ", CISA KEV" : ""}): ${escapeHtml(v.summary)}</li>`
                )
                .join("")}</ul>`
        }
      </section>

      <section class="report-section">
        <h3>6. Supporting Evidence</h3>
        ${
          report.supporting_evidence.length === 0
            ? `<p class="panel-sub">No supporting evidence items collected.</p>`
            : `<div class="evidence-grid">${report.supporting_evidence.map((e) => renderEvidenceCardHtml(e)).join("")}</div>`
        }
      </section>

      <section class="report-section">
        <h3>7. Source References</h3>
        ${
          report.source_references.length === 0
            ? `<p class="panel-sub">No external references matched.</p>`
            : `<ul>${report.source_references
                .map(
                  (r) =>
                    `<li>[${escapeHtml(r.claim_status)}] <strong>${escapeHtml(r.source_name)}</strong>: <a class="ev-link" href="${escapeHtml(safeUrl(r.url))}" target="_blank" rel="noopener noreferrer">${escapeHtml(r.title)} (${escapeHtml(r.url)})</a> &mdash; ${escapeHtml(r.published_at)}</li>`
                )
                .join("")}</ul>`
        }
      </section>

      <section class="report-section">
        <h3>8. Confidence and Limitations</h3>
        <p>${escapeHtml(conf.passive_collection_policy)}</p>
        <p class="mono">Confirmed Facts: ${conf.confirmed_facts} | Reported Claims: ${conf.reported_claims} | Unverified: ${conf.unverified_indicators}</p>
        <ul>${(conf.evidence_gaps || []).map((g) => `<li>${escapeHtml(g)}</li>`).join("")}</ul>
      </section>

      <section class="report-section">
        <h3>9. Defensive Recommendations</h3>
        <ul>${report.defensive_recommendations.map((rec) => `<li>${escapeHtml(rec)}</li>`).join("")}</ul>
      </section>
    `;
    renderIcons();
  }

  function exportReportJson(reportObj, filenamePrefix) {
    const blob = new Blob([JSON.stringify(reportObj, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${filenamePrefix}-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  /* ---------------- Settings ---------------- */
  async function loadSettings() {
    $("api-base-input").value = state.apiBase;
    try {
      const health = await apiFetch("/api/health");
      state.healthInfo = health;
      updateGlobalModeBadge(health);
      const tf = health.tinyfish;
      $("settings-tinyfish-status").innerHTML = `
        <div class="settings-row"><span>Operating Mode</span><strong class="mono">${escapeHtml(health.mode)}</strong></div>
        <div class="settings-row"><span>TinyFish API Configured</span><strong class="mono">${tf.configured ? "YES (Key Loaded)" : "NO (DEMO MODE)"}</strong></div>
        <div class="settings-row"><span>Configured Endpoint</span><strong class="mono">${escapeHtml(tf.endpoint)}</strong></div>
        <div class="settings-row"><span>Auth Header Format</span><strong class="mono">${escapeHtml(tf.auth_header)}</strong></div>
        <div class="settings-row"><span>Request Timeout</span><strong class="mono">${tf.timeout_seconds}s</strong></div>
        <div class="settings-row"><span>Stored Investigations</span><strong class="mono">${health.stored_investigations}</strong></div>
      `;
    } catch (err) {
      updateGlobalModeBadge(null);
      $("settings-tinyfish-status").innerHTML = `<div class="empty-state">Unable to reach backend at ${escapeHtml(state.apiBase)}: ${escapeHtml(err.message)}</div>`;
    }
  }

  /* ---------------- Event Wiring ---------------- */
  function bindEvents() {
    document.querySelectorAll("#sidebar-nav .nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchSection(btn.dataset.section));
    });

    $("close-alert-btn").addEventListener("click", hideAlert);
    $("quick-new-btn").addEventListener("click", () => switchSection("new-investigation"));
    $("quick-demo-btn").addEventListener("click", () => runDemoPreset("cve"));
    $("overview-view-all-btn").addEventListener("click", () => switchSection("history"));

    $("investigation-form").addEventListener("submit", submitInvestigation);
    document.querySelectorAll(".demo-preset-btn").forEach((btn) => {
      btn.addEventListener("click", () => runDemoPreset(btn.dataset.preset));
    });

    $("result-open-report-btn").addEventListener("click", () => {
      if (state.currentInvestigation) {
        openReportForInvestigation(state.currentInvestigation.id);
      }
    });
    $("result-export-json-btn").addEventListener("click", async () => {
      if (!state.currentInvestigation) return;
      try {
        const rep = await apiFetch(`/api/investigations/${encodeURIComponent(state.currentInvestigation.id)}/report`);
        exportReportJson(rep, `cybersentinel-report-${state.currentInvestigation.indicator}`);
      } catch (err) {
        showAlert(`JSON export failed: ${err.message}`);
      }
    });

    $("intel-filter-input").addEventListener("input", renderFilteredThreatIntel);
    $("intel-claim-filter").addEventListener("change", renderFilteredThreatIntel);
    $("refresh-history-btn").addEventListener("click", loadHistory);

    $("report-select").addEventListener("change", (e) => fetchAndRenderReport(e.target.value));
    $("report-export-json-btn").addEventListener("click", () => {
      if (state.currentReport) {
        exportReportJson(state.currentReport, `cybersentinel-report-${state.currentReport.investigation_id}`);
      }
    });
    $("report-print-btn").addEventListener("click", () => window.print());

    $("refresh-health-btn").addEventListener("click", loadSettings);
    $("save-api-base-btn").addEventListener("click", () => {
      const val = $("api-base-input").value.trim();
      if (val) {
        state.apiBase = val;
        state.staticMode = false;
        localStorage.setItem("cybersentinel_api_base", val);
      } else {
        localStorage.removeItem("cybersentinel_api_base");
        state.apiBase = DEFAULT_API_BASE;
        state.staticMode = IS_GITHUB_PAGES || window.location.protocol === "file:";
      }
      loadSettings();
      loadOverview();
    });

    $("connect-local-backend-btn").addEventListener("click", () => {
      const localUrl = "http://127.0.0.1:8000";
      $("api-base-input").value = localUrl;
      state.apiBase = localUrl;
      state.staticMode = false;
      localStorage.setItem("cybersentinel_api_base", localUrl);
      hideAlert();
      loadSettings();
      loadOverview();
    });

    $("use-static-mode-btn").addEventListener("click", () => {
      localStorage.removeItem("cybersentinel_api_base");
      state.apiBase = DEFAULT_API_BASE;
      state.staticMode = true;
      $("api-base-input").value = DEFAULT_API_BASE;
      hideAlert();
      loadSettings();
      loadOverview();
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    renderIcons();
    loadOverview();
  });
})();
