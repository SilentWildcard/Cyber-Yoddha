/* CyberSentinel (CyberYoddha) SOC Frontend Controller */

(() => {
  const DEFAULT_API_BASE =
    window.location.protocol === "file:"
      ? "http://127.0.0.1:8000"
      : window.location.origin;

  const state = {
    apiBase: localStorage.getItem("cybersentinel_api_base") || DEFAULT_API_BASE,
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

  async function apiFetch(path, options = {}) {
    const url = `${state.apiBase.replace(/\/$/, "")}${path}`;
    const response = await fetch(url, {
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
      ...options,
    });

    if (!response.ok) {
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

    if (explicitType === "cve" && !cveRe.test(val)) {
      return "Invalid CVE identifier. Example: CVE-2024-3400";
    }
    if (explicitType === "ip" && !ipv4Re.test(val) && !(val.includes(":") && ipv6Re.test(val))) {
      return "Invalid IPv4 or IPv6 address.";
    }
    if (explicitType === "domain" && !domainRe.test(val)) {
      return "Invalid domain format. Example: example.com";
    }
    if (explicitType === "url") {
      try {
        const u = new URL(val);
        if (!["http:", "https:"].includes(u.protocol)) {
          return "URL must start with http:// or https://";
        }
      } catch {
        return "Invalid URL format.";
      }
    }
    if (!explicitType) {
      const looksUrl = val.startsWith("http://") || val.startsWith("https://");
      const looksCve = cveRe.test(val);
      const looksIp = ipv4Re.test(val) || (val.includes(":") && ipv6Re.test(val));
      const looksDomain = domainRe.test(val);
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

    renderIcons();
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
        localStorage.setItem("cybersentinel_api_base", val);
        loadSettings();
        loadOverview();
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    renderIcons();
    loadOverview();
  });
})();
