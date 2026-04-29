const state = {
  meta: null,
  dashboard: null,
  uiState: null
};

const REFRESH_INTERVAL_MS = 3000;
let refreshTimer = null;
let isRefreshing = false;

const els = {
  scenarioSelect: document.querySelector("#scenarioSelect"),
  refreshButton: document.querySelector("#refreshButton"),
  resetButton: document.querySelector("#resetButton"),
  liveStatus: document.querySelector("#liveStatus"),
  metricsGrid: document.querySelector("#metricsGrid"),
  trafficChart: document.querySelector("#trafficChart"),
  signalMatrix: document.querySelector("#signalMatrix"),
  trafficTag: document.querySelector("#trafficTag"),
  incidentList: document.querySelector("#incidentList"),
  decisionEngine: document.querySelector("#decisionEngine"),
  pipelineList: document.querySelector("#pipelineList"),
  featureVector: document.querySelector("#featureVector"),
  analysisSnapshot: document.querySelector("#analysisSnapshot"),
  protocolBreakdown: document.querySelector("#protocolBreakdown"),
  mitigationGrid: document.querySelector("#mitigationGrid"),
  recommendationList: document.querySelector("#recommendationList"),
  ipTableBody: document.querySelector("#ipTableBody"),
  timelineList: document.querySelector("#timelineList")
};

const numberFormatter = new Intl.NumberFormat("en-US");

async function fetchJson(url, options) {
  const response = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...options
  });

  if (!response.ok) {
    throw new Error(`Request failed: ${response.status}`);
  }

  return response.json();
}

function formatNumber(value) {
  return numberFormatter.format(value);
}

function cloneUiState(source) {
  return {
    scenario: source.scenario,
    mitigations: {
      ...source.mitigations
    }
  };
}

function cardTone(threatLevel) {
  if (threatLevel === "Critical" || threatLevel === "High") return "is-danger";
  if (threatLevel === "Elevated") return "is-warning";
  return "is-safe";
}

function verdictTone(verdict) {
  if (verdict === "Attack confirmed" || verdict === "High-confidence attack") return "is-danger";
  if (verdict === "Investigate") return "is-warning";
  return "is-safe";
}

function createMultiLineChart(seriesList, labels) {
  const width = 760;
  const height = 280;
  const padding = 26;
  const allPoints = seriesList.flatMap((series) => series.points);
  const maxValue = Math.max(...allPoints);
  const minValue = Math.min(...allPoints);
  const range = Math.max(1, maxValue - minValue);
  const stepX = (width - padding * 2) / (seriesList[0].points.length - 1);

  const buildPath = (points) =>
    points
      .map((value, index) => {
        const x = padding + index * stepX;
        const y = height - padding - ((value - minValue) / range) * (height - padding * 2);
        return `${index === 0 ? "M" : "L"} ${x} ${y}`;
      })
      .join(" ");

  const observed = seriesList.find((series) => series.fill);
  const observedPath = buildPath(observed.points);
  const areaPath = `${observedPath} L ${width - padding} ${height - padding} L ${padding} ${height - padding} Z`;

  return `
    <svg viewBox="0 0 ${width} ${height}" role="img" aria-label="${labels.title}">
      <defs>
        <linearGradient id="${labels.gradientId}" x1="0%" x2="0%" y1="0%" y2="100%">
          <stop offset="0%" stop-color="${observed.color}" stop-opacity="0.38"></stop>
          <stop offset="100%" stop-color="${observed.color}" stop-opacity="0.04"></stop>
        </linearGradient>
      </defs>
      <line x1="${padding}" y1="${height - padding}" x2="${width - padding}" y2="${height - padding}" stroke="rgba(236, 244, 255, 0.12)" />
      <line x1="${padding}" y1="${padding}" x2="${padding}" y2="${height - padding}" stroke="rgba(236, 244, 255, 0.12)" />
      <path d="${areaPath}" fill="url(#${labels.gradientId})"></path>
      ${seriesList
        .map((series) => {
          const dash = series.dashed ? ' stroke-dasharray="8 8"' : "";
          return `<path d="${buildPath(series.points)}" fill="none" stroke="${series.color}" stroke-width="4"${dash} stroke-linecap="round"></path>`;
        })
        .join("")}
      ${seriesList
        .map((series) =>
          series.points
            .map((value, index) => {
              const x = padding + index * stepX;
              const y = height - padding - ((value - minValue) / range) * (height - padding * 2);
              return `<circle cx="${x}" cy="${y}" r="${series.fill ? 4 : 3}" fill="${series.color}" opacity="${series.fill ? 1 : 0.9}" />`;
            })
            .join("")
        )
        .join("")}
      <text x="${padding}" y="18" class="axis-label">${labels.top}</text>
      <text x="${width - 170}" y="18" class="axis-label">${labels.legend}</text>
      <text x="${width - padding - 70}" y="${height - 6}" class="axis-label">${labels.bottom}</text>
    </svg>
  `;
}

function renderMetrics(summary) {
  const cards = [
    {
      label: "Threat Level",
      value: summary.threatLevel,
      foot: `Threat score ${summary.threatScore}/100`,
      tone: cardTone(summary.threatLevel)
    },
    {
      label: "Decision Consensus",
      value: summary.consensus,
      foot: "Signals above the alert threshold",
      tone: summary.consensus.startsWith("0") || summary.consensus.startsWith("1") ? "is-safe" : "is-warning"
    },
    {
      label: "Current Requests/sec",
      value: formatNumber(summary.currentRps),
      foot: `Moving baseline ${formatNumber(summary.baselineRps)} rps`,
      tone: summary.currentRps > summary.baselineRps * 2 ? "is-danger" : "is-safe"
    },
    {
      label: "Baseline Deviation",
      value: summary.zScore,
      foot: "Adaptive time-series anomaly score",
      tone: "is-warning"
    },
    {
      label: "Entropy Shift",
      value: summary.sourceEntropyDelta,
      foot: "Source IP distribution change",
      tone: summary.sourceEntropyDelta.startsWith("+") || summary.sourceEntropyDelta.startsWith("-") ? "is-warning" : "is-safe"
    },
    {
      label: "Session Completion",
      value: summary.sessionCompletionRate,
      foot: "Lower rates suggest bot traffic",
      tone: parseInt(summary.sessionCompletionRate, 10) < 55 ? "is-danger" : "is-safe"
    },
    {
      label: "ML Anomaly Score",
      value: summary.anomalyScore,
      foot: "Hybrid anomaly detector confidence",
      tone: parseInt(summary.anomalyScore, 10) >= 70 ? "is-danger" : "is-warning"
    }
  ];

  els.metricsGrid.innerHTML = cards
    .map(
      (card) => `
        <article class="panel metric-card ${card.tone}">
          <p class="metric-label">${card.label}</p>
          <p class="metric-value">${card.value}</p>
          <p class="metric-foot">${card.foot}</p>
        </article>
      `
    )
    .join("");
}

function renderIncidents(incidents) {
  if (!incidents.length) {
    els.incidentList.innerHTML = `
      <article class="incident">
        <div class="incident-header">
          <strong>No active incidents</strong>
          <span class="pill status-enabled">Stable</span>
        </div>
        <p>The multi-layer engine does not see enough abnormal evidence to raise an attack alert.</p>
      </article>
    `;
    return;
  }

  els.incidentList.innerHTML = incidents
    .map(
      (incident) => `
        <article class="incident">
          <div class="incident-header">
            <strong>${incident.type}</strong>
            <span class="pill severity-${incident.severity.toLowerCase()}">${incident.severity}</span>
          </div>
          <p>${incident.evidence}</p>
          <p><strong>Mitigation:</strong> ${incident.recommendation}</p>
        </article>
      `
    )
    .join("");
}

function renderSignalMatrix(signals, decision) {
  els.signalMatrix.innerHTML = `
    <div class="signal-note">
      <strong>${decision.triggeredSignals}/${decision.totalSignals} layers triggered</strong>
      <p>An alert needs at least ${decision.threshold} layers to agree before the engine treats the event as a likely DDoS attack.</p>
    </div>
    <div class="signal-list">
      ${signals
        .map(
          (signal) => `
            <div class="signal-item">
              <div class="signal-meta">
                <strong>${signal.label}</strong>
                <span>${signal.score}%</span>
              </div>
              <div class="meter">
                <div class="meter-fill ${signal.triggered ? "active" : ""}" style="width: ${signal.score}%;"></div>
              </div>
              <p>${signal.status}</p>
            </div>
          `
        )
        .join("")}
    </div>
  `;
}

function renderDecisionEngine(decision, signals) {
  els.decisionEngine.innerHTML = `
    <article class="decision-callout ${verdictTone(decision.verdict)}">
      <div class="incident-header">
        <div>
          <p class="decision-label">Verdict</p>
          <h3>${decision.verdict}</h3>
        </div>
        <span class="pill">${decision.detectionConfidence}% confidence</span>
      </div>
      <p>${decision.rationale}</p>
      <div class="decision-meta">
        <span class="tag">Threshold ${decision.threshold}</span>
        <span class="tag">${decision.triggeredSignals}/${decision.totalSignals} layers active</span>
      </div>
    </article>
    ${signals
      .map(
        (signal) => `
          <article class="incident">
            <div class="incident-header">
              <strong>${signal.label}</strong>
              <span class="pill ${signal.triggered ? "status-alert" : ""}">${signal.status}</span>
            </div>
            <p>${signal.detail}</p>
          </article>
        `
      )
      .join("")}
  `;
}

function renderPipeline(pipeline, featureVector) {
  els.pipelineList.innerHTML = pipeline
    .map(
      (step, index) => `
        <article class="recommendation">
          <div class="incident-header">
            <strong>Step ${index + 1}</strong>
            <span class="pill">Pipeline</span>
          </div>
          <p><strong>${step.title}:</strong> ${step.detail}</p>
        </article>
      `
    )
    .join("");

  els.featureVector.innerHTML = featureVector
    .map(
      (feature) => `
        <article class="feature-card">
          <p class="metric-label">${feature.label}</p>
          <p class="feature-value">${feature.value}</p>
          <p class="metric-foot">${feature.detail}</p>
        </article>
      `
    )
    .join("");
}

function renderAnalysisSnapshot(snapshot) {
  els.analysisSnapshot.innerHTML = snapshot
    .map(
      (item) => `
        <article class="stat-card">
          <p class="metric-label">${item.label}</p>
          <p class="feature-value">${item.value}</p>
          <p class="metric-foot">${item.detail}</p>
        </article>
      `
    )
    .join("");
}

function renderProtocols(protocolBreakdown) {
  const palette = {
    HTTP: "#4da3ff",
    UDP: "#f59e0b",
    "TCP SYN": "#fb7185",
    TLS: "#6ee7b7",
    DNS: "#b794f4"
  };

  els.protocolBreakdown.innerHTML = Object.entries(protocolBreakdown)
    .map(([label, ratio]) => {
      const percent = Math.round(ratio * 100);
      return `
        <div class="protocol-row">
          <div class="protocol-meta">
            <strong>${label}</strong>
            <span>${percent}%</span>
          </div>
          <div class="protocol-bar">
            <div class="protocol-fill" style="width: ${percent}%; background: ${palette[label]};"></div>
          </div>
        </div>
      `;
    })
    .join("");
}

function renderMitigations(mitigations) {
  els.mitigationGrid.innerHTML = mitigations
    .map(
      (item) => `
        <article class="mitigation-card">
          <div class="mitigation-header">
            <div>
              <strong>${item.label}</strong>
              <p>${item.impact}</p>
            </div>
            <button class="toggle ${item.enabled ? "active" : ""}" data-mitigation-id="${item.id}" type="button">
              ${item.enabled ? "Enabled" : "Enable"}
            </button>
          </div>
        </article>
      `
    )
    .join("");

  document.querySelectorAll("[data-mitigation-id]").forEach((button) => {
    button.addEventListener("click", async () => {
      const id = button.getAttribute("data-mitigation-id");
      button.disabled = true;
      try {
        const enabled = !button.classList.contains("active");
        state.uiState.mitigations[id] = enabled;
        await loadDashboard();
      } finally {
        button.disabled = false;
      }
    });
  });
}

function renderRecommendations(recommendations) {
  els.recommendationList.innerHTML = recommendations
    .map(
      (item, index) => `
        <article class="recommendation">
          <div class="incident-header">
            <strong>Action ${index + 1}</strong>
            <span class="pill">Priority</span>
          </div>
          <p>${item}</p>
        </article>
      `
    )
    .join("");
}

function renderIpTable(ips) {
  els.ipTableBody.innerHTML = ips
    .map(
      (item) => `
        <tr>
          <td>${item.ip}</td>
          <td>${formatNumber(item.requests)}</td>
          <td>${formatNumber(item.packetSize)} B</td>
          <td>${item.protocol}</td>
          <td><span class="risk-badge">${item.risk}</span></td>
          <td><span class="state-badge state-${item.status.toLowerCase()}">${item.status}</span></td>
        </tr>
      `
    )
    .join("");
}

function renderTimeline(items) {
  els.timelineList.innerHTML = items
    .map(
      (item) => `
        <article class="timeline-item">
          <div class="timeline-time">${item.time}</div>
          <strong>${item.label}</strong>
          <p>${item.detail}</p>
        </article>
      `
    )
    .join("");
}

function setLiveStatus(dashboard) {
  const time = new Date(dashboard.generatedAt).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  });

  els.liveStatus.textContent = `${dashboard.decision.verdict} for ${dashboard.scenario.name} at ${time} - auto-refresh 3s`;
}

function updateDashboard(dashboard) {
  state.dashboard = dashboard;
  if (dashboard.inputState) {
    state.uiState = cloneUiState(dashboard.inputState);
  }

  const {
    summary,
    series,
    incidents,
    signals,
    decision,
    telemetryPipeline,
    featureVector,
    analysisSnapshot,
    protocolBreakdown,
    mitigations,
    recommendations,
    suspiciousIps,
    timeline
  } = dashboard;

  renderMetrics(summary);
  renderIncidents(incidents);
  renderSignalMatrix(signals, decision);
  renderDecisionEngine(decision, signals);
  renderPipeline(telemetryPipeline, featureVector);
  renderAnalysisSnapshot(analysisSnapshot);
  renderProtocols(protocolBreakdown);
  renderMitigations(mitigations);
  renderRecommendations(recommendations);
  renderIpTable(suspiciousIps);
  renderTimeline(timeline);

  els.trafficTag.textContent = `${summary.zScore} from baseline`;
  els.trafficChart.innerHTML = createMultiLineChart(
    [
      {
        name: "Baseline",
        points: series.trafficBaseline,
        color: "#7dd3fc",
        dashed: true,
        fill: false
      },
      {
        name: "Observed",
        points: series.trafficObserved,
        color: "#6ee7b7",
        dashed: false,
        fill: true
      }
    ],
    {
      title: "Observed traffic versus moving baseline",
      top: `${formatNumber(Math.max(...series.trafficObserved))} rps peak`,
      bottom: "14 time windows",
      legend: "Baseline vs observed",
      gradientId: "trafficGradient"
    }
  );

  setLiveStatus(dashboard);
}

async function loadMeta() {
  const meta = await fetchJson("/api/meta");
  state.meta = meta;

  if (!state.uiState) {
    state.uiState = cloneUiState(meta.defaultState);
  }

  els.scenarioSelect.innerHTML = meta.scenarios
    .map((scenario) => `<option value="${scenario.id}">${scenario.name}</option>`)
    .join("");
}

async function loadDashboard() {
  if (isRefreshing) {
    return;
  }

  isRefreshing = true;
  try {
    const dashboard = await fetchJson("/api/dashboard", {
      method: "POST",
      body: JSON.stringify(state.uiState ?? state.meta?.defaultState ?? {})
    });
    updateDashboard(dashboard);
    els.scenarioSelect.value = dashboard.scenario.id;
  } finally {
    isRefreshing = false;
  }
}

function startAutoRefresh() {
  if (refreshTimer) {
    window.clearInterval(refreshTimer);
  }

  refreshTimer = window.setInterval(() => {
    loadDashboard().catch((error) => {
      console.error(error);
      els.liveStatus.textContent = "Unable to refresh dashboard data.";
    });
  }, REFRESH_INTERVAL_MS);
}

async function initialize() {
  await loadMeta();
  await loadDashboard();

  els.scenarioSelect.addEventListener("change", async (event) => {
    state.uiState.scenario = event.target.value;
    await loadDashboard();
  });

  els.refreshButton.addEventListener("click", loadDashboard);

  els.resetButton.addEventListener("click", async () => {
    state.uiState = cloneUiState(state.meta.defaultState);
    await loadDashboard();
    els.scenarioSelect.value = state.uiState.scenario;
  });

  startAutoRefresh();
}

initialize().catch((error) => {
  console.error(error);
  els.liveStatus.textContent = "Unable to load dashboard data.";
});
