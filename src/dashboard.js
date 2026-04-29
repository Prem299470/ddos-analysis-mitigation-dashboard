import { MITIGATION_OPTIONS, SCENARIOS } from "./data.js";

const IP_POOL = [
  "203.0.113.24",
  "198.51.100.42",
  "45.83.14.9",
  "185.17.92.41",
  "91.240.118.6",
  "103.241.227.17",
  "172.67.184.11",
  "104.26.2.12",
  "146.70.85.101",
  "89.248.172.16"
];

function clamp(value, min, max) {
  return Math.min(Math.max(value, min), max);
}

function randomBetween(min, max) {
  return min + Math.random() * (max - min);
}

function randomInt(min, max) {
  return Math.round(randomBetween(min, max));
}

function average(values) {
  return values.reduce((sum, value) => sum + value, 0) / values.length;
}

function standardDeviation(values) {
  const mean = average(values);
  const variance = average(values.map((value) => (value - mean) ** 2));
  return Math.sqrt(variance);
}

function formatPercent(value) {
  return `${Math.round(value * 100)}%`;
}

function formatSignedPercent(value) {
  const percent = Math.round(value * 100);
  return `${percent > 0 ? "+" : ""}${percent}%`;
}

function moveToward(value, target, ratio) {
  return value + (target - value) * ratio;
}

function normalize(value, min, max) {
  if (max <= min) {
    return 0;
  }

  return clamp((value - min) / (max - min), 0, 1);
}

function severityFromScore(score) {
  if (score >= 85) {
    return "Critical";
  }

  if (score >= 65) {
    return "High";
  }

  if (score >= 45) {
    return "Medium";
  }

  return "Low";
}

function signalStatus(score) {
  if (score >= 80) {
    return "Confirmed";
  }

  if (score >= 65) {
    return "Triggered";
  }

  if (score >= 45) {
    return "Watch";
  }

  return "Normal";
}

function buildBaselineSeries(center, spread, points) {
  return Array.from({ length: points }, (_, index) => {
    const wave = Math.sin(index / 2.2) * spread * 0.32;
    const drift = Math.cos(index / 4.8) * spread * 0.18;
    const jitter = randomBetween(-spread, spread);
    return Math.max(20, Math.round(center + wave + drift + jitter));
  });
}

function buildObservedSeries(baselineSeries, scenario) {
  const points = baselineSeries.length;

  return baselineSeries.map((value, index) => {
    const progress = index / (points - 1);
    const attackRamp = clamp((progress - 0.35) / 0.65, 0, 1);
    const amplification = 1 + (scenario.trafficLevel - 1) * attackRamp * randomBetween(0.48, 0.92);
    const jitter = randomBetween(-value * 0.08, value * 0.1);
    return Math.max(25, Math.round(value * amplification + jitter));
  });
}

function buildProtocolBreakdown(scenarioId, severity) {
  const defaults = {
    HTTP: 0.44,
    UDP: 0.17,
    "TCP SYN": 0.14,
    TLS: 0.18,
    DNS: 0.07
  };

  function normalizeBreakdown(values) {
    const total = Object.values(values).reduce((sum, value) => sum + value, 0);
    return Object.fromEntries(
      Object.entries(values).map(([key, value]) => [key, value / total])
    );
  }

  if (scenarioId === "synFlood") {
    return normalizeBreakdown({
      HTTP: 0.15,
      UDP: 0.11,
      "TCP SYN": 0.54 + severity * 0.08,
      TLS: 0.12,
      DNS: 0.08
    });
  }

  if (scenarioId === "udpFlood") {
    return normalizeBreakdown({
      HTTP: 0.12,
      UDP: 0.56 + severity * 0.09,
      "TCP SYN": 0.1,
      TLS: 0.11,
      DNS: 0.11
    });
  }

  if (scenarioId === "httpFlood") {
    return normalizeBreakdown({
      HTTP: 0.58 + severity * 0.05,
      UDP: 0.09,
      "TCP SYN": 0.11,
      TLS: 0.15,
      DNS: 0.07
    });
  }

  if (scenarioId === "mixedAttack") {
    return normalizeBreakdown({
      HTTP: 0.31,
      UDP: 0.25 + severity * 0.04,
      "TCP SYN": 0.28 + severity * 0.05,
      TLS: 0.09,
      DNS: 0.07
    });
  }

  return normalizeBreakdown(defaults);
}

function scenarioProtocolNarrative(scenario) {
  if (scenario.id === "synFlood") {
    return "Many SYN packets arrive without the TCP handshake being completed.";
  }

  if (scenario.id === "udpFlood") {
    return "UDP packet volume and port spread suggest flood or amplification behavior.";
  }

  if (scenario.id === "httpFlood") {
    return "HTTP requests arrive in uniform, high-speed bursts that do not resemble real browsing sessions.";
  }

  if (scenario.id === "mixedAttack") {
    return "Multiple protocol anomalies appear together across TCP, UDP, and application-layer traffic.";
  }

  return "Connection setup, protocol balance, and session completion remain close to the learned baseline.";
}

function createTelemetry(scenario) {
  const baselineCenter = randomInt(145, 190);
  const baselineTraffic = buildBaselineSeries(baselineCenter, baselineCenter * 0.12, 14);
  const observedTraffic = buildObservedSeries(baselineTraffic, scenario);
  const baselineUniqueIps = randomInt(28, 46);
  const sourceEntropyBaseline = randomBetween(0.62, 0.78);
  const portEntropyBaseline = randomBetween(0.48, 0.66);
  const protocolBreakdown = buildProtocolBreakdown(scenario.id, scenario.suspiciousIpPressure);

  return {
    baselineTraffic,
    observedTraffic,
    baselineUniqueIps,
    uniqueIps: Math.round(
      baselineUniqueIps * (1 + scenario.uniqueIpSpread * 3.4 + (scenario.trafficLevel - 1) * 0.2)
    ),
    avgPacketSize: Math.round(
      520 + scenario.abnormalPacketPressure * 1180 + randomBetween(-55, 85)
    ),
    abnormalPacketRatio: clamp(
      0.03 + scenario.abnormalPacketPressure * 0.56 + randomBetween(-0.02, 0.03),
      0.01,
      0.94
    ),
    abusiveIps: Math.max(1, Math.round(1 + scenario.suspiciousIpPressure * 8 + randomBetween(-1, 1))),
    topIpShare: clamp(
      0.08 + scenario.suspiciousIpPressure * 0.26 - scenario.uniqueIpSpread * 0.04 + randomBetween(-0.015, 0.02),
      0.08,
      0.42
    ),
    sourceEntropyBaseline,
    sourceEntropyCurrent: clamp(
      sourceEntropyBaseline + scenario.entropyDirection * scenario.entropyShift * 0.42 + randomBetween(-0.03, 0.03),
      0.08,
      0.98
    ),
    portEntropyBaseline,
    portEntropyCurrent: clamp(
      portEntropyBaseline + scenario.entropyDirection * scenario.entropyShift * 0.3 + randomBetween(-0.03, 0.03),
      0.08,
      0.98
    ),
    sessionCompletionRate: clamp(
      0.9 - scenario.sessionAnomaly * 0.74 + randomBetween(-0.04, 0.04),
      0.05,
      0.98
    ),
    avgInterRequestGapMs: Math.round(
      clamp(1220 - scenario.behaviorPressure * 1070 + randomBetween(-80, 85), 45, 1500)
    ),
    repeatRequestRatio: clamp(
      0.14 + scenario.behaviorPressure * 0.69 + randomBetween(-0.04, 0.04),
      0.08,
      0.96
    ),
    handshakeCompletionRate: clamp(
      0.95 - scenario.handshakeFailure * 0.8 + randomBetween(-0.03, 0.03),
      0.04,
      0.99
    ),
    halfOpenConnectionRate: clamp(
      0.03 + scenario.handshakeFailure * 0.7 + randomBetween(-0.02, 0.03),
      0.02,
      0.95
    ),
    anomalyBias: randomBetween(4, 10),
    protocolBreakdown,
    protocolNarrative: scenarioProtocolNarrative(scenario)
  };
}

function applyTrafficReduction(series, factor, trailingPoints) {
  const start = Math.max(0, series.length - trailingPoints);
  return series.map((value, index) => {
    if (index < start) {
      return value;
    }

    return Math.round(value * factor);
  });
}

function normalizeProtocolBreakdown(values) {
  const total = Object.values(values).reduce((sum, value) => sum + value, 0);
  return Object.fromEntries(
    Object.entries(values).map(([key, value]) => [key, value / total])
  );
}

function applyMitigationEffects(telemetry, mitigationState) {
  const adjusted = {
    ...telemetry,
    baselineTraffic: [...telemetry.baselineTraffic],
    observedTraffic: [...telemetry.observedTraffic],
    protocolBreakdown: { ...telemetry.protocolBreakdown }
  };

  if (mitigationState.rateLimit) {
    adjusted.observedTraffic = applyTrafficReduction(adjusted.observedTraffic, 0.73, 5);
    adjusted.avgInterRequestGapMs = Math.round(adjusted.avgInterRequestGapMs * 1.45);
    adjusted.repeatRequestRatio = clamp(adjusted.repeatRequestRatio * 0.84, 0.04, 0.96);
  }

  if (mitigationState.blockIps) {
    adjusted.abusiveIps = Math.max(0, adjusted.abusiveIps - 3);
    adjusted.uniqueIps = Math.max(6, Math.round(adjusted.uniqueIps * 0.9));
    adjusted.topIpShare = clamp(adjusted.topIpShare * 0.76, 0.05, 0.4);
    adjusted.sessionCompletionRate = clamp(adjusted.sessionCompletionRate + 0.08, 0.05, 0.99);
    adjusted.sourceEntropyCurrent = moveToward(
      adjusted.sourceEntropyCurrent,
      adjusted.sourceEntropyBaseline,
      0.25
    );
  }

  if (mitigationState.filterPackets) {
    adjusted.avgPacketSize = Math.round(adjusted.avgPacketSize * 0.76);
    adjusted.abnormalPacketRatio = clamp(adjusted.abnormalPacketRatio * 0.5, 0.01, 0.94);
    adjusted.portEntropyCurrent = moveToward(
      adjusted.portEntropyCurrent,
      adjusted.portEntropyBaseline,
      0.2
    );
  }

  if (mitigationState.firewallRules) {
    adjusted.observedTraffic = applyTrafficReduction(adjusted.observedTraffic, 0.84, 4);
    adjusted.handshakeCompletionRate = clamp(adjusted.handshakeCompletionRate + 0.24, 0.04, 0.99);
    adjusted.halfOpenConnectionRate = clamp(adjusted.halfOpenConnectionRate * 0.55, 0.01, 0.95);
    adjusted.sessionCompletionRate = clamp(adjusted.sessionCompletionRate + 0.05, 0.05, 0.99);
    adjusted.sourceEntropyCurrent = moveToward(
      adjusted.sourceEntropyCurrent,
      adjusted.sourceEntropyBaseline,
      0.22
    );
    adjusted.protocolBreakdown = normalizeProtocolBreakdown({
      ...adjusted.protocolBreakdown,
      HTTP: adjusted.protocolBreakdown.HTTP + 0.04,
      UDP: Math.max(0.04, adjusted.protocolBreakdown.UDP - 0.03),
      "TCP SYN": Math.max(0.04, adjusted.protocolBreakdown["TCP SYN"] - 0.04)
    });
  }

  return adjusted;
}

function finalizeTelemetry(telemetry) {
  const baselineWindow = telemetry.baselineTraffic.slice(-6);
  const movingAverage = average(baselineWindow);
  const stdDev = Math.max(12, movingAverage * 0.16, standardDeviation(baselineWindow));
  const currentRps = telemetry.observedTraffic.at(-1);
  const peakRps = Math.max(...telemetry.observedTraffic);
  const sourceEntropyDelta = telemetry.sourceEntropyCurrent - telemetry.sourceEntropyBaseline;
  const portEntropyDelta = telemetry.portEntropyCurrent - telemetry.portEntropyBaseline;
  const zScore = clamp((currentRps - movingAverage) / stdDev, -14.9, 14.9);
  const expectedUpperBound = movingAverage + stdDev * 2;
  const breachWindows = telemetry.observedTraffic.filter((value) => value > expectedUpperBound).length;
  const sustainedBreachRatio = breachWindows / telemetry.observedTraffic.length;
  const currentBaselineRatio = currentRps / movingAverage;
  const peakBaselineRatio = peakRps / movingAverage;
  const upperBoundRatio = currentRps / expectedUpperBound;

  return {
    ...telemetry,
    movingAverage,
    stdDev,
    currentRps,
    peakRps,
    expectedUpperBound,
    zScore,
    breachWindows,
    sustainedBreachRatio,
    currentBaselineRatio,
    peakBaselineRatio,
    upperBoundRatio,
    sourceEntropyDelta,
    portEntropyDelta,
    abnormalPackets: Math.round(currentRps * telemetry.abnormalPacketRatio),
    completedSessions: Math.max(4, Math.round(telemetry.uniqueIps * telemetry.sessionCompletionRate * 1.8))
  };
}

function buildSignals(telemetry, scenario) {
  const trafficScore = clamp(
    (
      normalize(telemetry.currentBaselineRatio, 1.05, 4.1) * 0.3 +
      normalize(telemetry.upperBoundRatio, 0.95, 2.7) * 0.22 +
      normalize(telemetry.sustainedBreachRatio, 0.12, 0.78) * 0.2 +
      normalize(telemetry.peakBaselineRatio, 1.1, 4.5) * 0.16 +
      normalize(Math.abs(telemetry.zScore), 1.4, 13.5) * 0.12
    ) * 100,
    0,
    100
  );

  const behaviorScore = clamp(
    (
      (1 - telemetry.sessionCompletionRate) * 0.42 +
      telemetry.repeatRequestRatio * 0.36 +
      normalize(1200 - telemetry.avgInterRequestGapMs, 0, 1100) * 0.22
    ) * 100,
    0,
    100
  );

  const entropyMagnitude = Math.abs(telemetry.sourceEntropyDelta) * 0.62 + Math.abs(telemetry.portEntropyDelta) * 0.38;
  const entropyScore = clamp(normalize(entropyMagnitude, 0.04, 0.25) * 100, 0, 100);

  let protocolScore = (
    (1 - telemetry.handshakeCompletionRate) * 0.52 +
    telemetry.halfOpenConnectionRate * 0.28 +
    telemetry.abnormalPacketRatio * 0.2
  ) * 100;

  if (scenario.id === "udpFlood") {
    protocolScore +=
      normalize(telemetry.protocolBreakdown.UDP, 0.28, 0.62) * 18 +
      telemetry.abnormalPacketRatio * 14 +
      8;
  }

  if (scenario.id === "httpFlood") {
    protocolScore +=
      normalize(telemetry.protocolBreakdown.HTTP, 0.45, 0.7) * 18 +
      telemetry.repeatRequestRatio * 16 +
      (1 - telemetry.sessionCompletionRate) * 10;
  }

  if (scenario.id === "mixedAttack") {
    protocolScore += 10;
  }

  protocolScore = clamp(protocolScore, 0, 100);

  const hybridBoost =
    (behaviorScore >= 65 && trafficScore >= 45 ? 6 : 0) +
    (protocolScore >= 55 && entropyScore >= 40 ? 4 : 0) +
    (scenario.id === "udpFlood"
      ? normalize(telemetry.protocolBreakdown.UDP, 0.3, 0.62) * 10
      : 0) +
    (scenario.id === "httpFlood"
      ? normalize(telemetry.protocolBreakdown.HTTP, 0.45, 0.68) * 8
      : 0);

  const mlScore = clamp(
    trafficScore * 0.24 +
      behaviorScore * 0.23 +
      entropyScore * 0.17 +
      protocolScore * 0.22 +
      scenario.mlDifficulty * 16 +
      telemetry.anomalyBias +
      hybridBoost,
    0,
    100
  );

  return [
    {
      id: "baseline",
      label: "Time-Based Baseline Analysis",
      score: Math.round(trafficScore),
      detail: `Observed traffic is ${Math.round(telemetry.currentRps).toLocaleString()} rps against a moving baseline of ${Math.round(telemetry.movingAverage).toLocaleString()} rps (${telemetry.zScore.toFixed(1)} sigma) and stays above the adaptive bound in ${telemetry.breachWindows}/${telemetry.observedTraffic.length} windows.`
    },
    {
      id: "behavior",
      label: "Behavior-Based Analysis",
      score: Math.round(behaviorScore),
      detail: `Session completion dropped to ${formatPercent(telemetry.sessionCompletionRate)}, repeat request ratio reached ${formatPercent(telemetry.repeatRequestRatio)}, and the average inter-request gap fell to ${telemetry.avgInterRequestGapMs} ms.`
    },
    {
      id: "entropy",
      label: "Entropy Analysis",
      score: Math.round(entropyScore),
      detail: `Source IP entropy changed ${formatSignedPercent(telemetry.sourceEntropyDelta)} and port entropy changed ${formatSignedPercent(telemetry.portEntropyDelta)} from the learned baseline.`
    },
    {
      id: "protocol",
      label: "Protocol-Level Checks",
      score: Math.round(protocolScore),
      detail: `${telemetry.protocolNarrative} TCP handshake completion is ${formatPercent(telemetry.handshakeCompletionRate)} with ${formatPercent(telemetry.halfOpenConnectionRate)} half-open connections.`
    },
    {
      id: "ml",
      label: "Anomaly Detection Model",
      score: Math.round(mlScore),
      detail: `A lightweight anomaly detector compares the current feature vector to historical baseline clusters and returns ${Math.round(mlScore)}% anomaly confidence.`
    }
  ].map((signal) => ({
    ...signal,
    triggered: signal.score >= 65,
    status: signalStatus(signal.score)
  }));
}

function buildDecision(signals) {
  const triggeredSignals = signals.filter((signal) => signal.triggered).length;
  const averageScore = average(signals.map((signal) => signal.score));
  const softEvidenceCount = signals.filter((signal) => signal.score >= 55).length;
  const layeredSuspicionBonus =
    softEvidenceCount >= 2 ? 4 : 0;
  const detectionConfidence = Math.round(
    clamp(averageScore * 0.72 + triggeredSignals * 8 + layeredSuspicionBonus, 0, 100)
  );

  const threatLevel =
    detectionConfidence >= 82 ? "Critical" :
    detectionConfidence >= 65 ? "High" :
    detectionConfidence >= 38 ? "Elevated" :
    "Low";

  const verdict =
    triggeredSignals >= 4 ? "Attack confirmed" :
    triggeredSignals >= 3 ? "High-confidence attack" :
    detectionConfidence >= 38 || softEvidenceCount >= 2 ? "Investigate" :
    "Normal traffic";

  const rationale =
    triggeredSignals >= 3
      ? `${triggeredSignals} of ${signals.length} independent layers agree that traffic behavior deviates from the learned baseline, which reduces false positives.`
      : softEvidenceCount >= 2
        ? `Several layers are moderately suspicious at the same time, so the engine raises an investigation state instead of dismissing the traffic as normal.`
      : `Only ${triggeredSignals} of ${signals.length} layers are above the attack threshold, so the engine keeps the event below confirmed-attack status.`;

  return {
    detectionConfidence,
    threatLevel,
    threatScore: detectionConfidence,
    verdict,
    triggeredSignals,
    softEvidenceCount,
    totalSignals: signals.length,
    threshold: 3,
    rationale
  };
}

function buildMitigationStatus(mitigationState) {
  return MITIGATION_OPTIONS.map((option) => ({
    ...option,
    enabled: Boolean(mitigationState[option.id])
  }));
}

function buildIncidents(telemetry, signals, decision, mitigationState) {
  const incidents = [];
  const signalMap = Object.fromEntries(signals.map((signal) => [signal.id, signal]));

  if (signalMap.baseline.score >= 45 && telemetry.currentRps > telemetry.expectedUpperBound) {
    incidents.push({
      type: "Sudden spike versus moving baseline",
      severity: severityFromScore(signalMap.baseline.score),
      evidence: `${Math.round(telemetry.currentRps).toLocaleString()} rps exceeds the adaptive upper bound of ${Math.round(telemetry.expectedUpperBound).toLocaleString()} rps.`,
      recommendation: mitigationState.rateLimit ? "Rate limiting is already reducing the spike." : "Rate limit traffic so volumetric bursts stop overwhelming the service."
    });
  }

  if (signalMap.behavior.score >= 55) {
    incidents.push({
      type: "Behavior anomaly and repeated source pressure",
      severity: severityFromScore(signalMap.behavior.score),
      evidence: `${telemetry.abusiveIps} source IPs are repeatedly crossing the request threshold while session completion is only ${formatPercent(telemetry.sessionCompletionRate)}.`,
      recommendation: mitigationState.blockIps ? "Abusive IPs are being blocked automatically." : "Block the most aggressive IPs and challenge repeated request bursts."
    });
  }

  if (telemetry.avgPacketSize > 1050 || telemetry.abnormalPacketRatio > 0.2 || signalMap.entropy.score >= 60) {
    incidents.push({
      type: "Entropy shift and abnormal packet structure",
      severity: severityFromScore(Math.max(signalMap.entropy.score, Math.round(telemetry.abnormalPacketRatio * 100))),
      evidence: `Average packet size is ${telemetry.avgPacketSize} bytes, abnormal packet ratio is ${formatPercent(telemetry.abnormalPacketRatio)}, and the traffic structure changed ${formatSignedPercent(telemetry.sourceEntropyDelta)} in source entropy.`,
      recommendation: mitigationState.filterPackets ? "Packet filtering is suppressing malformed traffic." : "Filter malicious packets and abnormal payloads before they reach the application."
    });
  }

  if (signalMap.protocol.score >= 55) {
    incidents.push({
      type: "Protocol-level misuse detected",
      severity: severityFromScore(signalMap.protocol.score),
      evidence: telemetry.protocolNarrative,
      recommendation: mitigationState.firewallRules ? "Firewall rules are containing the protocol anomaly." : "Apply firewall rules for SYN flood, UDP flood, and abusive HTTP request signatures."
    });
  }

  if (signalMap.ml.triggered || decision.triggeredSignals >= 3) {
    incidents.push({
      type: "Hybrid anomaly model confirmation",
      severity: severityFromScore(signalMap.ml.score),
      evidence: `The anomaly model reports ${signalMap.ml.score}% confidence after comparing traffic volume, behavior, entropy, and protocol state together.`,
      recommendation: "Keep the multi-layer decision engine in the loop so one noisy metric cannot trigger a false alarm by itself."
    });
  }

  return incidents;
}

function buildRecommendations(telemetry, signals, mitigationState, decision) {
  const recommendations = [];
  const signalMap = Object.fromEntries(signals.map((signal) => [signal.id, signal]));

  if (signalMap.baseline.triggered && !mitigationState.rateLimit) {
    recommendations.push("Apply adaptive rate limiting because live traffic is far above the moving baseline.");
  }

  if (signalMap.behavior.triggered && !mitigationState.blockIps) {
    recommendations.push("Block or challenge the most repetitive IP sources to break automated request loops.");
  }

  if ((signalMap.entropy.triggered || telemetry.abnormalPacketRatio > 0.2) && !mitigationState.filterPackets) {
    recommendations.push("Filter malicious packets to remove abnormal payload sizes and unstable traffic distributions.");
  }

  if (signalMap.protocol.triggered && !mitigationState.firewallRules) {
    recommendations.push("Tighten firewall rules for SYN, UDP, and uniform HTTP flood signatures.");
  }

  if (signalMap.ml.score >= 70) {
    recommendations.push("Preserve recent feature vectors as training data so the anomaly detector keeps learning updated normal behavior.");
  }

  if (recommendations.length === 0) {
    recommendations.push("Current mitigations are pushing multiple indicators back toward baseline. Continue monitoring the consensus score for relapse.");
  }

  if (decision.triggeredSignals < decision.threshold) {
    recommendations.push("Keep observing before escalating. The engine is intentionally waiting for multi-layer confirmation to avoid false positives.");
  }

  return recommendations;
}

function buildSuspiciousIps(telemetry, scenario, mitigationState, signals) {
  const blockedNow = mitigationState.blockIps ? 3 : 0;
  const baseRequests = telemetry.currentRps * telemetry.topIpShare;
  const baselineRisk = average(signals.map((signal) => signal.score));
  const protocol =
    scenario.dominantProtocol === "Mixed" ? "Mixed" : scenario.dominantProtocol;

  return IP_POOL.slice(0, 5).map((ip, index) => {
    const loadFactor = 1 - index * 0.11;
    const requests = Math.max(40, Math.round(baseRequests * loadFactor));
    const packetSize = Math.max(72, Math.round(telemetry.avgPacketSize * (1 + index * 0.08)));
    const risk = clamp(Math.round(baselineRisk - index * 8), 20, 99);
    const status = index < blockedNow ? "Blocked" : risk > 70 ? "Watchlist" : "Monitor";

    return {
      ip,
      requests,
      packetSize,
      protocol,
      risk,
      status
    };
  });
}

function buildPipeline(telemetry, decision) {
  return [
    {
      title: "Capture traffic continuously",
      detail: "Packet streams are collected as if from Wireshark or tcpdump so the detector sees live network behavior instead of isolated events."
    },
    {
      title: "Extract meaningful features",
      detail: `The engine derives requests/sec, ${telemetry.uniqueIps.toLocaleString()} unique IPs, packet sizes, protocol mix, entropy values, and connection states from the traffic.`
    },
    {
      title: "Learn the normal baseline",
      detail: `A moving average of ${Math.round(telemetry.movingAverage).toLocaleString()} rps with a standard deviation of ${telemetry.stdDev.toFixed(1)} creates an adaptive expected range.`
    },
    {
      title: "Confirm with layered validation",
      detail: `${decision.triggeredSignals} of ${decision.totalSignals} detection layers currently agree, so the engine avoids acting on a single noisy signal alone.`
    }
  ];
}

function buildFeatureVector(telemetry, decision, scenario) {
  return [
    {
      label: "Requests per second",
      value: `${Math.round(telemetry.currentRps).toLocaleString()} rps`,
      detail: `Expected upper bound ${Math.round(telemetry.expectedUpperBound).toLocaleString()} rps`
    },
    {
      label: "Unique source IPs",
      value: telemetry.uniqueIps.toLocaleString(),
      detail: `Normal window ${telemetry.baselineUniqueIps.toLocaleString()} IPs`
    },
    {
      label: "Protocol focus",
      value: scenario.dominantProtocol,
      detail: "Used for protocol-level misuse checks"
    },
    {
      label: "Packet structure",
      value: `${telemetry.avgPacketSize.toLocaleString()} B`,
      detail: `${formatPercent(telemetry.abnormalPacketRatio)} abnormal packet ratio`
    },
    {
      label: "Behavior score",
      value: formatPercent(telemetry.repeatRequestRatio),
      detail: `${formatPercent(telemetry.sessionCompletionRate)} session completion`
    },
    {
      label: "Decision consensus",
      value: `${decision.triggeredSignals}/${decision.totalSignals}`,
      detail: "Signals required before a confirmed alert is raised"
    }
  ];
}

function buildAnalysisSnapshot(telemetry) {
  return [
    {
      label: "Unique Source IPs",
      value: telemetry.uniqueIps.toLocaleString(),
      detail: `Baseline ${telemetry.baselineUniqueIps.toLocaleString()}`
    },
    {
      label: "Source IP Entropy",
      value: telemetry.sourceEntropyCurrent.toFixed(2),
      detail: `Delta ${formatSignedPercent(telemetry.sourceEntropyDelta)}`
    },
    {
      label: "Port Entropy",
      value: telemetry.portEntropyCurrent.toFixed(2),
      detail: `Delta ${formatSignedPercent(telemetry.portEntropyDelta)}`
    },
    {
      label: "TCP Handshake Completion",
      value: formatPercent(telemetry.handshakeCompletionRate),
      detail: `${formatPercent(telemetry.halfOpenConnectionRate)} half-open`
    },
    {
      label: "Inter-Request Gap",
      value: `${telemetry.avgInterRequestGapMs} ms`,
      detail: "Shorter gaps indicate bot-like pacing"
    },
    {
      label: "Completed Sessions",
      value: telemetry.completedSessions.toLocaleString(),
      detail: `${formatPercent(telemetry.sessionCompletionRate)} completion rate`
    }
  ];
}

function buildTimeline(scenario, decision, telemetry, blockedIps) {
  const baselineDirection = telemetry.zScore >= 0 ? "above" : "below";
  const behaviorDetail =
    scenario.id === "normal"
      ? "Behavior, entropy, and protocol state remain within expected browsing patterns."
      : `${scenario.name} changes session behavior and traffic structure beyond normal browsing patterns.`;

  return [
    {
      time: "T-20 min",
      label: "Baseline model updated",
      detail: "The detector refreshes moving averages and expected variance from recent traffic."
    },
    {
      time: "T-10 min",
      label: "Traffic deviates from normal",
      detail: `Observed traffic moves ${Math.abs(telemetry.zScore).toFixed(1)} sigma ${baselineDirection} the learned baseline.`
    },
    {
      time: "T-5 min",
      label: "Behavior and entropy shift",
      detail: behaviorDetail
    },
    {
      time: "Now",
      label: "Consensus decision",
      detail:
        blockedIps.length > 0
          ? `${decision.triggeredSignals} layers agree, and ${blockedIps.length} high-risk IPs are actively blocked.`
          : `${decision.triggeredSignals} of ${decision.totalSignals} layers currently agree on the detection verdict.`
    }
  ];
}

export function generateDashboard(state) {
  const scenario = SCENARIOS[state.scenario] ?? SCENARIOS.normal;
  const rawTelemetry = createTelemetry(scenario);
  const mitigatedTelemetry = applyMitigationEffects(rawTelemetry, state.mitigations);
  const telemetry = finalizeTelemetry(mitigatedTelemetry);
  const signals = buildSignals(telemetry, scenario);
  const decision = buildDecision(signals);
  const suspiciousIps = buildSuspiciousIps(telemetry, scenario, state.mitigations, signals);
  const blockedIps = suspiciousIps.filter((item) => item.status === "Blocked").map((item) => item.ip);

  return {
    generatedAt: new Date().toISOString(),
    inputState: {
      scenario: state.scenario,
      mitigations: {
        ...state.mitigations
      }
    },
    scenario,
    summary: {
      threatLevel: decision.threatLevel,
      threatScore: decision.threatScore,
      detectionConfidence: decision.detectionConfidence,
      consensus: `${decision.triggeredSignals}/${decision.totalSignals}`,
      currentRps: Math.round(telemetry.currentRps),
      baselineRps: Math.round(telemetry.movingAverage),
      peakRps: Math.round(telemetry.peakRps),
      zScore: `${telemetry.zScore.toFixed(1)} sigma`,
      sourceEntropyDelta: formatSignedPercent(telemetry.sourceEntropyDelta),
      sessionCompletionRate: formatPercent(telemetry.sessionCompletionRate),
      handshakeCompletionRate: formatPercent(telemetry.handshakeCompletionRate),
      anomalyScore: `${decision.detectionConfidence}%`
    },
    series: {
      trafficBaseline: telemetry.baselineTraffic,
      trafficObserved: telemetry.observedTraffic
    },
    protocolBreakdown: telemetry.protocolBreakdown,
    featureVector: buildFeatureVector(telemetry, decision, scenario),
    telemetryPipeline: buildPipeline(telemetry, decision),
    analysisSnapshot: buildAnalysisSnapshot(telemetry),
    decision,
    signals,
    suspiciousIps,
    incidents: buildIncidents(telemetry, signals, decision, state.mitigations),
    mitigations: buildMitigationStatus(state.mitigations),
    recommendations: buildRecommendations(telemetry, signals, state.mitigations, decision),
    timeline: buildTimeline(scenario, decision, telemetry, blockedIps)
  };
}
