export const SCENARIOS = {
  normal: {
    id: "normal",
    name: "Normal Traffic",
    description: "Baseline application activity with healthy protocol balance and normal packet sizes.",
    trafficLevel: 1,
    dominantProtocol: "HTTP",
    suspiciousIpPressure: 0.15,
    abnormalPacketPressure: 0.1,
    behaviorPressure: 0.12,
    sessionAnomaly: 0.08,
    entropyShift: 0.06,
    entropyDirection: 1,
    handshakeFailure: 0.04,
    uniqueIpSpread: 0.2,
    mlDifficulty: 0.1
  },
  synFlood: {
    id: "synFlood",
    name: "TCP SYN Flood",
    description: "Attackers open too many half-open TCP connections to exhaust server resources.",
    trafficLevel: 3.6,
    dominantProtocol: "TCP SYN",
    suspiciousIpPressure: 0.82,
    abnormalPacketPressure: 0.35,
    behaviorPressure: 0.84,
    sessionAnomaly: 0.72,
    entropyShift: 0.28,
    entropyDirection: -1,
    handshakeFailure: 0.9,
    uniqueIpSpread: 0.46,
    mlDifficulty: 0.62
  },
  udpFlood: {
    id: "udpFlood",
    name: "UDP Flood",
    description: "Massive UDP packets overwhelm the target network and consume bandwidth.",
    trafficLevel: 3.2,
    dominantProtocol: "UDP",
    suspiciousIpPressure: 0.68,
    abnormalPacketPressure: 0.78,
    behaviorPressure: 0.72,
    sessionAnomaly: 0.66,
    entropyShift: 0.39,
    entropyDirection: 1,
    handshakeFailure: 0.16,
    uniqueIpSpread: 0.72,
    mlDifficulty: 0.56
  },
  httpFlood: {
    id: "httpFlood",
    name: "HTTP Flood",
    description: "Bots imitate normal browsing but generate excessive HTTP requests against the web layer.",
    trafficLevel: 2.9,
    dominantProtocol: "HTTP",
    suspiciousIpPressure: 0.76,
    abnormalPacketPressure: 0.22,
    behaviorPressure: 0.82,
    sessionAnomaly: 0.84,
    entropyShift: 0.16,
    entropyDirection: 1,
    handshakeFailure: 0.12,
    uniqueIpSpread: 0.48,
    mlDifficulty: 0.72
  },
  mixedAttack: {
    id: "mixedAttack",
    name: "Multi-Vector Attack",
    description: "A combined SYN, UDP, and HTTP surge targeting bandwidth, connection tables, and app endpoints.",
    trafficLevel: 4.2,
    dominantProtocol: "Mixed",
    suspiciousIpPressure: 0.9,
    abnormalPacketPressure: 0.72,
    behaviorPressure: 0.92,
    sessionAnomaly: 0.88,
    entropyShift: 0.37,
    entropyDirection: 1,
    handshakeFailure: 0.72,
    uniqueIpSpread: 0.79,
    mlDifficulty: 0.84
  }
};

export const MITIGATION_OPTIONS = [
  {
    id: "blockIps",
    label: "Block IPs",
    impact: "Blacklists the most abusive sources to stop repeated requests from hostile IP addresses."
  },
  {
    id: "rateLimit",
    label: "Rate Limit Traffic",
    impact: "Caps how many requests a client can send within a short window to slow volumetric bursts."
  },
  {
    id: "filterPackets",
    label: "Filter Malicious Packets",
    impact: "Drops malformed or abnormal packets before they consume more application resources."
  },
  {
    id: "firewallRules",
    label: "Use Firewall Rules",
    impact: "Applies protocol-aware access rules to reduce SYN, UDP, and suspicious HTTP flood patterns."
  }
];

export const PROTOCOL_COLORS = {
  HTTP: "#1f6feb",
  UDP: "#d97706",
  "TCP SYN": "#dc2626",
  TLS: "#0f766e",
  DNS: "#7c3aed"
};
