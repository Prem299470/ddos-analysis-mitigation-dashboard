import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { generateDashboard } from "./src/dashboard.js";
import { MITIGATION_OPTIONS, SCENARIOS } from "./src/data.js";
import { cloneState, DEFAULT_STATE, normalizeState } from "./src/state.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const app = express();
const port = process.env.PORT || 3000;

let state = cloneState(DEFAULT_STATE);

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

app.get("/api/meta", (_req, res) => {
  res.json({
    project: "Analysis of DDoS attack patterns and mitigation techniques",
    scenarios: Object.values(SCENARIOS),
    mitigations: MITIGATION_OPTIONS,
    defaultState: cloneState(DEFAULT_STATE)
  });
});

app.get("/api/dashboard", (_req, res) => {
  res.json(generateDashboard(state));
});

app.post("/api/dashboard", (req, res) => {
  const requestState = normalizeState(req.body);
  res.json(generateDashboard(requestState));
});

app.post("/api/scenario", (req, res) => {
  const { scenario } = req.body ?? {};

  if (!scenario || !SCENARIOS[scenario]) {
    return res.status(400).json({ error: "Invalid scenario." });
  }

  state.scenario = scenario;
  return res.json(generateDashboard(state));
});

app.post("/api/mitigations/:id", (req, res) => {
  const { id } = req.params;
  const { enabled } = req.body ?? {};

  if (!(id in state.mitigations)) {
    return res.status(400).json({ error: "Unknown mitigation control." });
  }

  state.mitigations[id] = typeof enabled === "boolean" ? enabled : !state.mitigations[id];
  return res.json(generateDashboard(state));
});

app.post("/api/reset", (_req, res) => {
  state = cloneState(DEFAULT_STATE);

  res.json(generateDashboard(state));
});

app.use((_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.listen(port, () => {
  console.log(`DDoS dashboard running at http://localhost:${port}`);
});
