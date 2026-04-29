import { generateDashboard } from "../../src/dashboard.js";
import { cloneState, DEFAULT_STATE, normalizeState } from "../../src/state.js";

async function resolveRequestState(req) {
  if (req.method !== "POST") {
    return cloneState(DEFAULT_STATE);
  }

  try {
    const payload = await req.json();
    return normalizeState(payload);
  } catch {
    return cloneState(DEFAULT_STATE);
  }
}

export default async (req) => {
  const requestState = await resolveRequestState(req);
  const payload = generateDashboard(requestState);

  return new Response(JSON.stringify(payload), {
    headers: {
      "content-type": "application/json; charset=utf-8"
    }
  });
};

export const config = {
  path: "/api/dashboard",
  method: ["GET", "POST"]
};
