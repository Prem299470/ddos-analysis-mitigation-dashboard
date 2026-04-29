import { MITIGATION_OPTIONS, SCENARIOS } from "../../src/data.js";
import { cloneState, DEFAULT_STATE } from "../../src/state.js";

export default async () => {
  return new Response(
    JSON.stringify({
      project: "Analysis of DDoS attack patterns and mitigation techniques",
      scenarios: Object.values(SCENARIOS),
      mitigations: MITIGATION_OPTIONS,
      defaultState: cloneState(DEFAULT_STATE)
    }),
    {
      headers: {
        "content-type": "application/json; charset=utf-8"
      }
    }
  );
};

export const config = {
  path: "/api/meta",
  method: ["GET"]
};
