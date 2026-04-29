import { SCENARIOS } from "./data.js";

export const DEFAULT_STATE = {
  scenario: "mixedAttack",
  mitigations: {
    blockIps: false,
    rateLimit: false,
    filterPackets: false,
    firewallRules: false
  }
};

export function cloneState(state = DEFAULT_STATE) {
  return {
    scenario: state.scenario,
    mitigations: {
      ...state.mitigations
    }
  };
}

export function normalizeState(input = {}) {
  const scenario = SCENARIOS[input.scenario] ? input.scenario : DEFAULT_STATE.scenario;
  const sourceMitigations = input.mitigations ?? {};

  return {
    scenario,
    mitigations: {
      blockIps: Boolean(sourceMitigations.blockIps),
      rateLimit: Boolean(sourceMitigations.rateLimit),
      filterPackets: Boolean(sourceMitigations.filterPackets),
      firewallRules: Boolean(sourceMitigations.firewallRules)
    }
  };
}
