import { describe, expect, it } from "vitest";
import { nextStep } from "./decision";
import type { ActionStatus, ResponseAction } from "./types";

// Structural test of the status logic: inputs are shaped like API responses and carry no threat data.
const action = (status: ActionStatus): ResponseAction => ({
  id: status, incident_id: "i", action_type: "DISPATCH_SOC_ESCALATION", action_parameters: {}, rationale: "r",
  status, external_reference_id: null, failure_reason: null, approved_by: null, executed_at: null,
  created_at: "", rolled_back_at: null,
});
const base = { actions: [] as ResponseAction[], hasReport: true, investigating: false, mayAct: true };

describe("next step for an incident", () => {
  it("asks a user with approval rights for a decision, counting only pending actions", () => {
    const step = nextStep({ ...base, actions: [action("PENDING_APPROVAL"), action("REJECTED")] });
    expect(step).toEqual({ tone: "decide", text: "1 proposed action needs your decision." });
  });

  it("never tells a read-only user that the decision is theirs", () => {
    const step = nextStep({ ...base, mayAct: false, actions: [action("PENDING_APPROVAL")] });
    expect(step.text).toBe("1 proposed action needs approval from an analyst.");
  });

  it("reports a running investigation before anything else", () => {
    expect(nextStep({ ...base, investigating: true, actions: [action("PENDING_APPROVAL")] }).tone).toBe("busy");
  });

  it("distinguishes loading, unassessed and finished", () => {
    expect(nextStep({ ...base, actions: null }).text).toMatch(/Loading/);
    expect(nextStep({ ...base, hasReport: false }).text).toBe("Not assessed by the AI yet.");
    expect(nextStep(base).text).toBe("No action is waiting for a decision.");
  });
});
