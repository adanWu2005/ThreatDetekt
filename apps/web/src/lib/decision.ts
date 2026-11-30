import type { ResponseAction } from "./types";

export interface NextStep {
  /** "decide" means a person is the thing being waited for. */
  tone: "busy" | "decide" | "idle";
  text: string;
}

/**
 * What this incident is waiting for, derived only from stored state. The incident status alone reads
 * "Investigating" even after the report is written, which does not tell an analyst what is outstanding.
 */
export function nextStep(input: {
  actions: ResponseAction[] | null;
  hasReport: boolean;
  investigating: boolean;
  mayAct: boolean;
}): NextStep {
  if (input.investigating) return { tone: "busy", text: "The AI is investigating now." };
  if (input.actions === null) return { tone: "idle", text: "Loading proposed actions…" };
  const pending = input.actions.filter((a) => a.status === "PENDING_APPROVAL").length;
  if (pending > 0) {
    const what = pending === 1 ? "1 proposed action" : `${pending} proposed actions`;
    const verb = pending === 1 ? "needs" : "need";
    return {
      tone: "decide",
      text: input.mayAct ? `${what} ${verb} your decision.` : `${what} ${verb} approval from an analyst.`,
    };
  }
  if (!input.hasReport) return { tone: "idle", text: "Not assessed by the AI yet." };
  return { tone: "idle", text: "No action is waiting for a decision." };
}
