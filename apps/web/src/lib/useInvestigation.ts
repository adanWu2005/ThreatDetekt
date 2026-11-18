import { useCallback, useEffect, useRef, useState } from "react";
import { streamInvestigation } from "./api";
import type { AgentEvent } from "./types";

export interface InvestigationRun {
  running: boolean;
  events: AgentEvent[];
  error: string | null;
  start: () => void;
}

/** Runs the AI investigation for one incident and exposes its live Server-Sent Events. */
export function useInvestigation(incidentId: string, onFinished: () => void): InvestigationRun {
  const [running, setRunning] = useState(false);
  const [events, setEvents] = useState<AgentEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const finishedRef = useRef(onFinished);
  useEffect(() => {
    finishedRef.current = onFinished;
  });

  useEffect(() => {
    setEvents([]);
    setError(null);
    setRunning(false);
    return () => abortRef.current?.abort();
  }, [incidentId]);

  const start = useCallback(() => {
    if (abortRef.current && running) return;
    const controller = new AbortController();
    abortRef.current = controller;
    setRunning(true);
    setEvents([]);
    setError(null);
    streamInvestigation(incidentId, (e) => setEvents((prev) => [...prev, e]), controller.signal)
      .catch((e: unknown) => {
        if (!controller.signal.aborted) setError(e instanceof Error ? e.message : String(e));
      })
      .finally(() => {
        if (abortRef.current === controller) abortRef.current = null;
        setRunning(false);
        finishedRef.current();
      });
  }, [incidentId, running]);

  return { running, events, error, start };
}
