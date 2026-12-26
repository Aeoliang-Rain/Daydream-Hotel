import { useEffect, useRef } from "react";

export type PollResult = number | false | undefined;
export type PollTask =
  | ((signal: AbortSignal) => void)
  | ((signal: AbortSignal) => Promise<void>)
  | ((signal: AbortSignal) => PollResult)
  | ((signal: AbortSignal) => Promise<PollResult>);

export interface VisiblePollOptions {
  intervalMs: number;
  immediate?: boolean;
}

export interface VisiblePollHandle {
  stop: () => void;
  trigger: () => void;
}

function isDocumentHidden(): boolean {
  return (
    typeof document !== "undefined" && (document.hidden || document.visibilityState === "hidden")
  );
}

/**
 * Visibility-aware, non-overlapping poller:
 * - Schedules the next recursive setTimeout in `finally` after the in-flight task finishes.
 * - Pauses pending timers while `document.hidden` and resumes on `visibilitychange`.
 * - Returning `false` stops polling permanently; returning a non-negative number overrides the next delay.
 */
export function startVisiblePoll(task: PollTask, options: VisiblePollOptions): VisiblePollHandle {
  const defaultInterval = Math.max(0, options.intervalMs);
  const immediate = options.immediate ?? true;
  const controller = new AbortController();
  let stopped = false;
  let inFlight = false;
  let hasRun = false;
  let timer: number | undefined;
  let nextDueAt = immediate ? 0 : Date.now() + defaultInterval;

  const clearTimer = () => {
    if (timer !== undefined) {
      window.clearTimeout(timer);
      timer = undefined;
    }
  };

  const schedule = (delayMs: number) => {
    if (stopped) return;
    const delay = Math.max(0, delayMs);
    nextDueAt = Date.now() + delay;
    if (isDocumentHidden()) {
      clearTimer();
      return;
    }
    clearTimer();
    timer = window.setTimeout(() => {
      timer = undefined;
      void run();
    }, delay);
  };

  const stop = () => {
    if (stopped) return;
    stopped = true;
    clearTimer();
    controller.abort();
    if (typeof document !== "undefined") {
      document.removeEventListener("visibilitychange", onVisibilityChange);
    }
  };

  const run = async () => {
    if (stopped || inFlight || isDocumentHidden()) return;
    inFlight = true;
    hasRun = true;
    let next: unknown;
    try {
      next = await task(controller.signal);
    } catch {
      // Callers handle expected errors; keep recursive scheduling deterministic.
    } finally {
      inFlight = false;
      if (!stopped) {
        if (next === false) {
          stop();
        } else {
          const delay =
            typeof next === "number" && Number.isFinite(next) && next >= 0 ? next : defaultInterval;
          schedule(delay);
        }
      }
    }
  };

  const onVisibilityChange = () => {
    if (stopped) return;
    if (isDocumentHidden()) {
      clearTimer();
      return;
    }
    if (inFlight || timer !== undefined) return;
    const remaining = nextDueAt - Date.now();
    if ((immediate && !hasRun) || remaining <= 0) {
      void run();
    } else {
      schedule(remaining);
    }
  };

  if (typeof document !== "undefined") {
    document.addEventListener("visibilitychange", onVisibilityChange);
  }

  if (!isDocumentHidden()) {
    if (immediate) {
      void run();
    } else {
      schedule(defaultInterval);
    }
  }

  return {
    stop,
    trigger() {
      if (stopped || inFlight || isDocumentHidden()) return;
      clearTimer();
      void run();
    },
  };
}

export function useVisiblePoll(
  task: PollTask,
  options: VisiblePollOptions & { enabled?: boolean; resetKey?: unknown },
): void {
  const taskRef = useRef(task);
  taskRef.current = task;
  const { enabled = true, intervalMs, immediate = true, resetKey } = options;
  useEffect(() => {
    void resetKey;
    if (!enabled) return;
    const handle = startVisiblePoll((signal) => taskRef.current(signal), {
      intervalMs,
      immediate,
    });
    return () => handle.stop();
  }, [enabled, intervalMs, immediate, resetKey]);
}
