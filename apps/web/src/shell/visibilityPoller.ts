export interface VisibilityPollerOptions {
  intervalMs: number;
  signal?: AbortSignal;
  immediate?: boolean;
  onTick: () => Promise<void> | void;
  onError?: (error: unknown) => void;
}

export interface VisibilityPoller {
  start(): void;
  stop(): void;
  readonly running: boolean;
}

function isDocumentHidden(): boolean {
  return typeof document !== "undefined" && document.hidden === true;
}

/**
 * Schedules a non-overlapping periodic task that automatically pauses when
 * `document.hidden === true` and resumes cleanly once the tab becomes visible.
 */
export function createVisibilityPoller(options: VisibilityPollerOptions): VisibilityPoller {
  const intervalMs = Math.max(1, Math.floor(options.intervalMs));
  const { signal, onTick, onError } = options;
  const immediate = options.immediate === true;

  let active = false;
  let inFlight = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let lastRunAt = immediate ? Number.NEGATIVE_INFINITY : Date.now();

  function clearTimer() {
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
  }

  function isAborted(): boolean {
    return !active || signal?.aborted === true;
  }

  function scheduleNext(delayMs: number) {
    clearTimer();
    if (isAborted() || inFlight || isDocumentHidden()) return;
    timer = setTimeout(
      () => {
        timer = undefined;
        void runTick();
      },
      Math.max(0, delayMs),
    );
  }

  async function runTick() {
    if (isAborted() || inFlight || isDocumentHidden()) return;
    clearTimer();
    inFlight = true;
    try {
      await onTick();
    } catch (error) {
      if (!isAborted()) onError?.(error);
    } finally {
      inFlight = false;
      lastRunAt = Date.now();
      if (!isAborted() && !isDocumentHidden()) {
        scheduleNext(intervalMs);
      }
    }
  }

  function handleVisibilityChange() {
    if (isAborted()) return;
    if (isDocumentHidden()) {
      clearTimer();
      return;
    }
    if (inFlight) return;
    const elapsed = Date.now() - lastRunAt;
    if (elapsed >= intervalMs) {
      void runTick();
    } else {
      scheduleNext(intervalMs - elapsed);
    }
  }

  function handleAbort() {
    stop();
  }

  function start() {
    if (active || signal?.aborted) return;
    active = true;
    lastRunAt = immediate ? Number.NEGATIVE_INFINITY : Date.now();
    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
      document.addEventListener("visibilitychange", handleVisibilityChange);
    }
    signal?.addEventListener("abort", handleAbort, { once: true });
    if (isDocumentHidden()) return;
    if (immediate) {
      void runTick();
    } else {
      scheduleNext(intervalMs);
    }
  }

  function stop() {
    if (!active) return;
    active = false;
    clearTimer();
    if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    }
    signal?.removeEventListener("abort", handleAbort);
  }

  return {
    start,
    stop,
    get running() {
      return active;
    },
  };
}
