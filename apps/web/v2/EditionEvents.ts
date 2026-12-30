import type { rpc } from "../../../platform/sdk/src/client";

export interface EditionSignal {
  state:
    | "CURRENT"
    | "UPDATE_AVAILABLE"
    | "UPDATE_REQUIRED"
    | "VERSION_REVOKED"
    | "DATA_GENERATION_CHANGED"
    | "DREAM_TERMS_REQUIRED";
  target?: string;
  deadline?: number | null;
  epoch?: number;
}
type Source = { dream: string; digest: string; epoch: number };
type Listener = { binding: Source; receive: (notice: EditionSignal) => void };
const listeners = new Set<Listener>();
// Local actions and peer responses may contain arbitrary dream JSON. Only
// the commands that return the hotel's package envelope carry update hints.
const envelopes = new Set([
  "check",
  "records",
  "functionAccess",
  "allowFunction",
  "callFunction",
  "startPrivacyRun",
  "endPrivacyRun",
  "privacyRead",
  "cancelPrivacy",
  "syncPull",
  "backgroundRun",
  "notifications",
  "network",
  "studioContent",
  "sealed",
  "fileBegin",
  "filePart",
  "fileCommit",
  "fileAbort",
  "fileList",
  "fileRead",
  "fileDelete",
]);

export function watchBusiness(binding: Source, receive: Listener["receive"]) {
  const listener = { binding, receive };
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function editionFault(error: unknown): EditionSignal | undefined {
  const state = error instanceof Error ? error.message : "";
  if (
    state === "UPDATE_REQUIRED" ||
    state === "VERSION_REVOKED" ||
    state === "DATA_GENERATION_CHANGED" ||
    state === "DREAM_TERMS_REQUIRED"
  )
    return { state };
}

/** Snapshot subscriptions before sending. A late response from a signed-out
 * account or replaced run cannot address its successor, even at equal hashes.
 * Only the service envelope has authority here, never guest output. */
export function observeEditions(send: typeof rpc): typeof rpc {
  return async <T>(command: string, data?: unknown, signal?: AbortSignal) => {
    const context = data as Partial<Source> | undefined;
    const targets =
      command === "open" || !context?.dream || !context.digest
        ? []
        : [...listeners].filter(
            ({ binding }) =>
              binding.dream === context.dream &&
              binding.digest === context.digest &&
              (context.epoch === undefined || context.epoch === binding.epoch),
          );
    function notify(notice: EditionSignal) {
      for (const listener of targets) {
        if (!listeners.has(listener)) continue;
        try {
          listener.receive(notice);
        } catch {
          // An observer must never change, mask or replay a business result.
        }
      }
    }
    try {
      const value = await send<T>(command, data, signal);
      const out = value as Partial<EditionSignal> | null;
      if (
        targets.length &&
        (envelopes.has(command) || command.startsWith("mls")) &&
        out?.state === "UPDATE_AVAILABLE" &&
        typeof out.target === "string" &&
        /^[a-f0-9]{64}$/.test(out.target) &&
        Number.isSafeInteger(out.epoch) &&
        (out.deadline === null || Number.isSafeInteger(out.deadline))
      ) {
        notify({ state: out.state, target: out.target, deadline: out.deadline, epoch: out.epoch });
      }
      return value;
    } catch (error) {
      const event = editionFault(error);
      if (event) notify(event);
      throw error;
    }
  };
}
