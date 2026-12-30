import { captureScope } from "../../../platform/sdk/src/capture";
import type { RecordContext } from "../../../platform/sdk/src/records";
import type { CaptureDriver } from "./CaptureBridge";
import { browserBackend } from "./browser/connection";
import { native, rpc } from "./connection";

// Use a processor only when the runtime stays on the user's device.
// Do not send chunks to a standalone browser deployment or to the UI guest.
export function processorHost(
  driver: CaptureDriver,
  context: RecordContext,
  binding: () => { session: string; channel: string } | undefined,
): CaptureDriver {
  return {
    ...driver,
    available: (intent) =>
      (!intent.processor || Boolean((native || browserBackend()) && binding())) &&
      driver.available(intent),
    async prepare({ processor, device, background }, signal, dreamCall?: string) {
      const ticket = binding();
      if ((!native && !browserBackend()) || !ticket || !processor) throw Error("NATIVE_REQUIRED");
      const active = () =>
        !signal.aborted && driver.active() && binding()?.channel === ticket.channel;
      const invoke = (operation: string, input: Record<string, unknown>) =>
        rpc<{ id?: string; result?: { value?: unknown }; error?: string }>("local", {
          ...context,
          ...ticket,
          method: "compute",
          operation,
          ...(operation === "compute.load" && dreamCall ? { dreamCall } : {}),
          input,
          ...(operation === "compute.cancel"
            ? {}
            : { processing: captureScope(device, background) }),
        });
      if (!active()) throw Error("SESSION_CLOSED");
      const { id } = await invoke("compute.load", { mode: "session" });
      if (!id) throw Error("COMPUTE_LIMIT");
      const stop = () => void invoke("compute.cancel", { id }).catch(() => {});
      if (!active()) {
        stop();
        throw Error("SESSION_CLOSED");
      }
      signal.addEventListener("abort", stop, { once: true });
      return async ({ sequence, mime, bytesBase64 }) => {
        if (!active()) throw Error("CAPTURE_STOPPED");
        const out = await invoke("compute.step", {
          id,
          step: sequence,
          name: processor.action,
          version: 1,
          input: { sequence, mime, bytesBase64 },
        });
        if (!active()) throw Error("CAPTURE_STOPPED");
        if (out.error || out.result?.value === undefined) throw Error("INVALID_OUTPUT");
        return out.result.value;
      };
    },
  };
}
