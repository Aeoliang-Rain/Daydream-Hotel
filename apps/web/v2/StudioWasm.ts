type Answer = { state?: unknown; value: unknown; media?: "play" | "pause"; error?: string };
export function invokeWorker(
  code: Uint8Array<ArrayBuffer>,
  input: unknown,
  mib: number,
  timeout: number,
  signal: AbortSignal,
) {
  return new Promise<Answer>((resolve, reject) => {
    if (signal.aborted) throw Error("CANCELLED");
    const worker = new Worker(new URL("./StudioWorker.ts", import.meta.url), { type: "module" });
    const timer = window.setTimeout(() => end("EXECUTION_TIMEOUT"), timeout);
    const stop = () => end("CANCELLED");
    function end(reason?: string, reply?: Answer) {
      window.clearTimeout(timer);
      worker.terminate();
      signal.removeEventListener("abort", stop);
      if (reason || !reply || reply.error) return reject(Error(reason ?? "BAD_MODULE"));
      resolve(reply);
    }
    signal.addEventListener("abort", stop, { once: true });
    worker.onmessage = ({ data }) => end(data.error ? "BAD_MODULE" : undefined, data.value);
    worker.onmessageerror = () => end("BAD_MODULE");
    worker.onerror = (e) => {
      e.preventDefault();
      end("BAD_MODULE");
    };
    try {
      // A caller may reuse this view or share its backing store with other
      // modules. Transfer only an exact, worker-owned copy.
      const bytes = new Uint8Array(code);
      worker.postMessage({ code: bytes, mib, input }, [bytes.buffer]);
    } catch {
      end("BAD_MODULE");
    }
  });
}
