// Installed by the private activity before the sole authenticated document.
// Only these operations have a receiver. There is no network fallback.
(() => {
  "use strict";
  if (top !== self || location.protocol !== "https:") return;
  const service = window.DayDreamOperation;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const pending = new Map();
  let sequence = 0;
  function send(op, path, body, signal) {
    return new Promise((resolve, reject) => {
      if (pending.size >= 8 || signal?.aborted || path.length > 128) throw Error();
      const id = ++sequence;
      const name = encoder.encode(path + (op === 4 ? "\n" : ""));
      const bytes = encoder.encode(body || "");
      try {
        const packet = new Uint8Array(5 + name.length + bytes.length);
        new DataView(packet.buffer).setUint32(0, id);
        packet[4] = op;
        packet.set(name, 5);
        packet.set(bytes, 5 + name.length);
        try {
          pending.set(id, { resolve, reject });
          service.postMessage(packet.buffer);
        } catch {
          pending.delete(id);
          reject(Error());
        } finally {
          packet.fill(0);
        }
      } finally {
        bytes.fill(0);
      }
    });
  }
  service.onmessage = ({ data }) => {
    if (!(data instanceof ArrayBuffer) || data.byteLength < 5) return;
    const id = new DataView(data).getUint32(0);
    const slot = pending.get(id);
    if (!slot) return;
    pending.delete(id);
    const bytes = new Uint8Array(data);
    try {
      const end = bytes.indexOf(10, 4);
      if (end < 5) throw Error();
      const { status, headers } = JSON.parse(decoder.decode(bytes.subarray(4, end)));
      slot.resolve(new Response([204, 205, 304].includes(status) ? null : bytes.slice(end + 1), { status, headers }));
    } catch {
      slot.reject(Error());
    } finally {
      bytes.fill(0);
    }
  };
  addEventListener("pagehide", () => {
    for (const { reject } of pending.values()) reject(Error());
    pending.clear();
  }, { once: true });
  const isLogin = location.pathname === "/auth/v1/oidc/authorize";
  if (isLogin) {
    Object.defineProperty(window, "fetch", {
      value: async (path, options) => {
        if (typeof path !== "string" || !path.startsWith("/auth/v1/") ||
            path.includes("?") || path.includes("#") || new URL(path, location.href).pathname !== path ||
            options?.headers?.["x-hotel-identity"] !== "1") throw Error();
        const verb = options?.method ?? "GET";
        if (verb !== "POST" && verb !== "GET") throw Error();
        if (options.body !== undefined && typeof options.body !== "string") throw Error();
        return send(verb === "POST" ? 4 : 3, path, options.body, options.signal);
      },
    });
    return;
  }
  // The approval document itself has script-src 'none'. Preserve its form
  // semantics and user gesture without navigating or enabling remote scripts.
  let submitted = false;
  addEventListener("submit", (event) => {
    event.preventDefault();
    const form = event.target;
    const button = event.submitter;
    if (!event.isTrusted || submitted || !(form instanceof HTMLFormElement) ||
        form.method !== "post" || form.action !== location.href || !button ||
        !navigator.userActivation.isActive || button.form !== form) return;
    const data = new URLSearchParams(new FormData(form));
    if (button.name) data.append(button.name, button.value);
    submitted = true;
    void send(4, location.pathname, data.toString()).catch(() => {});
  }, true);
})();
