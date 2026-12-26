import { readFileSync } from "node:fs";
import { join } from "node:path";

export const HEADLESS_STABILITY_FLAGS = [
  "--headless=new",
  "--no-proxy-server",
  "--disable-background-networking",
  "--disable-sync",
  "--no-first-run",
  "--password-store=basic",
  "--use-mock-keychain",
  "--no-default-browser-check",
  "--disable-gpu",
  "--disable-dev-shm-usage",
  "--disable-breakpad",
  "--disable-crash-reporter",
  "--disable-extensions",
  "--disable-component-update",
  "--no-service-autorun",
  "--edge-skip-compat-layer-relaunch",
  "--disable-features=msForceBrowserSignIn,Translate,MediaRouter,OptimizationHints",
];

export function readDevToolsPort(profileDir, stderrPort = null) {
  try {
    const line = readFileSync(join(profileDir, "DevToolsActivePort"), "utf8")
      .split(/\r?\n/)[0]
      ?.trim();
    if (line && /^\d+$/.test(line)) {
      const parsed = Number(line);
      if (parsed > 0 && parsed <= 65535) return parsed;
    }
  } catch {
    /* DevToolsActivePort may not exist yet */
  }
  return stderrPort && stderrPort > 0 && stderrPort <= 65535 ? stderrPort : null;
}

export function createCdpClient(
  ws,
  { timeoutMs = 45_000, getContext = () => "", onEvent = () => {} } = {},
) {
  let nextId = 0;
  let closedError = null;
  const pending = new Map();

  const failAll = (reason) => {
    if (!closedError) closedError = reason;
    for (const entry of pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(reason);
    }
    pending.clear();
  };

  ws.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    if (message.id !== undefined) {
      const entry = pending.get(message.id);
      if (entry) {
        pending.delete(message.id);
        clearTimeout(entry.timer);
        if (message.error) entry.reject(new Error(message.error.message));
        else entry.resolve(message.result);
      }
      return;
    }
    onEvent(message);
  };
  ws.onclose = (event) => {
    const ctx = getContext();
    failAll(
      new Error(`CDP socket closed${ctx ? ` (${ctx})` : ""} code=${event?.code ?? "unknown"}`),
    );
  };
  ws.onerror = () => {
    const ctx = getContext();
    failAll(new Error(`CDP socket error${ctx ? ` (${ctx})` : ""}`));
  };

  const send = (method, params = {}, sessionId = undefined) =>
    new Promise((resolve, reject) => {
      if (closedError) {
        reject(closedError);
        return;
      }
      if (ws.readyState !== WebSocket.OPEN) {
        reject(new Error(`CDP socket not open (${method})`));
        return;
      }
      const id = ++nextId;
      const timer = setTimeout(() => {
        pending.delete(id);
        const ctx = getContext();
        reject(new Error(`CDP timeout${ctx ? ` ${ctx}` : ""} ${method}`));
      }, timeoutMs);
      pending.set(id, { resolve, reject, timer });
      try {
        ws.send(JSON.stringify({ id, method, params, sessionId }));
      } catch (error) {
        clearTimeout(timer);
        pending.delete(id);
        reject(error);
      }
    });

  const close = () => {
    if (!closedError) closedError = new Error("CDP client closed");
    failAll(closedError);
    try {
      ws.close();
    } catch {}
  };

  return {
    send,
    close,
    isClosed: () => closedError !== null,
  };
}
