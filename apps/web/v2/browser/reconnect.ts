import { active, ensure, uuid } from "./shared";

const unavailable = "BROWSER_BACKEND_UNAVAILABLE";
async function privateChannel(step: "start" | "finish", id: string, signal: AbortSignal) {
  const response = await fetch(new URL(`./recover/${step}`, location.href), {
    headers: { "X-Daydream-Recover": uuid(id) },
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
    signal,
  });
  ensure(response.ok, unavailable);
  return new BroadcastChannel(`ddh.recovery.${uuid((await response.json()).channel)}`);
}

// An offline boot has no account token or online signing authority. Once the
// hotel is reachable, a fresh dedicated Worker can pass a challenge to this
// exact backend without involving the page or replacing its live runs.
export async function recover(signal: AbortSignal) {
  const id = crypto.randomUUID();
  const channel = await privateChannel("start", id, signal);
  try {
    return await new Promise<string>((resolve, reject) => {
      active(signal);
      const url = new URL("./browser-worker.js", location.href);
      const child = new Worker(url, { type: "module", name: `hotel-reconnect.${id}` });
      const stop = () => {
        clearTimeout(timer);
        child.terminate();
        signal.removeEventListener("abort", failed);
      };
      const failed = () => {
        stop();
        reject(Error("OFFLINE"));
      };
      const timer = setTimeout(failed, 20000);
      signal.addEventListener("abort", failed, { once: true });
      child.onerror = child.onmessageerror = child.onmessage = failed;
      channel.onmessage = ({ data }) => {
        stop();
        if (typeof data === "string" && /^[a-zA-Z0-9_-]{43}$/.test(data)) resolve(data);
        else reject(Error(unavailable));
      };
    });
  } finally {
    channel.close();
  }
}

export async function deliver(token: string, key: string) {
  const channel = await privateChannel("finish", uuid(key), AbortSignal.timeout(15000));
  channel.postMessage(token);
  channel.close();
}
