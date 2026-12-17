import { context, signedOut, rpc as web } from "../../../platform/sdk/src/client";
const secret =
  location.hostname === "127.0.0.1"
    ? /^#native=([a-zA-Z0-9_-]{43})$/.exec(location.hash)?.[1]
    : undefined;
export const native = Boolean(secret);
if (native) history.replaceState(null, "", location.pathname);
const session = secret
  ? fetch("/client/activate", {
      method: "POST",
      headers: { "X-Native-Session": secret },
      redirect: "error",
    })
      .then(async (r) => (r.ok ? (await r.json()).session : null))
      .catch(() => null)
  : undefined;
export async function post(
  path: string,
  data?: unknown,
  signal?: AbortSignal,
  expected = context(),
) {
  const headers = new Headers({ "X-Daydream": "4", "Content-Type": "application/json" });
  if (!native && expected) headers.set("X-Daydream-Context", expected);
  if (session) {
    const token = await session;
    if (!token) throw Error("NATIVE_EXPIRED");
    headers.set("X-Native-Session", token);
  }
  const response = await fetch(`/client/${path}`, {
    method: "POST",
    headers,
    redirect: "error",
    body: JSON.stringify(data ?? {}),
    signal,
  });
  const v = await response.json();
  if (!response.ok) throw Error(v.error ?? "REQUEST_FAILED");
  if (!native && path === "logout") signedOut();
  return v;
}
export const rpc: typeof web = async (command, data, signal) =>
  native ? post("rpc", { command, data }, signal) : web(command, data, signal);
