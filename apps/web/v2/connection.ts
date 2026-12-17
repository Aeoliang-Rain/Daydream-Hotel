import { context, signedOut, rpc as web } from "../../../platform/sdk/src/client";
const boot =
  location.hostname === "127.0.0.1"
    ? /^#native=([a-zA-Z0-9_-]{43})(?:&open=([0-9a-f-]{36}\.[0-9a-f]{64}))?$/.exec(location.hash)
    : undefined;
const secret = boot?.[1];
export const desktopTarget = boot?.[2];
export const native = Boolean(secret);
export const windowsClient = native && !/Android/i.test(navigator.userAgent);
if (native) history.replaceState(null, "", location.pathname);
const session = secret
  ? fetch("/client/activate", {
      method: "POST",
      headers: { "X-Native-Session": secret },
      redirect: "error",
    })
      .then(
        async (r): Promise<{ session: string; initial: string } | null> => (r.ok ? r.json() : null),
      )
      .catch(() => null)
  : undefined;
let connected: boolean | undefined;
export function hotelReachable() {
  return connected;
}
function connectivity(next: boolean) {
  if (connected === next) return;
  connected = next;
  window.dispatchEvent(new Event("hotel-connection"));
}
let nativeContext: string | undefined;
let usedInitial = false;
export async function initialAccount() {
  if (usedInitial) return "new";
  usedInitial = true;
  return (await session)?.initial ?? "new";
}
function restart(boot: string) {
  if (!/^[A-Za-z0-9_-]{43}$/.test(boot)) throw Error("NATIVE_EXPIRED");
  nativeContext = undefined;
  // Force a fresh document even when returning to the same entry route.
  location.replace(`/?resume=${crypto.randomUUID()}#native=${boot}`);
}
export async function post(
  path: string,
  data?: unknown,
  signal?: AbortSignal,
  expected = native ? nativeContext : context(),
) {
  const headers = new Headers({ "X-Daydream": "4", "Content-Type": "application/json" });
  if (expected) headers.set("X-Daydream-Context", expected);
  if (session) {
    const token = await session;
    if (!token) throw Error("NATIVE_EXPIRED");
    headers.set("X-Native-Session", token.session);
  }
  const response = await fetch(`./client/${path}`, {
    method: "POST",
    headers,
    redirect: "error",
    body: JSON.stringify(data ?? {}),
    signal,
  });
  const v = await response.json();
  if (
    native &&
    path === "rpc" &&
    expected === nativeContext &&
    response.headers.get("x-hotel-offline") === "1"
  )
    connectivity(false);
  if (!response.ok) {
    if (native && v.error === "SIGNED_OUT" && expected === nativeContext) nativeContext = undefined;
    throw Error(v.error ?? "REQUEST_FAILED");
  }
  if (native && path === "rpc" && (data as { command?: string })?.command === "me") {
    if (
      typeof v.context !== "string" ||
      expected !== nativeContext ||
      (expected && expected !== v.context)
    )
      throw Error("ACCOUNT_CHANGED");
    nativeContext = v.context;
    connectivity(!v.disconnected);
  }
  if (native && (path === "logout" || path === "accounts") && v.boot) restart(v.boot);
  if (!native && path === "logout") signedOut();
  return v;
}
export const rpc: typeof web = async <T>(
  command: string,
  data?: unknown,
  signal?: AbortSignal,
): Promise<T> =>
  native
    ? post("rpc", { command, data }, signal)
    : web<T>(command, data, signal).then(
        (result) => {
          connectivity(true);
          return result;
        },
        (e) => {
          if (!signal?.aborted && e instanceof TypeError) connectivity(false);
          throw e;
        },
      );
