import type { ConnectionPolicy } from "./ConnectionForm";

export type HotelEntry = { instance: string; entry: string; name: string; site: string };
export type WebSite = {
  hotels?: HotelEntry[];
  architecture: "browser" | "compatibility";
  site: "hotel" | "universal";
  instance: string;
  approvalOrigin: string;
  webIsolation: "separate-origin" | "firefox-container";
  connection: ConnectionPolicy;
};

export function validWebSite(v: unknown): v is WebSite {
  if (!v || typeof v !== "object") return false;
  const site = v as WebSite;
  return (
    (site.architecture === "browser" || site.architecture === "compatibility") &&
    (site.site === "hotel" || site.site === "universal") &&
    typeof site.instance === "string" &&
    !!site.instance &&
    typeof site.approvalOrigin === "string" &&
    !!site.approvalOrigin &&
    (site.webIsolation === "separate-origin" || site.webIsolation === "firefox-container") &&
    (site.hotels === undefined ||
      (Array.isArray(site.hotels) &&
        site.hotels.length <= 64 &&
        site.hotels.every(
          (h) =>
            !!h &&
            typeof h.instance === "string" &&
            typeof h.entry === "string" &&
            typeof h.site === "string" &&
            typeof h.name === "string",
        ))) &&
    typeof site.connection?.entry === "string" &&
    [site.connection.proxies, site.connection.headers, site.connection.cookies].every(
      (values) => Array.isArray(values) && values.every((item) => typeof item === "string"),
    )
  );
}

export function choices(site: WebSite): HotelEntry[] {
  if (site.site !== "universal") return [];
  return (site.hotels ?? []).filter((hotel) => {
    if (hotel.instance === site.instance || hotel.entry === site.connection.entry) return false;
    try {
      const target = new URL(hotel.site);
      const entry = new URL(hotel.entry);
      return (
        target.protocol === "https:" &&
        entry.protocol === "https:" &&
        target.hostname !== location.hostname &&
        !target.username &&
        !target.password &&
        target.href === target.origin + target.pathname &&
        target.href === hotel.site &&
        /^\/(?:[a-z0-9_-]+\/)*$/i.test(target.pathname) &&
        entry.origin === hotel.entry
      );
    } catch {
      return false;
    }
  });
}

export function loginTarget(
  site: WebSite,
  mode: "internal" | "external",
  returned: { authorize: string; webIsolation: string; loginAttempt?: string },
) {
  const target = new URL(returned.authorize);
  const same = target.origin === location.origin;
  const local = import.meta.env.DEV && target.hostname === "127.0.0.1";
  const container = site.webIsolation === "firefox-container";
  if (
    (!local && target.protocol !== "https:") ||
    target.username ||
    target.password ||
    target.hash ||
    returned.webIsolation !== site.webIsolation ||
    target.origin !== site.approvalOrigin ||
    same !== container ||
    !/^[0-9a-f]{64}$/.test(returned.loginAttempt ?? "") ||
    (mode !== "external" && mode !== "internal") ||
    !/^\/_ddh\/start\/[a-zA-Z0-9_-]{43}$/.test(target.pathname) ||
    returned.authorize !== target.origin + target.pathname
  )
    throw Error("ISOLATED_LOGIN_REQUIRED");
  return target;
}

// The extension gets only the one-use public start link. Its private
// container proof is taken directly from an HttpOnly response cookie.
export const openIsolatedLogin = (target: URL) => openContainer("login", target);
export const openIsolatedPrompt = (target: URL) => openContainer("prompt", target);

function openContainer(kind: "login" | "prompt", target: URL): Promise<void> {
  if (
    target.origin !== location.origin ||
    target.username ||
    target.password ||
    target.search ||
    target.hash
  )
    return Promise.reject(Error("ISOLATED_LOGIN_REQUIRED"));
  const id = crypto.randomUUID();
  return new Promise((resolve, reject) => {
    const close = (ok: boolean) => {
      clearTimeout(timer);
      window.removeEventListener("message", receive);
      if (ok) resolve();
      else reject(Error("WEB_CONTAINER_UNAVAILABLE"));
    };
    const receive = (e: MessageEvent) => {
      if (
        e.source === window &&
        e.origin === location.origin &&
        e.data?.type === "ddh-container-result" &&
        e.data.id === id
      )
        close(e.data.ok === true);
    };
    const timer = window.setTimeout(() => close(false), 8000);
    window.addEventListener("message", receive);
    window.postMessage({ type: `ddh-container-${kind}`, id, url: target.href }, location.origin);
  });
}
