// Registered only for the application document and its static device files.
// In particular, it never handles /client/, identity or arbitrary GETs.
const { files, revision } = globalThis.ddhShell;
const base = new URL("./", self.location.href);
const app = new URL("index.html", base);
const runtime = new URL("index.html-runtime/", base);
const name = `ddh:browser:${base.pathname}:${revision}`;
const pending = new Map();
const recoveries = new Map();

async function verified(key, response) {
  if (!response || response.status !== 200 || response.redirected) throw Error("SHELL_UNAVAILABLE");
  const body = await response.clone().arrayBuffer();
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", body));
  const actual = Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join("");
  if (files[key] !== actual) throw Error("SHELL_INTEGRITY");
  return response;
}

async function install() {
  const cache = await caches.open(name);
  const keys = Object.keys(files);
  async function copy() {
    while (keys.length) {
      const key = keys.pop();
      const url = new URL(key, base);
      const hit = await cache.match(url);
      if (hit) {
        try {
          await verified(key, hit);
          continue;
        } catch {
          /* repair only from the original URL */
        }
      }
      const response = await fetch(url, {
        redirect: "error",
        cache: "no-cache",
        credentials: "omit",
      });
      await cache.put(url, await verified(key, response));
    }
  }
  await Promise.all([copy(), copy(), copy(), copy()]);
}
self.addEventListener("install", (e) => e.waitUntil(install()));
self.addEventListener("activate", (e) =>
  e.waitUntil(
    (async () => {
      // Other versions can still own open tabs in the sibling scope.
      const prefix = `ddh:browser:${base.pathname}:`;
      const keys = (await caches.keys()).filter((k) => k.startsWith(prefix) && k !== name);
      for (const previous of keys.slice(0, -1)) await caches.delete(previous);
      await self.clients.claim();
    })(),
  ),
);

async function read(key) {
  const url = new URL(key, base);
  const cache = await caches.open(name);
  const hit = await cache.match(url);
  if (hit) return verified(key, hit);
  return verified(
    key,
    await fetch(url, { redirect: "error", cache: "no-cache", credentials: "omit" }),
  );
}

function recovery(event, stage) {
  const id = event.request.headers.get("X-Daydream-Recover");
  let finish;
  const pending = new Promise((resolve) => {
    finish = resolve;
  });
  const issue = (async () => {
    const source = event.clientId && (await self.clients.get(event.clientId));
    const denied = () => new Response("", { status: 403 });
    const ok = (channel) =>
      Response.json({ channel }, { headers: { "Cache-Control": "no-store" } });
    if (!id || !/^[0-9a-f-]{36}$/.test(id)) return denied();
    const active = new URL("browser-worker.js", runtime).href;
    const existing = recoveries.get(id);
    if (stage === "finish") {
      // A nested dedicated Worker may have no FetchEvent.clientId. It can
      // redeem only the unguessable, one-use nonce created by its verified
      // parent. Neither nonce nor challenge is in a navigation or script URL.
      if (
        !existing ||
        (event.clientId && (!source || source.type !== "worker" || source.url !== active))
      )
        return denied();
      existing.clean();
      return ok(existing.channel);
    }
    if (
      !source ||
      source.type !== "worker" ||
      existing ||
      recoveries.size >= 16 ||
      (source.url !== active && source.url !== new URL("offline.js", runtime).href)
    )
      return denied();
    const channel = crypto.randomUUID();
    const clean = () => {
      recoveries.delete(id);
      clearTimeout(timer);
      finish();
    };
    const timer = setTimeout(clean, 25000);
    recoveries.set(id, { channel, clean });
    return ok(channel);
  })();
  if (stage === "start") event.waitUntil(issue.then((r) => (r.ok ? pending : undefined)));
  event.respondWith(issue);
}

function reservePrompt(source, id, finish) {
  if (
    !source ||
    source.type !== "worker" ||
    ![new URL("browser-worker.js", runtime).href, new URL("offline.js", runtime).href].includes(
      source.url,
    ) ||
    pending.size >= 16 ||
    pending.has(id) ||
    !/^[0-9a-f-]{36}$/.test(id)
  )
    return;
  const channel = crypto.randomUUID();
  const clean = () => {
    pending.delete(id);
    clearTimeout(timer);
    finish();
  };
  const timer = setTimeout(clean, 110000);
  pending.set(id, { channel, clean });
  return channel;
}
function prompt(event, id) {
  // No details are sent to the network. The worker fetches a capability over
  // its own controlled client. Only a fresh top-level navigation can join it.
  let finish;
  const until = new Promise((resolve) => {
    finish = resolve;
  });
  const issue = (async () => {
    const source = event.clientId && (await self.clients.get(event.clientId));
    const channel = reservePrompt(source, id, finish);
    if (!channel) return new Response("", { status: 403 });
    return Response.json({ channel }, { headers: { "Cache-Control": "no-store" } });
  })();
  event.waitUntil(issue.then((r) => (r.ok ? until : undefined)));
  event.respondWith(issue);
}
self.addEventListener("message", (event) => {
  if (typeof event.data?.read === "string" && event.ports[0]) {
    let finish;
    const until = new Promise((resolve) => {
      finish = resolve;
    });
    const channel = reservePrompt(event.source, event.data.read, finish);
    if (channel) event.waitUntil(until);
    event.ports[0].postMessage({ channel });
    return;
  }
  const id = event.data?.confirm;
  const item = pending.get(id);
  if (
    !item ||
    !event.source ||
    event.source.type !== "window" ||
    event.source.frameType !== "top-level" ||
    !item.client ||
    item.client !== event.source.id ||
    event.source.url !== `${app.href}?ddh-confirm=${id}`
  )
    return;
  event.ports[0]?.postMessage({ channel: item.channel });
  item.clean();
});
self.addEventListener("fetch", (event) => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== "GET" || !url.href.startsWith(base.href)) return;
  if (url.href.startsWith(runtime.href)) {
    const rest = url.href.slice(runtime.href.length);
    const reconnect = /^recover\/(start|finish)$/.exec(rest);
    if (reconnect) recovery(event, reconnect[1]);
    else if (rest === "offline.js" && request.destination === "worker") {
      event.respondWith(
        Promise.resolve(
          new Response("import '../device/browser.worker.js';globalThis.startHotelBackend(null);", {
            headers: {
              "Content-Type": "text/javascript",
              "Cache-Control": "no-store",
              "Content-Security-Policy":
                "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self'; base-uri 'none'",
            },
          }),
        ),
      );
    } else if (/^approve\/[0-9a-f-]{36}$/.test(rest)) prompt(event, rest.slice(8));
    return;
  }
  if (
    url.pathname === app.pathname &&
    request.destination === "document" &&
    request.mode === "navigate"
  ) {
    if (url.search) {
      const id = url.searchParams.get("ddh-confirm");
      if (!id || url.search !== `?ddh-confirm=${id}`) return;
      const item = pending.get(id);
      if (!item || item.client || !event.resultingClientId) {
        event.respondWith(Promise.resolve(new Response("本次确认已结束。", { status: 410 })));
        return;
      }
      item.client = event.resultingClientId;
    }
    event.respondWith(read("index.html"));
    return;
  }
  const key = url.href.slice(base.href.length);
  if (!url.search && Object.hasOwn(files, key) && key !== "index.html")
    event.respondWith(read(key));
});
