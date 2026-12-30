/* global HOTEL_ORIGIN, browser */
"use strict";

// Every credential stays in this privileged background page or its bound
// HttpOnly jar. No credential is exposed through the content-script bridge.
const scopes = new Map();
const owners = new Map();
const pending = new Map();
const ORIGIN = new URL(HOTEL_ORIGIN);
const urls = ["https://" + ORIGIN.hostname + "/*"];
const token = /^[A-Za-z0-9_-]{43}$/;
const loginPath = /^\/_ddh\/start\/[A-Za-z0-9_-]{43}$/;
const promptPath = /^\/_ddh\/(?:privacy|manage)\/[0-9a-f-]{36}$/;
const appPath = /^\/(traveler|studio|admin)\/(?:index\.html)?$/;
const storeKey = (id) => "hotel:" + id;
const productName = (id) => ({ admin: "酒店后台", studio: "造梦空间", traveler: "白日梦酒店" })[id];
const name = (row, kind) => "__Host-ddh-" + row.product + "-" + kind;
const safe = (v) =>
  v && v.hostOnly && v.httpOnly && v.secure && v.path === "/" && token.test(v.value);
const address = (row, storeId, kind) => ({
  url: HOTEL_ORIGIN + "/",
  name: name(row, kind),
  storeId,
});
const read = (row, storeId, kind) => browser.cookies.get(address(row, storeId, kind));
const remove = (row, storeId, kind) => browser.cookies.remove(address(row, storeId, kind));

async function write(row, storeId, kind, cookie) {
  if (!safe(cookie) || cookie.name !== name(row, kind)) throw Error("invalid hotel cookie");
  const next = await browser.cookies.set({
    ...address(row, storeId, kind),
    value: cookie.value,
    httpOnly: true,
    secure: true,
    path: "/",
    sameSite: "strict",
    ...(cookie.session ? {} : { expirationDate: cookie.expirationDate }),
  });
  if (!safe(next) || next.value !== cookie.value) throw Error("unavailable cookie store");
}

// Save only the IDs and random names of containers that this package created.
// Do not touch pre-existing, user-renamed, or unrelated containers.
async function clean(id, identity) {
  const current = await browser.contextualIdentities.get(id).catch(() => null);
  if (current && current.name === identity) await browser.contextualIdentities.remove(id);
  await browser.storage.local.remove(storeKey(id));
}
const ready = browser.storage.local.get(null).then((known) =>
  Promise.all(
    Object.entries(known)
      .filter(([k]) => k.startsWith("hotel:"))
      .map(([k, v]) => clean(k.slice(6), v)),
  ),
);

async function dispose(row) {
  if (!row || row.disposed) return;
  row.disposed = true;
  if (owners.get(row.key) === row) owners.delete(row.key);
  if (pending.get(row.key) === row) pending.delete(row.key);
  clearTimeout(row.timer);
  // Keep interception active until the isolated tabs have been closed.
  for (const tabId of row.tabs.keys()) await browser.tabs.remove(tabId).catch(() => {});
  await clean(row.store, row.identity);
  scopes.delete(row.store);
}

function expire(row, milliseconds) {
  clearTimeout(row.timer);
  row.timer = setTimeout(() => void dispose(row), milliseconds);
}

async function newTab(row, url, kind) {
  const tab = await browser.tabs.create({
    cookieStoreId: row.store,
    url: "about:blank",
    active: true,
  });
  if (row.disposed || !Number.isInteger(tab.id) || tab.cookieStoreId !== row.store) {
    if (Number.isInteger(tab.id)) await browser.tabs.remove(tab.id).catch(() => {});
    throw Error("isolated tab unavailable");
  }
  row.tabs.set(tab.id, { kind, url });
  await browser.tabs.update(tab.id, { url });
}

async function launch(sender, product, key, target) {
  const source = sender.tab.cookieStoreId;
  if (!loginPath.test(target.pathname)) return false;
  const stub = { product };
  const [proof, gate] = await Promise.all([
    read(stub, source, "isolation"),
    read(stub, source, "pending"),
  ]);
  if (!safe(proof) || !safe(gate)) return false;
  const previous = pending.get(key);
  if (previous && previous.gate === gate.value) return false;
  await dispose(previous);
  const identity = productName(product) + " · 独立认证 " + crypto.randomUUID().slice(0, 8);
  const container = await browser.contextualIdentities.create({
    name: identity,
    color: "turquoise",
    icon: "fingerprint",
  });
  const row = {
    product,
    key,
    source,
    identity,
    owner: sender.tab.id,
    store: container.cookieStoreId,
    gate: gate.value,
    proof: proof.value,
    tabs: new Map(),
    root: "/" + product + "/",
  };
  scopes.set(row.store, row);
  pending.set(key, row);
  expire(row, 300000);
  try {
    await browser.storage.local.set({ [storeKey(row.store)]: identity });
    await newTab(row, target.href, "login");
    return true;
  } catch {
    await dispose(row);
    return false;
  }
}

async function current(row) {
  if (!row || row.disposed || !row.session) return false;
  const [account, visit] = await Promise.all([
    read(row, row.source, "session"),
    read(row, row.source, "visit"),
  ]);
  return safe(account) && safe(visit) && account.value === row.session && visit.value === row.visit;
}

async function prompt(key, target) {
  const row = owners.get(key);
  if (!(await current(row)) || row.tabs.size >= 4) return false;
  if (!promptPath.test(target.pathname) && target.pathname !== row.root + "client/permissions")
    return false;
  await newTab(row, target.href, "prompt");
  return true;
}

browser.runtime.onMessage.addListener(async (request, sender) => {
  await ready;
  if (
    !sender.tab ||
    sender.frameId !== 0 ||
    sender.tab.incognito ||
    sender.id !== browser.runtime.id ||
    !sender.tab.cookieStoreId ||
    scopes.has(sender.tab.cookieStoreId)
  )
    return false;
  try {
    const caller = new URL(sender.url);
    const product = appPath.exec(caller.pathname)?.[1];
    const target = new URL(request.url);
    if (
      caller.origin !== HOTEL_ORIGIN ||
      !product ||
      target.origin !== HOTEL_ORIGIN ||
      target.search ||
      target.hash ||
      target.username ||
      target.password
    )
      return false;
    const key = sender.tab.cookieStoreId + ":" + product;
    if (request.op === "login") return await launch(sender, product, key, target);
    if (request.op === "prompt") return await prompt(key, target);
    return false;
  } catch {
    return false;
  }
});

async function handoff(row, tabId, cancelled) {
  try {
    if (row.disposed || pending.get(row.key) !== row) throw Error("login replaced");
    const [binding, proof] = await Promise.all([
      read(row, row.source, "pending"),
      read(row, row.source, "isolation"),
    ]);
    if (!safe(binding) || !safe(proof) || binding.value !== row.gate || proof.value !== row.proof)
      throw Error("account changed");
    if (!cancelled) {
      const [account, visit] = await Promise.all([
        read(row, row.store, "session"),
        read(row, row.store, "visit"),
      ]);
      if (!safe(account) || !safe(visit)) throw Error("missing local confirmation");
      await dispose(owners.get(row.key));
      // Never copy Rauthy or approval cookies, even temporarily.
      await write(row, row.source, "visit", visit);
      await write(row, row.source, "session", account);
      row.session = account.value;
      row.visit = visit.value;
      await remove(row, row.store, "session");
      await remove(row, row.store, "visit");
      owners.set(row.key, row);
      expire(row, 3600000);
    }
    pending.delete(row.key);
    row.gate = undefined;
    for (const kind of ["pending", "isolation", "route"])
      await remove(row, row.source, kind).catch(() => {});
    row.tabs.delete(tabId);
    await browser.tabs.remove(tabId).catch(() => {});
    const tab = await browser.tabs.get(row.owner).catch(() => null);
    if (tab?.cookieStoreId === row.source && tab.url?.startsWith(HOTEL_ORIGIN + row.root)) {
      await browser.tabs.update(row.owner, { active: true });
      await browser.tabs.reload(row.owner);
    }
    if (cancelled) await dispose(row);
  } catch {
    await dispose(row);
  }
}

function permitted(row, tab, details, url) {
  if (row.disposed || !tab || url.origin !== HOTEL_ORIGIN || url.username || url.password)
    return false;
  const path = url.pathname;
  if (tab.kind === "login") {
    if (url.href === tab.url || path.startsWith("/auth/v1/")) return true;
    if (details.type !== "main_frame") return false;
    if (path === row.root + "client/callback") return details.method === "GET";
    if (path === row.root + "client/confirmation") return !url.search && details.method === "GET";
    return path === row.root + "client/confirm" && !url.search && details.method === "POST";
  }
  return (
    (details.type === "main_frame" && url.href === tab.url) ||
    (details.method === "GET" && path.startsWith("/_ddh/privacy-assets/"))
  );
}

// A successful or cancelled top-level form redirects to the product home.
// Stop there: a business document must never run in the authentication jar.
browser.webRequest.onBeforeRequest.addListener(
  (d) => {
    const row = scopes.get(d.cookieStoreId);
    if (!row) return;
    const tab = row.tabs.get(d.tabId);
    const url = new URL(d.url);
    if (
      tab?.kind === "login" &&
      d.type === "main_frame" &&
      d.method === "GET" &&
      url.origin === HOTEL_ORIGIN &&
      url.pathname === row.root
    ) {
      if (!row.finishing && (url.search === "?cancelled" || !url.search)) {
        row.finishing = true;
        void handoff(row, d.tabId, url.search === "?cancelled");
      }
      return { cancel: true };
    }
    if (!permitted(row, tab, d, url)) return { cancel: true };
  },
  { urls },
  ["blocking"],
);

browser.webRequest.onBeforeSendHeaders.addListener(
  (d) => {
    const row = scopes.get(d.cookieStoreId);
    if (!row) return;
    const tab = row.tabs.get(d.tabId);
    const url = new URL(d.url);
    if (!permitted(row, tab, d, url)) return { cancel: true };
    let cookies;
    if (url.pathname === row.root + "client/callback")
      cookies = name(row, "pending") + "=" + row.gate;
    if (url.pathname === row.root + "client/permissions" && d.method === "GET")
      cookies =
        name(row, "session") + "=" + row.session + "; " + name(row, "visit") + "=" + row.visit;
    const requestHeaders = d.requestHeaders.filter(
      (h) =>
        h.name.toLowerCase() !== "sec-daydream-isolated" &&
        (!cookies || h.name.toLowerCase() !== "cookie"),
    );
    if (cookies) requestHeaders.push({ name: "Cookie", value: cookies });
    requestHeaders.push({ name: "Sec-Daydream-Isolated", value: row.proof });
    return { requestHeaders };
  },
  { urls },
  ["blocking", "requestHeaders"],
);

browser.tabs.onRemoved.addListener((id) => {
  for (const row of scopes.values()) {
    if (row.owner === id && !row.session && !row.finishing) void dispose(row);
    else if (row.tabs.delete(id) && !row.session && !row.finishing) void dispose(row);
  }
});

browser.cookies.onChanged.addListener(({ cookie, removed }) => {
  if (!removed || cookie.domain !== ORIGIN.hostname) return;
  for (const row of scopes.values()) {
    if (row.source !== cookie.storeId || row.disposed || (row.finishing && !row.session)) continue;
    if (
      (cookie.name === name(row, "session") && cookie.value === row.session) ||
      (cookie.name === name(row, "visit") && cookie.value === row.visit) ||
      (cookie.name === name(row, "pending") && cookie.value === row.gate)
    )
      void dispose(row);
  }
});
