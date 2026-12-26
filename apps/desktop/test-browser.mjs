// Run after build-web.mjs with CHROME_BIN and EDGE_BIN set. Inject a port
// only into the loopback test response, never into the packaged application.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

function exercise() {
  let generation = 7;
  let id = 0;
  let writes = 0;
  let hellos = 0;
  let readUser = false;
  const userId = "829be08e-44cf-4e54-a359-c24bfee526dc";
  const live = new Map();
  const cap = "q".repeat(43);
  const first = "shared";
  function snapshot(g = generation) {
    return {
      instanceId: "one",
      connectionGeneration: g,
      authenticatedUserId: g === 14 ? userId : null,
      profile: {
        instanceId: "one",
        displayName: `Profile ${g}`,
        services: {
          platformOrigin: `https://app${g}.example.test`,
          authOrigin: "https://auth.example.test",
          gitOrigin: "https://git.example.test",
        },
        oidcIssuerUrl: "https://auth.example.test/auth/v1/",
        catalogRootPublicKeys: [],
        hasCustomHeaders: { platform: false, git: false, auth: false },
      },
    };
  }
  function deliver(packet) {
    port.onmessage({ data: JSON.stringify(packet) });
  }
  const port = {
    postMessage(raw) {
      const call = JSON.parse(raw);
      function reply(result) {
        deliver({ id: call.id, result });
      }
      if (call.method === "hello") {
        hellos++;
        return reply(cap);
      }
      if (call.capToken !== cap) throw Error();
      const args = call.args;
      switch (call.method) {
        case "getConnectionSnapshot":
          return reply(snapshot());
        case "subscribeHostEvents": {
          if (args[0] !== generation) return deliver({ id: call.id, error: "CONNECTION_CHANGED" });
          const subscriptionId = generation === 7 || generation === 9 ? first : `s${++id}`;
          live.set(subscriptionId, generation);
          return reply({ subscriptionId });
        }
        case "unsubscribeHostEvents":
          if (live.get(args[0]) === args[1]) live.delete(args[0]);
          return setTimeout(() => reply(null), 100);
        case "probeInstance": {
          const profile = snapshot().profile;
          if (args[0] !== generation || args[1].entryUrl !== profile.services.platformOrigin)
            throw Error();
          return reply({
            ok: true,
            instanceId: "one",
            discoveredServices: profile.services,
            oidcIssuerUrl: profile.oidcIssuerUrl,
            checks: { platform: { status: "ok" }, auth: { status: "ok" }, git: { status: "ok" } },
          });
        }
        case "saveInstanceProfile":
          if (args[0] !== generation || args[1].instanceId !== "one") throw Error();
          if (generation === 12) {
            generation++;
            live.clear();
          }
          return reply(snapshot());
        case "apiRequest": {
          if (args[0].expectedGeneration !== 14 || generation !== 14) throw Error();
          const me = args[0].path === "/api/v1/auth/me";
          if (me) readUser = true;
          const data = me
            ? {
                id: userId,
                username: "tester",
                displayName: "Tester",
                role: "member",
                avatarUrl: null,
                passkeys: [],
                avatarFileId: null,
                createdAt: new Date().toISOString(),
              }
            : [];
          return reply({
            status: 200,
            headers: { "content-type": "application/json" },
            bodyBase64: btoa(JSON.stringify({ ok: true, data })),
          });
        }
        case "startOidcLogin": {
          if (args.length !== 2 || args[0] !== "one" || args[1] !== generation) throw Error();
          writes++;
          if (writes === 1) return reply(snapshot());
          if (writes === 5) {
            if (generation !== 13) throw Error();
            return setTimeout(() => {
              generation++;
              live.clear();
              reply(snapshot());
            }, 170);
          }
          const subscriptionId = [...live.keys()][0];
          const oldGeneration = generation;
          live.clear();
          if (writes === 2) {
            generation = 9;
            return deliver({ id: call.id, error: "CONNECTION_CHANGED" });
          }
          generation++;
          const event = {
            kind: "connection_invalidated",
            oldGeneration,
            newSnapshot: snapshot(),
            reason: "profile_updated",
          };
          if (writes === 3) deliver({ subscriptionId, event });
          reply(snapshot());
          if (writes === 4) setTimeout(() => deliver({ subscriptionId, event }), 10);
          return;
        }
        default:
          throw Error(call.method);
      }
    },
  };
  window.daydreamHostBridge = port;
  let stage = 0;
  const timer = setInterval(() => {
    const visible = (g) =>
      document.querySelector("#platform")?.value === `https://app${g}.example.test` &&
      !document.querySelector("button[type=submit]")?.disabled;
    const click = () =>
      [...document.querySelectorAll("button")].find((b) => b.innerText.includes("登录"))?.click();
    if (stage === 0 && visible(7)) {
      stage++;
      click();
    } else if (stage === 1 && writes === 1 && visible(7)) {
      stage++;
      click();
    } else if (stage === 2 && visible(9)) {
      stage++;
      // A late cancellation for a reused ID must not detach generation 9.
      deliver({ subscriptionId: first, error: "CONNECTION_CHANGED", oldGeneration: 7 });
      deliver({
        subscriptionId: first,
        event: {
          kind: "connection_invalidated",
          oldGeneration: 7,
          newSnapshot: snapshot(8),
          reason: "revoked",
        },
      });
      generation = 10;
      live.clear();
      deliver({ subscriptionId: first, error: "CONNECTION_CHANGED", oldGeneration: 9 });
    } else if (stage === 3 && visible(10)) {
      stage++;
      click();
    } else if (stage === 4 && visible(11)) {
      stage++;
      click();
    } else if (stage === 5 && visible(12) && live.size === 1 && [...live.values()][0] === 12) {
      stage++;
      click();
    } else if (stage === 6 && readUser && document.querySelector('[aria-label="打开成员设置"]')) {
      clearInterval(timer);
      setTimeout(() => {
        if (
          writes === 5 &&
          hellos === 1 &&
          live.size === 1 &&
          [...live.values()][0] === 14 &&
          !document.querySelector("#connection-form") &&
          !visible(7) &&
          !visible(8) &&
          !("capToken" in window) &&
          !sessionStorage.length &&
          !navigator.serviceWorker.controller
        )
          document.documentElement.dataset.verified = "single-subscription";
      }, 200);
    }
    document.documentElement.dataset.stage = String(stage);
  }, 50);
}
function windowsExercise() {
  Object.freeze(Object.prototype);
  const cap = "q".repeat(43);
  const listeners = [];
  const snapshot = {
    instanceId: "",
    connectionGeneration: 1,
    authenticatedUserId: null,
    profile: {
      instanceId: "",
      displayName: "",
      services: {
        platformOrigin: "",
        gitOrigin: "",
        authOrigin: "",
      },
      oidcIssuerUrl: "",
      catalogRootPublicKeys: [],
      hasCustomHeaders: { platform: false, git: false, auth: false },
    },
  };
  const deliver = (packet) => {
    for (const listener of listeners) listener({ data: packet });
  };
  const port = {
    addEventListener(type, listener) {
      if (type === "message") listeners.push(listener);
    },
    postMessage(raw) {
      const call = JSON.parse(raw);
      const reply = (result) => deliver({ id: call.id, result });
      if (call.method === "hello") return reply(cap);
      if (call.capToken !== cap) throw Error();
      switch (call.method) {
        case "getConnectionSnapshot":
          return reply(snapshot);
        case "subscribeHostEvents":
          return reply({ subscriptionId: "windows-subscription" });
        default:
          throw Error(call.method);
      }
    },
  };
  const chrome = window.chrome ?? {};
  Object.defineProperty(chrome, "webview", { value: port, configurable: true });
  if (!window.chrome) window.chrome = chrome;
  const timer = setInterval(() => {
    const text = document.body?.innerText ?? "";
    const form = document.querySelector("form");
    const fields = ["platform"];
    const ready =
      text.includes("欢迎回来") &&
      text.includes("服务器 URL") &&
      fields.every((key) => form?.querySelector(`#${key}`)) &&
      [...document.querySelectorAll("button")].some(
        (b) => b.innerText.trim() === "登录" && b.disabled,
      );
    if (!ready) return;
    clearInterval(timer);
    const button = [...document.querySelectorAll("button")].find(
      (b) => b.getAttribute("role") === "tab" && b.textContent.includes("受邀注册"),
    );
    const panel = document.querySelector(".moon-panel");
    if (
      !button ||
      !panel ||
      document.querySelectorAll(".moon-gate .moon-view #frame canvas").length !== 3 ||
      !text.includes("白日梦酒店")
    )
      return;
    const anchors = [".moon-panel", ".gate-brand", ".moon-address .fui-Input", ".moon-action"];
    function positions() {
      return anchors.flatMap((selector) => {
        const { x, y, width, height } = document.querySelector(selector).getBoundingClientRect();
        return [x, y, width, height];
      });
    }
    const before = positions();
    button.click();
    setTimeout(() => {
      if (
        document.querySelector("form") !== form ||
        document.documentElement.scrollWidth > innerWidth ||
        positions().some((value, index) => Math.abs(value - before[index]) > 1) ||
        !document.querySelector("input[name=invite]") ||
        !document.querySelector("input[name=confirm]")?.closest("[hidden]")
      )
        document.documentElement.dataset.verified = "missing-form";
    }, 80);
    setTimeout(() => {
      if (!document.documentElement.dataset.verified)
        document.documentElement.dataset.verified = "windows-empty-profile";
    }, 150);
  }, 50);
}
const browsers = [process.env.CHROME_BIN, process.env.EDGE_BIN];
assert(browsers.every(Boolean) && new Set(browsers).size === 2);
const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://127.0.0.1");
  if (url.pathname === "/port.js") {
    res.setHeader("Content-Type", "text/javascript");
    return res.end(
      `(${(url.searchParams.has("windows") ? windowsExercise : exercise).toString()})()`,
    );
  }
  if (url.pathname === "/native.html") {
    const windows = url.searchParams.has("windows");
    res.setHeader("Content-Type", "text/html;charset=utf-8");
    return res.end(
      readFileSync(new URL("dist/native.html", import.meta.url), "utf8").replace(
        "<head>",
        `<head><script src="/port.js${windows ? "?windows" : ""}"></script>`,
      ),
    );
  }
  if (/^\/(assets|icons)\/[\w.-]+\.svg$/.test(url.pathname)) {
    res.setHeader("Content-Type", "image/svg+xml");
    return res.end(readFileSync(new URL(`dist${url.pathname}`, import.meta.url)));
  }
  if (/^\/assets\/[\w.-]+\.(css|js)$/.test(url.pathname)) {
    res.setHeader("Content-Type", url.pathname.endsWith(".js") ? "text/javascript" : "text/css");
    return res.end(readFileSync(new URL(`dist${url.pathname}`, import.meta.url)));
  }
  res.writeHead(404).end();
});
const run = promisify(execFile);
async function listenEphemeral(httpServer, retries = 5) {
  let lastError;
  for (let attempt = 0; attempt < retries; attempt++) {
    try {
      await new Promise((resolve, reject) => {
        const onError = (error) => {
          httpServer.off("listening", onListening);
          reject(error);
        };
        const onListening = () => {
          httpServer.off("error", onError);
          resolve();
        };
        httpServer.once("error", onError);
        httpServer.once("listening", onListening);
        httpServer.listen(0, "127.0.0.1");
      });
      return;
    } catch (error) {
      lastError = error;
      if (error?.code !== "EADDRINUSE" && error?.code !== "EACCES") throw error;
    }
  }
  throw lastError;
}
try {
  await listenEphemeral(server);
  const scenarios = [
    {
      path: "/native.html",
      verified: "single-subscription",
      label: "native 7 → 9 → 10 → 11 → 12 → save → login → lobby passed",
    },
    {
      path: "/native.html?windows",
      verified: "windows-empty-profile",
      label: "Windows bridge empty profile form passed",
      size: "1280,800",
    },
    {
      path: "/native.html?windows",
      verified: "windows-empty-profile",
      label: "Windows bridge compact layout and registration anchors passed",
      size: "540,900",
    },
  ];
  const linuxFlags =
    process.platform === "linux"
      ? [
          "--disable-gpu",
          "--disable-dev-shm-usage",
          "--disable-breakpad",
          "--disable-crash-reporter",
          "--no-sandbox",
        ]
      : [];
  for (const bin of browsers) {
    // Chrome and Edge on Windows launch an interactive window for --version.
    const version =
      process.platform === "win32" ? bin : (await run(bin, ["--version"])).stdout.trim();
    for (const scenario of scenarios) {
      const dir = mkdtempSync(join(tmpdir(), "native-port-"));
      try {
        const { stdout } = await run(
          bin,
          [
            "--headless=new",
            `--window-size=${scenario.size ?? "1280,800"}`,
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-sync",
            "--disable-extensions",
            "--disable-component-update",
            "--no-service-autorun",
            "--edge-skip-compat-layer-relaunch",
            "--password-store=basic",
            "--use-mock-keychain",
            ...linuxFlags,
            `--user-data-dir=${dir}`,
            "--virtual-time-budget=15000",
            "--dump-dom",
            `http://127.0.0.1:${server.address().port}${scenario.path}`,
          ],
          { timeout: 65000 },
        );
        assert.match(stdout.slice(0, 300), new RegExp(`data-verified="${scenario.verified}"`));
        console.log(version, scenario.label);
      } finally {
        rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
      }
    }
  }
} finally {
  server.close();
}
