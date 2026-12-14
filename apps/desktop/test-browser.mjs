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
  const live = new Map();
  const cap = "q".repeat(43);
  const first = "shared";
  function snapshot(g = generation) {
    return {
      instanceId: "one",
      connectionGeneration: g,
      authenticatedUserId: null,
      profile: {
        instanceId: "one",
        displayName: `Profile ${g}`,
        services: {
          platformOrigin: "https://app.example.test",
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
        case "openNativeSecretHeaderEditor": {
          if (
            args.length !== 3 ||
            args[0] !== generation ||
            args[1] !== "one" ||
            args[2] !== "platform"
          )
            throw Error();
          writes++;
          if (writes === 1) return reply(snapshot());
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
    const visible = (g) => document.body?.innerText.includes(`Profile ${g}`);
    const click = () =>
      [...document.querySelectorAll("button")]
        .find((b) => b.innerText.includes("设置平台网关凭据"))
        ?.click();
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
    } else if (stage === 5 && visible(12)) {
      clearInterval(timer);
      setTimeout(() => {
        if (
          writes === 4 &&
          hellos === 1 &&
          live.size === 1 &&
          [...live.values()][0] === 12 &&
          visible(12) &&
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
    const fields = ["id", "name", "platform", "git", "auth", "issuer", "kid", "key", "pin"];
    const ready =
      text.includes("配置实例") &&
      text.includes("添加、更新或切换实例") &&
      fields.every((key) => form?.querySelector(`#${key}`)) &&
      [...document.querySelectorAll("button")].some((b) => b.innerText.includes("保存并连接"));
    if (!ready) return;
    clearInterval(timer);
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
  if (/^\/assets\/[\w.-]+\.(css|js)$/.test(url.pathname)) {
    res.setHeader("Content-Type", url.pathname.endsWith(".js") ? "text/javascript" : "text/css");
    return res.end(readFileSync(new URL(`dist${url.pathname}`, import.meta.url)));
  }
  res.writeHead(404).end();
});
const run = promisify(execFile);
try {
  await new Promise((resolve, reject) =>
    server
      .once("error", reject)
      .listen(
        Number(process.env.DAYDREAM_TEST_PORT_BASE || 0) +
          (process.env.DAYDREAM_TEST_PORT_BASE ? 934 : 0),
        "127.0.0.1",
        resolve,
      ),
  );
  const scenarios = [
    {
      path: "/native.html",
      verified: "single-subscription",
      label: "native 7 → 9 → 10 → 11 → 12 passed",
    },
    {
      path: "/native.html?windows",
      verified: "windows-empty-profile",
      label: "Windows bridge empty profile form passed",
    },
  ];
  for (const bin of browsers) {
    const version = (await run(bin, ["--version"])).stdout.trim();
    for (const scenario of scenarios) {
      const dir = mkdtempSync(join(tmpdir(), "native-port-"));
      try {
        const { stdout } = await run(
          bin,
          [
            "--headless",
            "--no-first-run",
            "--disable-background-networking",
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
