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
const browsers = [process.env.CHROME_BIN, process.env.EDGE_BIN];
assert(browsers.every(Boolean) && new Set(browsers).size === 2);
const server = createServer((req, res) => {
  if (req.url === "/port.js") {
    res.setHeader("Content-Type", "text/javascript");
    return res.end(`(${exercise.toString()})()`);
  }
  if (req.url === "/native.html") {
    res.setHeader("Content-Type", "text/html;charset=utf-8");
    return res.end(
      readFileSync(new URL("dist/native.html", import.meta.url), "utf8").replace(
        "<head>",
        '<head><script src="/port.js"></script>',
      ),
    );
  }
  if (/^\/assets\/[\w.-]+\.(css|js)$/.test(req.url)) {
    res.setHeader("Content-Type", req.url.endsWith(".js") ? "text/javascript" : "text/css");
    return res.end(readFileSync(new URL(`dist${req.url}`, import.meta.url)));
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
  for (const bin of browsers) {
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
          `http://127.0.0.1:${server.address().port}/native.html`,
        ],
        { timeout: 65000 },
      );
      assert.match(stdout.slice(0, 300), /data-verified="single-subscription"/);
      console.log(
        (await run(bin, ["--version"])).stdout.trim(),
        "native 7 → 9 → 10 → 11 → 12 passed",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
    }
  }
} finally {
  server.close();
}
