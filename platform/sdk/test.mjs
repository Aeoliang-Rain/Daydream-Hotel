import assert from "node:assert/strict";
import { test } from "node:test";
import { bindHost } from "./dist/host.js";
import { dream, evaluate } from "./dist/index.js";
test("live capability reads do not cache limits or survive close", async () => {
  let remaining = 5;
  const h = bindHost(
    { dream: "app" },
    {},
    async () => ({ available: ["read"], limits: { remainingBytes: remaining } }),
    async () => {},
    async () => {},
    () => {},
  );
  const x = dream(h.bridge);
  assert.equal((await x.env.getLimits()).remainingBytes, 5);
  remaining = 0;
  assert.equal((await x.env.getLimits()).remainingBytes, 0);
  h.close();
  await assert.rejects(x.capabilities(), /CLOSED/);
});
test("constraints keep input alternatives separate from real limits", () => {
  const env = { platform: "web", device: "tablet", input: ["pen"], width: 400, height: 500 };
  const rules = [
    { inputs: [["touch"], ["pen"]], performance: { space: 2 }, recommended: { width: 800 } },
  ];
  assert.equal(evaluate(rules, env, { limits: { space: 2 } }).compatible, true);
  assert.equal(evaluate(rules, env, { limits: { space: 1 } }).compatible, false);
});
test("identity, subscriptions, concurrency, no replay, immediate revocation", async () => {
  let writes = 0;
  let events = 0;
  let stopped = 0;
  const h = bindHost(
    { dream: "id", digest: "p", version: "v", sdk: 4 },
    {},
    () => ({}),
    async (cmd, v) => {
      assert.equal(v.dream, "id");
      if (cmd === "write") {
        writes++;
        throw Error("UPDATE_REQUIRED");
      }
      return { state: "CURRENT", epoch: 1 };
    },
    () => Promise.resolve(),
    () => stopped++,
  );
  const d = dream(h.bridge);
  await d.app.checkUpdate();
  d.app.onUpdateRequired(() => events++);
  await Promise.allSettled([
    h.bridge.request("write", { dream: "fake" }),
    d.records.write("x", 1, 0),
  ]);
  assert.deepEqual([events, writes], [1, 2]);
  h.notify({ state: "VERSION_REVOKED" });
  await assert.rejects(d.records.read("x"), /CLOSED/);
  assert.equal(stopped, 1);
});
