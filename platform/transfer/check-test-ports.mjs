import assert from "node:assert/strict";
import { Server } from "node:net";
import { test } from "node:test";
import { recoveryPort, testPort } from "./test-port.mjs";

test("recovery and channel tests probe disjoint loopback ranges", async () => {
  const [recovery, channel] = await Promise.all([recoveryPort(), testPort()]);
  assert.ok(20000 <= recovery && recovery < 23000);
  assert.ok(23000 <= channel && channel < 32000);
});

test("a busy recovery port never falls back to the channel range", async (t) => {
  const listen = t.mock.method(Server.prototype, "listen", function (port, host) {
    assert.equal(host, "127.0.0.1");
    assert.ok(20000 <= port && port < 23000);
    queueMicrotask(() => this.emit("error", Object.assign(new Error("busy"), { code: "EADDRINUSE" })));
    return this;
  });
  await assert.rejects(recoveryPort(), /no disposable loopback port/);
  assert.equal(listen.mock.callCount(), 16);
});

test("unexpected socket errors stop the test immediately", async (t) => {
  const error = Object.assign(new Error("socket failure"), { code: "EIO" });
  const listen = t.mock.method(Server.prototype, "listen", function () {
    queueMicrotask(() => this.emit("error", error));
    return this;
  });
  await assert.rejects(recoveryPort(), (cause) => cause === error);
  assert.equal(listen.mock.callCount(), 1);
});
