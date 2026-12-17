import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import init, { DeviceVault } from "./dist/device/device.js";

await init({
  module_or_path: await readFile(new URL("./dist/device/device_bg.wasm", import.meta.url)),
});
const one = new DeviceVault("hotel", "alice", "a");
const two = new DeviceVault("hotel", "bob", "b");
const a = one.publicIdentity();
const b = two.publicIdentity();
const ctx = JSON.stringify({ app: "dream", session: "s", epoch: "one", roster: "v1" });
const time = 10000n;
const grant = one.grant(ctx, b, two.issue(time), time);
assert.throws(() => two.accept(ctx.replace("dream", "other"), a, grant), /UNTRUSTED_DEVICE/);
two.accept(ctx, a, grant);
assert.throws(() => two.accept(ctx, a, grant), /REPLAY/);
const first = one.send(ctx, "1", "第一封");
const next = one.send(ctx, "2", "第二封");
assert(!first.includes("第一封"));
const changed = JSON.parse(first);
changed.chainStep++;
assert.throws(() => two.receive(ctx, a, JSON.stringify(changed)), /INTEGRITY/);
assert.equal(two.receive(ctx, a, next), "第二封");
const key = crypto.getRandomValues(new Uint8Array(32));
const saved = two.protect(key);
two.free();
assert.throws(() => DeviceVault.resume(a, key, saved), /INTEGRITY/);
assert.throws(() => DeviceVault.resume(b, new Uint8Array(32), saved), /INTEGRITY/);
assert.throws(() => DeviceVault.resume(b, key, saved.slice(1)), /INTEGRITY/);
const restored = DeviceVault.resume(b, key, saved);
key.fill(0);
assert.throws(() => restored.receive(ctx, a, next), /REPLAY/);
assert.equal(restored.receive(ctx, a, first), "第一封");
one.accept(ctx, b, restored.grant(ctx, a, one.issue(time), time));
assert.equal(one.receive(ctx, b, restored.send(ctx, "3", "收到")), "收到");
one.retire(ctx, b);
assert.throws(() => one.send(ctx, "4", "不可发送"), /MISSING_KEY/);
restored.free();
one.free();
console.log("Device WASM exchange, grant scope, tamper, protected resume and revocation OK");

{
  const first = new DeviceVault("hotel", "new", "aa");
  const second = new DeviceVault("hotel", "new", "bb");
  const context = JSON.stringify({ app: "sample", session: "room", epoch: "1", roster: "devices" });
  const from = first.publicIdentity();
  const to = second.publicIdentity();
  const wrap = crypto.getRandomValues(new Uint8Array(32));
  const targets = JSON.stringify([{ device: JSON.parse(to), key: JSON.parse(second.issue(time)) }]);
  const body = "保留历史和未确认的消息";
  const sent = first.prepare(context, targets, "unique", body, time);
  const saved = first.protect(wrap);
  first.free();
  assert.ok(!sent.includes(body));
  assert.ok(!Buffer.from(saved).includes(Buffer.from(body)));
  const again = DeviceVault.resume(from, wrap, saved);
  assert.equal(again.delivery(context, "unique", false), sent);
  assert.throws(() => again.delivery(ctx, "unique", true), /UNTRUSTED/);
  const { packet, grants } = JSON.parse(sent);
  const item = JSON.stringify(packet);
  assert.equal(again.reopen(context, from, "null", item), body);
  again.delivery(context, "unique", true);
  assert.throws(() => again.delivery(context, "unique", false), /MISSING_KEY/);
  const envelope = JSON.stringify(grants[0]);
  assert.equal(second.reopen(context, from, envelope, item), body);
  const cache = second.protect(wrap);
  second.free();
  const loaded = DeviceVault.resume(to, wrap, cache);
  assert.equal(loaded.reopen(context, from, envelope, item), body);
  assert.throws(() => loaded.reopen(ctx, from, envelope, item), /UNTRUSTED/);
  const mediaId = crypto.randomUUID();
  const metadata = "protected-file-descriptor";
  const file = JSON.parse(again.prepare(context, "[]", "file", metadata, time, mediaId)).packet;
  assert.equal(file.envelopeKind, "media");
  assert.deepEqual(file.mediaIds, [mediaId]);
  assert.ok(!JSON.stringify(file).includes(metadata));
  assert.throws(() =>
    loaded.reopen(
      context,
      from,
      envelope,
      JSON.stringify({ ...file, mediaIds: [crypto.randomUUID()] }),
    ),
  );
  assert.throws(() =>
    loaded.reopen(
      context,
      from,
      envelope,
      JSON.stringify({ ...file, envelopeKind: "text", mediaIds: [] }),
    ),
  );
  assert.equal(loaded.reopen(context, from, envelope, JSON.stringify(file)), metadata);
  console.log("Encrypted media descriptor binding and substitution rejection OK");
  loaded.free();
  again.free();
  wrap.fill(0);
  console.log("Restart and verify cached messages, resend exact delivery, wipe receipt OK");
}
