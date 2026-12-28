import assert from "node:assert/strict";
import { clipboard, validClipboard } from "../sdk/dist/clipboard.js";
import { signedExample } from "../verify-sessions.mjs";

export async function verifyClipboard(args) {
  const { rpc, db } = args;
  const ctx = await signedExample(args, "clipboard", "剪贴板试用");
  const { dream, digest } = ctx;
  const call = (command, data, status = 200) => rpc(command, data, "traveler", status, "alice");
  await call("allowProgram", { dream, digest, allow: ["localCompute"] });
  const { epoch, result } = await call("open", ctx);
  ctx.epoch = epoch;
  const row = result.clipboard[0];
  assert(validClipboard(result));
  for (const invalid of [
    { ...row, layer: "other" },
    { ...row, read: ["file", "file"] },
    { ...row, read: ["path"] },
    { ...row, read: [], write: [] },
    { ...row, listen: true },
  ]) {
    assert(!validClipboard({ ...result, clipboard: [invalid] }));
  }
  assert.equal(clipboard.read("file").name, "clipboard.read");
  assert.equal(clipboard.write("text", "hello").name, "clipboard.write");
  const inspect = (direction, format, bytes = 0, status = 200, extra = {}) =>
    call(
      "check",
      { ...ctx, clipboardProbe: { direction, format, bytes, source: "main", ...extra } },
      status,
    );
  for (const format of ["text", "rich", "image", "file"]) {
    const probe = await inspect("read", format, 1);
    assert.equal(probe.result.allowed, true);
  }
  await inspect("read", "text", 0, 403, { source: "forged" });
  await inspect("read", "text", 0, 400, { value: "never include payload" });
  await inspect("read", "other", 0, 403);
  await inspect("write", "file", 0, 403);
  await call(
    "check",
    {
      ...ctx,
      epoch: epoch - 1,
      clipboardProbe: { direction: "read", format: "text", source: "main", bytes: 0 },
    },
    409,
  );
  const policy = async (command, data, product = "admin") => {
    const { revision } = await rpc("sdkPolicy", { dream }, product);
    return rpc(command, { dream, revision, ...data }, product);
  };
  const cap = (name, mode) => policy("setSdkPolicy", { cap: name, mode, rules: [] });
  for (const format of ["image", "file", "rich", "text"]) {
    const key = `clipboardRead${format[0].toUpperCase()}${format.slice(1)}`;
    const previous = (await inspect("read", format)).result.revision;
    assert.match(previous, /^\d+$/);
    await cap(key, "disabled");
    await inspect("read", format, 0, 403);
    await inspect("read", format === "text" ? "image" : "text");
    await inspect("write", "text");
    await cap(key, "open");
    assert.notEqual((await inspect("read", format)).result.revision, previous);
  }
  await cap("clipboardWriteText", "disabled");
  await inspect("write", "text", 0, 403);
  await inspect("read", "text");
  await cap("clipboardWriteText", "open");
  await cap("clipboardRead", "disabled");
  await inspect("read", "text", 0, 403);
  await inspect("write", "text", 5);
  await cap("clipboardRead", "open");
  await cap("clipboardWrite", "disabled");
  await inspect("write", "text", 5, 403);
  await inspect("read", "text", 5);
  await cap("clipboardWrite", "open");
  const actor = (await call("me", {})).id;
  const {
    rows: [{ member }],
  } = await db.query("select member from app_member where account=$1 and dream=$2", [actor, dream]);
  await policy("setQuota", { scope: "dream", target: dream, runtime: { clipboardBytes: 10000 } });
  await policy(
    "setQuota",
    { scope: "member", target: member, runtime: { clipboardBytes: 180 } },
    "studio",
  );
  assert.equal((await call("check", { ...ctx, limits: true })).result.clipboardBytes, 180);
  await inspect("read", "image", 180);
  await inspect("read", "image", 181, 413);
  await policy("setQuota", { scope: "dream", target: dream, runtime: { clipboardBytes: 0 } });
  await inspect("write", "text", 1, 413);
  await call("revoke", { dream, cap: "open" });
  await inspect("read", "text", 0, 403);
  console.log(
    "Clipboard: signed declarations, 4 types, no payload in probes, read/write independence, per-dream and per-member ceilings, epoch and revocation OK",
  );
}
