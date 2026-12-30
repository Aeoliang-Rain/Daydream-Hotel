import { personalSession } from "./checks/personal-confirmation.mjs";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomBytes, randomUUID as uuid } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import init, { DeviceVault } from "./device/dist/device/device.js";

export async function verifyTrust(args) {
  const { rpc, db, instance, binaries, database } = args;
  await init({
    module_or_path: await readFile(new URL("./device/dist/device/device_bg.wasm", import.meta.url)),
  });
  const traveler = await personalSession(args, "bob");
  const admin = await personalSession(args, "alice", "admin");
  const uid = traveler.me.id;
  const alice = admin.me.id;
  const { call } = traveler;
  const make = (user = uid) => {
    const vault = new DeviceVault(instance, user, uuid());
    const device = JSON.parse(vault.publicIdentity());
    return { vault, device };
  };
  const [a, b, c, d, e] = Array.from({ length: 5 }, () => make());
  const other = make(alice);
  const sign = (device, challenge, action, target) =>
    device.vault.attest(
      JSON.stringify(challenge),
      action,
      JSON.stringify(target.device),
      BigInt(Math.floor(Date.now() / 1000)),
    );
  async function start(action, signer, target = signer, status = 200) {
    return call(
      "beginDevice",
      { action, signer: signer.device.deviceId, target: target.device },
      status,
    );
  }
  async function proof(action, signer, target = signer) {
    const challenge = await start(action, signer, target);
    const signature = sign(signer, challenge, action, target);
    const approved = await traveler.device(challenge.nonce);
    assert.equal(approved.action, action);
    assert.equal(approved.device, target.device.deviceId);
    return { nonce: challenge.nonce, signature };
  }
  async function change(action, signer, target = signer) {
    return call("confirmDevice", await proof(action, signer, target));
  }
  await start("enroll", other, other, 400);
  const unsigned = await start("enroll", a);
  const direct = { nonce: unsigned.nonce, signature: sign(a, unsigned, "enroll", a) };
  assert.equal((await call("confirmDevice", direct, 403)).error, "DEVICE_CONFIRMATION_REQUIRED");
  const proposal = await call("openCloudManage", { kind: "device", nonce: unsigned.nonce });
  const otherLogin = await personalSession(args, "bob");
  assert.equal((await otherLogin.call("checkManagePrompt", { prompt: proposal.id })).state, "expired");
  await otherLogin.call("confirmDevice", direct, 409);
  await traveler.decide(proposal, "device", unsigned.nonce, "cancel");
  await call("confirmDevice", direct, 403);
  const timedOut = await call("openCloudManage", { kind: "device", nonce: unsigned.nonce });
  await db.query("UPDATE cloud_manage_prompt SET expires=clock_timestamp()-interval '1 second' WHERE id=$1", [timedOut.id]);
  assert.equal((await call("checkManagePrompt", { prompt: timedOut.id })).state, "expired");
  await call("confirmDevice", direct, 403);
  assert.equal((await call("devices")).devices.length, 0);
  const initial = await proof("enroll", a);
  await call("confirmDevice", { ...initial, signature: Buffer.alloc(64).toString("base64") }, 403);
  const settled = await Promise.all([0, 1].map(() => call("confirmDevice", initial, [200, 409])));
  assert.equal(settled.filter((x) => x.state === "trusted").length, 1);
  assert.equal(settled.filter((x) => x.error === "STALE_DEVICE_STATE").length, 1);
  assert.equal((await start("revoke", a, a, 409)).error, "LAST_TRUSTED_DEVICE");
  assert.equal((await change("enroll", b)).state, "pending");
  const notifications = await otherLogin.call("deviceNotices", { after: "1" });
  assert.equal(notifications.notices.at(-1).device, b.device.deviceId);
  assert.equal(notifications.notices.at(-1).state, "pending");
  assert.deepEqual((await call("deviceNotices", { after: notifications.revision })).notices, []);
  assert.deepEqual((await rpc("deviceNotices")).notices, []);
  await start("approve", b, b, 403);
  const challenge = await start("approve", a, b);
  assert.throws(() => sign(a, challenge, "revoke", b), /UNTRUSTED_DEVICE/);
  assert.throws(() => sign(a, challenge, "approve", c), /UNTRUSTED_DEVICE/);
  const replacement = await proof("approve", a, b);
  await call(
    "confirmDevice",
    { nonce: challenge.nonce, signature: sign(a, challenge, "approve", b) },
    409,
  );
  assert.equal((await call("confirmDevice", replacement)).state, "trusted");
  assert.equal((await change("revoke", b, a)).state, "revoked");
  await start("approve", a, b, 403);
  await start("revoke", b, b, 409);
  await call("confirmDevice", await proof("enroll", a), 409);
  assert.equal((await change("enroll", c)).state, "pending");
  const expired = await proof("approve", b, c);
  await db.query(
    "UPDATE device_challenge SET expires=now()-interval '5 seconds' WHERE traveler_id=$1",
    [uid],
  );
  await call("confirmDevice", expired, 409);
  const recovery = async (candidate) => {
    const { request } = await change("requestRecovery", candidate);
    const pending = await rpc("deviceRecoveries", {}, "admin");
    const row = pending.find((p) => p.request === request);
    assert.equal(row.device, candidate.device.deviceId);
    return {
      request,
      user: uid,
      instance,
      fingerprint: row.fingerprint,
      confirm: "RESET DEVICE TRUST",
      reason: "Synthetic review of the traveler and device fingerprint",
    };
  };
  const first = await recovery(c);
  await call("recoverDevice", first, 403);
  await rpc("recoverDevice", { ...first, fingerprint: "0".repeat(64) }, "admin", 400);
  await admin.call("recoverDevice", first, 403);
  await admin.call("recoverDevice", { ...first, user: alice }, 403);
  const pendingApproval = await admin.call("openCloudManage", { kind: "recovery", recovery: first });
  const detail = await admin.decide(pendingApproval, "recovery", first.request);
  assert.equal(detail.fingerprint, first.fingerprint);
  await admin.call("recoverDevice", { ...first, reason: "different verification" }, 403);
  await admin.call("recoverDevice", first);
  assert.equal((await call("deviceNotices")).notices.at(-1).action, "adminDeviceRecovery");
  await rpc("recoverDevice", first, "admin", 409);
  await start("revoke", b, c, 403);
  assert.equal((await start("revoke", c, c, 409)).error, "LAST_TRUSTED_DEVICE");
  await change("enroll", d);
  const stale = await recovery(d);
  await change("revoke", c, d);
  await rpc("recoverDevice", stale, "admin", 409);
  await change("enroll", e);
  const second = await recovery(e);
  const owner = (body, ok) => {
    const result = spawnSync(
      join(binaries, process.platform === "win32" ? "hotel.exe" : "hotel"),
      ["recover-device"],
      {
        input: JSON.stringify(body),
        env: { ...process.env, DATABASE_URL: database, HOTEL_ID: instance },
        timeout: 20000,
        windowsHide: true,
      },
    );
    assert.equal(result.status, ok ? 0 : 1);
  };
  owner({ ...second, instance: uuid() }, false);
  owner(second, true);
  owner(second, false);
  const recoveryNotice = (await otherLogin.call("deviceNotices")).notices.at(-1);
  assert.equal(recoveryNotice.action, "ownerDeviceRecovery");
  assert(!JSON.stringify(recoveryNotice).includes(second.reason));
  const final = await call("devices");
  assert.deepEqual(
    final.devices.map((d) => d.device.deviceId),
    [e.device.deviceId],
  );
  assert.equal(final.devices[0].state, "trusted");
  assert.deepEqual((await rpc("devices")).devices, []);
  const events = (
    await db.query(
      "SELECT action,actor FROM event_log WHERE action IN ('adminDeviceRecovery','ownerDeviceRecovery') ORDER BY n",
    )
  ).rows;
  assert.deepEqual(events, [
    { action: "adminDeviceRecovery", actor: alice },
    { action: "ownerDeviceRecovery", actor: null },
  ]);
  // Simulate the loss of an entire full set. A pending recovery device
  // needs room even if the account has hit its trusted-device ceiling.
  const active = async (state, count) => {
    const ids = [];
    for (let i = 0; i < count; i++) {
      const id = uuid();
      await db.query(
        "INSERT INTO device_identity(id,traveler_id,signing,exchange,state) VALUES($1,$2,$3,$4,$5)",
        [id, uid, randomBytes(32), randomBytes(32), state],
      );
      ids.push(id);
    }
    return ids;
  };
  await active("trusted", 31);
  const fresh = make();
  await change("enroll", fresh);
  assert.equal((await start("approve", e, fresh, 409)).error, "TRUSTED_DEVICE_LIMIT");
  await active("pending", 7);
  const replacementDevice = make();
  assert.equal(
    (await start("enroll", replacementDevice, replacementDevice, 409)).error,
    "DEVICE_LIMIT",
  );
  await db.query(
    "UPDATE device_identity SET created=now()-interval '25 hours' WHERE traveler_id=$1 AND state='pending'",
    [uid],
  );
  await change("enroll", replacementDevice);
  const full = await call("devices");
  assert.equal(full.devices.filter((x) => x.state === "trusted").length, 32);
  assert.equal(full.devices.filter((x) => x.state === "pending").length, 1);
  const finalRequest = await recovery(replacementDevice);
  await admin.call("recoverDevice", finalRequest, 403);
  const finalPrompt = await admin.call("openCloudManage", { kind: "recovery", recovery: finalRequest });
  await admin.decide(finalPrompt, "recovery", finalRequest.request);
  await admin.call("recoverDevice", finalRequest);
  await admin.call("recoverDevice", finalRequest, 409);
  assert.equal((await call("devices")).devices.length, 1);
  console.log(
    "Device capacity: full roster, pending limit, stale enrollment cleanup and emergency review OK",
  );
  for (const { vault } of [a, b, c, d, e, other, fresh, replacementDevice]) vault.free();
  console.log(
    "Device trust: signed enrollment, wrong account, approval, replay, last device, recovery, owner audit OK",
  );
}
