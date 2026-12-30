// Uses the disposable hotel, private mock identity service and two account
// proxies already owned by the Web integration fixture.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { confirmWeb, reviewLocal } from "./web-confirm.mjs";

const temporary = {
  rememberAccount: true,
  retainLocalData: false,
  keepLoggedIn: false,
  autoLogin: false,
  backgroundOnline: false,
  retainDeviceKeys: true,
};
const incognito = { ...temporary, rememberAccount: false, retainDeviceKeys: false };

export async function verifyWebRetention({
  app,
  alice,
  enterProfile,
  jar,
  list,
  post,
  send,
  webRoutes,
}) {
  const account = async (sid) => {
    const reply = await post("rpc", sid);
    assert.equal(reply.status, 200);
    const me = await reply.json();
    assert.equal(me.id, alice.id);
    return me;
  };
  const change = async (sid, context, action) => {
    const result =
      action === "logout"
        ? await send("logout", sid, context, {})
        : await send("accounts", sid, context, { action, target: alice.id });
    assert.equal(result.status, 200);
    assert.equal((await post("rpc", sid)).status, 401);
    return jar(result);
  };
  const enter = async (draft, options, pool) =>
    confirmWeb(app, await enterProfile("alice", draft.cookie, draft.route, pool), options);
  const presence = async (sid, context, page, closing = false) =>
    (await send("accounts", sid, context, { action: "presence", page, closing })).status;
  const hint = async (sid, hasRoute) => {
    const state = await list(sid);
    assert.equal(state.current, null);
    assert.equal(state.others.length, 1);
    assert.equal(state.others[0].id, alice.id);
    assert.equal(state.others[0].requiresLogin, true);
    assert.equal(state.others[0].hasRoute, hasRoute);
    assert(!Object.hasOwn(state.others[0], "route"));
    return state;
  };

  const first = await webRoutes.prepare("first");
  const tempSid = await enter(first, { retention: temporary, permit: ["notifications"] });
  const temp = await account(tempSid);
  assert.deepEqual(temp.loginChoices.retention, temporary);
  assert.deepEqual(temp.loginChoices.localAllowed, ["notifications"]);
  assert.equal(temp.route, first.route);
  const a = randomUUID();
  const b = randomUUID();
  assert.equal(await presence(tempSid, randomUUID(), a), 409);
  assert.equal(await presence(tempSid.split(";")[0], temp.context, a), 401);
  assert.equal(await presence(tempSid, temp.context, a), 204);
  assert.equal(await presence(tempSid, temp.context, b), 204);
  assert.equal(await presence(tempSid, temp.context, a, true), 204);
  assert.equal(await presence(tempSid, temp.context, a), 409);
  assert.equal(await presence(tempSid, temp.context, b, true), 204);
  const refreshed = randomUUID();
  assert.equal(await presence(tempSid, temp.context, refreshed), 204);
  await reviewLocal(app, tempSid, ["notifications"]);
  assert.equal(await presence(tempSid, temp.context, refreshed), 204);
  const revoked = await account(tempSid);
  assert.deepEqual(revoked.loginChoices.localAllowed, []);
  assert.deepEqual(revoked.loginChoices.localDenied, ["notifications"]);
  assert.equal(revoked.loginChoices.expires, temp.loginChoices.expires);
  const ended = await change(tempSid, temp.context, "logout");
  const remembered = await hint(ended, false);
  // The old probe cookie and route must not outlive the completed login.
  const stale = await post("login", first.cookie, app, first.route);
  assert.equal(stale.status, 409);
  assert.equal((await stale.json()).error, "CONNECTION_EXPIRED");
  const selected = await change(ended, remembered.context, "reenter");
  // The identity binding remains even when no saved route exists.
  assert.equal((await enterProfile("bob", selected, undefined, null)).status, 409);
  assert.equal((await list(selected)).selected, alice.id);
  const freshSid = await enter({ cookie: selected }, {}, null);
  const fresh = await account(freshSid);
  assert.notEqual(fresh.route, first.route);
  assert.deepEqual(fresh.loginChoices.localAllowed, []);
  assert.equal((await list(freshSid)).canReconfigure, true);

  // A new operator-approved route can replace the default on the same user.
  const changing = await change(freshSid, fresh.context, "reconfigure");
  const saved = await webRoutes.prepare("first", changing);
  const originalSid = await enter(saved, { permit: ["notifications"] });
  const original = await account(originalSid);
  assert.equal(original.route, saved.route);
  assert.deepEqual(original.loginChoices.localAllowed, ["notifications"]);
  assert.equal(await presence(originalSid, temp.context, refreshed, true), 409);
  const parked = await change(originalSid, original.context, "add");
  const privateDraft = await webRoutes.prepare("second", parked);
  const privateSid = await enter(privateDraft, { retention: incognito }, null);
  const current = await account(privateSid);
  assert.deepEqual(current.loginChoices.retention, incognito);
  assert.equal(current.route, privateDraft.route);
  await webRoutes.unavailable("second", () => post("rpc", privateSid));
  const view = await list(privateSid);
  assert.equal(view.canReconfigure, false);
  assert.deepEqual(view.others, []);
  for (const action of ["switch", "reconfigure", "forget", "reenter"]) {
    assert.equal(
      (
        await send("accounts", privateSid, current.context, {
          action,
          target: alice.id,
        })
      ).status,
      409,
    );
  }
  assert.equal(
    (await send("rpc", privateSid, current.context, { command: "devices" })).status,
    200,
  );
  const longTerm = await send("rpc", privateSid, current.context, { command: "beginDevice" });
  assert.equal(longTerm.status, 403);
  assert.equal((await longTerm.json()).error, "LOCAL_PERMISSION_DENIED");
  const afterPrivate = await change(privateSid, current.context, "logout");
  const prior = await list(afterPrivate);
  assert.equal(prior.others.length, 1);
  assert.equal(prior.others[0].id, alice.id);
  assert.notEqual(prior.others[0].requiresLogin, true);
  const resumedSid = await change(afterPrivate, prior.context, "switch");
  const resumed = await webRoutes.ensure("first", () => account(resumedSid));
  assert.notEqual(resumed.context, original.context);
  assert.equal(resumed.route, saved.route);
  assert.deepEqual(resumed.loginChoices.localAllowed, []);
  assert.deepEqual(resumed.loginChoices.retention, original.loginChoices.retention);

  // A missing visit cookie simulates a new browser visit without the previous
  // private session. A matching signed-out profile must also survive this.
  const signedOut = await change(resumedSid, resumed.context, "logout");
  await hint(signedOut, true);
  const other = await webRoutes.prepare("second", signedOut);
  const transient = await enter(other, { retention: incognito }, "second");
  assert.equal((await account(transient)).route, other.route);
  const withoutVisit = transient.split(";")[0];
  assert.equal((await post("rpc", withoutVisit)).status, 401);
  assert.equal((await post("rpc", transient)).status, 401);
  const left = await hint(withoutVisit, true);
  const again = await change(withoutVisit, left.context, "reenter");
  const restoredSid = await enter({ cookie: again }, {});
  const restored = await account(restoredSid);
  assert.equal(restored.route, saved.route);
  const finalSid = await change(restoredSid, restored.context, "logout");
  const last = await hint(finalSid, true);
  const removed = await send("accounts", finalSid, last.context, {
    action: "forget",
    target: alice.id,
  });
  assert.equal(removed.status, 200);
  assert.deepEqual((await removed.json()).others, []);
  assert.equal((await send("accounts", finalSid, "", { action: "list" })).status, 401);

  // Keep both cookies, just as a browser does when its last hotel tab closes.
  const lastTab = await enter({ cookie: "" }, { retention: temporary }, null);
  const active = await account(lastTab);
  const page = randomUUID();
  assert.equal(await presence(lastTab, active.context, page), 204);
  assert.equal(await presence(lastTab, active.context, page, true), 204);
  await delay(10_250);
  assert.equal((await post("rpc", lastTab)).status, 401);
  await hint(lastTab, false);
  assert.equal(await presence(lastTab, active.context, page), 409);
  console.log("Web route disposal, private login isolation, window expiry and explicit removal OK");
}
