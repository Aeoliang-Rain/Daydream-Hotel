// Exercise the shipped hotel page with a synthetic gateway and no network.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { setImmediate as tick } from "node:timers/promises";
import { callbackDestination } from "./identity/connections.js";

const { JSDOM } = createRequire(new URL("../apps/web/package.json", import.meta.url))("jsdom");
const html = readFileSync(new URL("./identity/access.html", import.meta.url), "utf8");
const issuer = "https://login.example.test";
const isolated = issuer + "/traveler/client/callback";
const request = (target) => issuer + "/auth/v1/oidc/authorize?" +
  new URLSearchParams({ state: "nonce", redirect_uri: target, scope: "openid" });
const returned = (target) => target + "?code=one&state=nonce";
const proof = { callback: returned(isolated), isolatedProduct: "traveler" };
assert.equal(callbackDestination(request(isolated), proof), proof.callback);
for (const response of [
  { callback: proof.callback },
  { ...proof, isolatedProduct: "admin" },
  { ...proof, callback: proof.callback + "&code=two" },
  { ...proof, callback: proof.callback + "&state=nonce" },
  { ...proof, callback: proof.callback + "&error=denied" },
  { ...proof, callback: proof.callback + "#" },
  { ...proof, callback: returned(issuer + "/admin/client/callback") },
  { ...proof, callback: returned("https://other.example.test/traveler/client/callback") },
]) assert.throws(() => callbackDestination(request(isolated), response));
for (const target of ["http://127.0.0.1:23146/client/callback", "https://stay.example.test/client/callback"]) {
  assert.equal(callbackDestination(request(target), { callback: returned(target) }), returned(target));
}

const profile = {
  result: "profile", keys: [], protected: [], email: "person@example.test",
  verified: true, remaining: 120, operator: false, linked: false,
};
let next = 0;
async function exercise(entry, handle, run) {
  const url = request("https://stay.example.test/client/callback");
  const { window } = new JSDOM(html, { url });
  const calls = [];
  const redirects = [];
  const errors = [];
  const byId = (id) => window.document.getElementById(id);
  const until = async (check) => {
    for (let i = 0; i < 30; i++) {
      if (errors.length) throw errors[0];
      if (check()) return;
      await tick();
    }
    throw Error("page did not reach expected state: " + byId("connectionAction").textContent);
  };
  const click = async (value) => {
    let button;
    await until(() => {
      button = [...document.querySelectorAll("#connectionAction button")]
        .find((node) => node.textContent === value && !node.disabled);
      return button;
    });
    button.click();
    await tick();
  };
  let count = 0;
  Object.assign(globalThis, {
    window, document: window.document,
    addEventListener: window.addEventListener.bind(window),
    Option: window.Option,
    location: { href: url, host: window.location.host, origin: issuer,
      replace(to) { redirects.push(to); }, reload() { redirects.push("reload"); } },
    Worker: class {
      postMessage() { this.onmessage({ data: "challenge" + ++count }); }
      terminate() {}
    },
    async fetch(path, options) {
      try {
        assert.equal(options.mode, "same-origin");
        assert.equal(options.redirect, "error");
        assert.equal(options.headers["x-hotel-identity"], "1");
        if (path === "/auth/v1/pow") return new Response("pow");
        const data = options.body ? JSON.parse(options.body) : {};
        calls.push({ path, data });
        if (path === "/auth/v1/hotel/registration") return Response.json(entry);
        if (path === "/auth/v1/hotel/account" && data.action === "view") return Response.json(profile);
        if (path === "/auth/v1/hotel/account" && data.action === "end") return Response.json({ result: "closed" });
        const out = await handle(path, data);
        assert(out, "unexpected action " + path + "/" + data.action);
        return Response.json(out);
      } catch (err) {
        errors.push(err);
        throw err;
      }
    },
  });
  try {
    await import("./identity/access.js?case=" + ++next);
    await tick();
    await run({ byId, click, until, calls, redirects });
    if (errors.length) throw errors[0];
  } finally {
    if (!byId("account").hidden) {
      byId("endAccount").click();
      await tick();
    }
    window.dispatchEvent(new window.Event("pagehide"));
    window.close();
  }
}

const regular = { result: "closed", visit: { client: "traveler" } };
await exercise(regular, (path, data) => {
  if (path.endsWith("/confirm")) {
    assert.equal(data.link, "https://login.example.test/test-mail");
    return { result: "reviewMail", id: "approval", address: "192.0.2.45", remaining: 60 };
  }
  assert.equal(path, "/auth/v1/hotel/revoke-mail");
  assert.deepEqual(data, { id: "approval", confirm: true });
  return { result: "revocationSubmitted" };
}, async ({ byId, click, until, calls }) => {
  byId("verify").click();
  byId("link").value = issuer + "/test-mail";
  byId("submit").click();
  await until(() => byId("connectionAction").textContent.includes("192.0.2.45"));
  assert.equal(calls.length, 2);
  assert.equal(byId("link").value, "");
  await click("确认撤销全部身份会话");
  assert.match(byId("status").textContent, /没有返回可核验的结果/);
});

const presetRadio = (key) => document.querySelector('input[name="loginPreset"][value="' + key + '"]');
for (const initial of ["personal", "temporary", "incognito", "script", "custom"]) {
  for (const changed of [false, true]) {
    await exercise(regular, (path, data) => {
      assert.equal(path, "/auth/v1/oidc/authorize");
      assert.equal(data.preset, initial);
      assert.deepEqual(data.cloudAllowed, changed ? ["cloudPrivacyRead"] : []);
      assert.equal(data.cloudPrivacy, changed ? true : undefined);
      return { result: "choices", options: [{ id: "one", kind: "email" }] };
    }, async ({ byId, until }) => {
      presetRadio(initial).click();
      const scope = byId("presetScope").textContent;
      byId("cloudPrivacy").click();
      assert(presetRadio("custom").checked);
      assert(byId("presetScope").textContent.includes(scope.split("已选高风险云端权限")[0]));
      if (initial !== "custom") assert.match(byId("presetScope").textContent, /沿用原预设/);
      if (!changed) {
        byId("cloudPrivacy").click();
        assert(presetRadio(initial).checked);
        assert.equal(byId("presetScope").textContent, scope);
      }
      byId("email").value = profile.email;
      byId("password").value = "synthetic";
      byId("submit").click();
      await until(() => !byId("choices").hidden);
    });
  }
}

const provider = "https://upstream.example.test/authorize";
for (const initial of ["personal", "custom", "incognito", "script"]) {
  await exercise(regular, (path, data) => {
    assert.equal(path, "/auth/v1/hotel/federation");
    if (!data.action) return { result: "providers", choices: [{ id: "entry", name: "<test>" }] };
    assert.equal(data.action, "begin");
    assert.equal(data.provider, "entry");
    assert.deepEqual(data.cloudAllowed, ["payment"]);
    assert.equal(data.preset, initial);
    assert.equal(data.password, undefined);
    if (!data.consent) return { result: "consent", id: "accept", scopes: [{ name: "openid" }] };
    assert.equal(data.consent, "accept");
    return { result: "depart", id: "fed", name: "<test>", target: provider };
  }, async ({ byId, click, redirects }) => {
    byId("password").value = "never sent";
    presetRadio(initial).click();
    document.querySelector('[data-perm="payment"]').click();
    assert(presetRadio("custom").checked);
    byId("useProvider").click();
    await click("<test>");
    assert.equal(byId("password").value, "");
    assert.equal(byId("connectionAction").querySelector("test"), null);
    await click("同意以上授权并继续");
    assert.deepEqual(redirects, []);
    await click("前往验证");
    assert.deepEqual(redirects, [provider]);
  });
}

const pending = {
  result: "federation", ready: true, id: "third", origin: "https://upstream.example.test",
  remaining: 90, client: "traveler", name: "Example", preset: "custom", cloudAllowed: ["payment"],
  visit: { client: "traveler", tool: { pair: "special-4141", name: "Sample" } },
};
for (const [preset, cloudAllowed, label] of [
  ["custom", ["payment"], "自定义预设"],
  ["script", ["payment"], "自定义预设"],
  ["script", [], "脚本预设"],
]) {
  await exercise({ ...pending, preset, cloudAllowed }, (path, data) => {
    assert.deepEqual(data, { action: "finish", id: "third" });
    return { result: "choices", options: [{ id: "one", kind: "email" }] };
  }, async ({ byId, click, calls }) => {
    assert.equal(calls.length, 1);
    assert.match(byId("connectionAction").textContent, /special-4141/);
    assert(byId("connectionAction").textContent.includes(label));
    await click("确认并继续");
    assert.equal(byId("regular").hidden, false);
    assert.match(byId("choices").textContent, /发送邮箱验证码/);
    byId("back").click();
    assert.equal(byId("cloudChoice").hidden, false);
    assert.match(byId("visitScope").textContent, /special-4141/);
    assert.equal(document.querySelector('[data-perm="payment"]').checked, false);
  });
}
await exercise({ ...pending, link: profile.email }, (path, data) => {
  assert.deepEqual(data, { action: "finish", id: "third" });
  return { result: "linked" };
}, async ({ byId, click, calls }) => {
  assert.match(byId("connectionAction").textContent, /person@example\.test/);
  assert.equal(calls.length, 1);
  await click("确认绑定");
  assert.equal(byId("overview").hidden, false);
  assert.match(byId("accountStatus").textContent, /已核对并绑定/);
});

for (const accept of [true, false]) {
  await exercise({ result: "account" }, (path, data) => {
    assert.equal(path, "/auth/v1/hotel/account");
    if (data.action === "reviewDevice") {
      assert.deepEqual(data, { action: "reviewDevice", code: "AX93", proof: "challenge1" });
      return { result: "reviewDevice", id: "approve", scopes: "openid email", remaining: 60 };
    }
    assert.deepEqual(data, { action: "decideDevice", id: "approve", accept, check: "challenge2", proof: "challenge3" });
    return { result: "deviceDecision", accepted: accept };
  }, async ({ byId, until, calls }) => {
    byId("openDevice").click();
    byId("deviceCode").value = "AX93";
    byId("reviewDevice").click();
    await until(() => !byId("deviceReview").hidden);
    assert.equal(byId("deviceScopes").textContent, "openid email");
    assert.equal(calls.filter((c) => c.data.action === "decideDevice").length, 0);
    byId(accept ? "acceptDevice" : "declineDevice").click();
    await until(() => !byId("overview").hidden);
    assert.equal(byId("deviceTarget").textContent, "");
    assert.match(byId("accountStatus").textContent, accept ? /已批准/ : /已拒绝/);
  });
}
console.log("Hotel identity UI: preset retention and cloud choices, callback binding, mail review, federated consent, MFA, linking and device decisions OK");
