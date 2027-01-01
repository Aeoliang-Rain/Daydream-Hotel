// Isolated OIDC test issuer. Never use test signing identities for deployment.
import { admissionMatrix, throughHotel } from "../checks/web-admission-matrix.mjs";
import { confirmWeb } from "../checks/web-confirm.mjs";
import assert from "node:assert/strict";
import { id, processesIn, testIssuer } from "../checks/loopback-login.mjs";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { syntheticReceipt } from "../verify-legal.mjs";
import { testPort } from "./test-port.mjs";

const root = mkdtempSync(join(tmpdir(), "ddh-route-"));
const bins = resolve(process.argv[2]);
const instance = randomUUID();
const member = randomUUID();
const auth = "https://auth.example.test";
const issuer = `${auth}/auth/v1/`;
const path = "/daydream/hotel/";
const products = ["traveler", "studio", "admin"];
const keys = Object.fromEntries(products.map((p) => [p, id()]));
const site = (p) => `https://${p}.example.test`;
const cb = (p) => `${site(p) + path}client/callback`;
const { provider, codes } = testIssuer({ auth, instance, member, products, cb });
provider.listen(await testPort(), "127.0.0.1");
await once(provider, "listening");
const base = `http://127.0.0.1:${provider.address().port}`;
const { start, stop } = processesIn(root, bins);

try {
  const identity = {
    IDENTITY_ORIGIN: auth, IDENTITY_UPSTREAM: base, IDENTITY_UI: "hotel",
    HOTEL_VISIT_KEY: id(), PRIVACY_HOTEL_ENTRY: base,
  };
  for (const p of products) {
    identity[`IDENTITY_KEY_${p.toUpperCase()}`] = keys[p];
    identity[`IDENTITY_WEB_CALLBACK_${p.toUpperCase()}`] = cb(p);
  }
  const gate = await start("identity", identity);
  const noBindings = await start("identity", {
    IDENTITY_ORIGIN: auth,
    IDENTITY_UPSTREAM: base,
    IDENTITY_KEY_TRAVELER: keys.traveler,
  });
  const grant = async (product, query, redirect, gateway = gate) => {
    const q = new URLSearchParams(query);
    q.set("redirect_uri", redirect);
    const r = await fetch(`${gateway}/private/grant`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-identity-key": keys[product] },
      body: JSON.stringify({
        instance,
        web: true,
        policyRevision: 0,
        handle: id(),
        mode: "external",
        authorize: `${issuer}oidc/authorize?${q}`,
      }),
    });
    return r.status;
  };
  await start("identity", { ...identity, IDENTITY_WEB_CALLBACK_TRAVELER: cb("studio") }, false);
  for (const product of products) {
    const origin = site(product);
    const dir = join(root, product);
    mkdirSync(dir);
    writeFileSync(join(dir, "index.html"), `<html data-product="${product}"></html>`);
    const env = {
      WEB_ROOT: dir,
      PUBLIC_ORIGIN: origin,
      HOTEL_ID: instance,
      HOTEL_ENTRY: base,
      CLIENT_KEY: id(),
      OIDC_CLIENT: product,
      OIDC_ISSUER: issuer,
      OIDC_AUTHORIZE: `${issuer}oidc/authorize`,
      OIDC_JWKS: `${base}/jwks`,
      OIDC_TOKEN: `${base}/token`,
    };
    // Distinguish a missing gateway from a disabled web deployment.
    await start(product, { ...env, ENABLE_WEB: "1", PUBLIC_PATH: path }, false);
    env.IDENTITY_GATEWAY = gate;
    await start(product, { ...env, ENABLE_WEB: "1", PUBLIC_PATH: path }, false);
    env.IDENTITY_KEY = keys[product];
    await start(product, env, false);
    if (product === "traveler")
      for (const invalid of ["/second", "/a//", "//evil/", "/a/../b/", "/%2f/", "/a?x/"])
        await start(product, { ...env, ENABLE_WEB: "1", PUBLIC_PATH: invalid }, false);
    const endpoint = await start(product, { ...env, ENABLE_WEB: "1", PUBLIC_PATH: path });
    const info = await (await fetch(`${endpoint}/client/info`)).json();
    assert.equal(info.publicPath, path);
    assert.equal(info.publicOrigin, origin);
    assert.equal(info.approvalOrigin, auth);
    for (const complete of [false, true]) {
      const login = await fetch(`${endpoint}/client/login`, {
        body: JSON.stringify({ legal: syntheticReceipt }),
        method: "POST",
        headers: { origin, "x-daydream": "4" },
      });
      assert.equal(login.status, 200);
      const cookie = login.headers.getSetCookie().find((s) =>
        s.startsWith("__Host-ddh-" + product + "-pending=")).split(";")[0];
      const startUrl = new URL((await login.json()).authorize);
      assert.equal(startUrl.origin, auth);
      const { q, target } = await throughHotel({ gateway: gate, startUrl, product, complete });
      assert.equal(q.get("redirect_uri"), cb(product));
      assert.equal(target.origin + target.pathname, cb(product));
      assert.equal(await grant(product, q, cb(product)), 200);
      if (product === "traveler")
        assert.equal(await grant(product, q, `${origin}/client/callback`, noBindings), 403);
      for (const bad of [
        cb(products.find((x) => x !== product)),
        `${cb(product)}?malicious`,
        `${origin}/client/callback`,
        `${origin}/a/..${path}client/callback`,
      ]) {
        assert.equal(await grant(product, q, bad), bad.includes("?") ? 400 : 403);
      }
      const url = endpoint + "/client/callback" + target.search;
      const reply = await fetch(url, { headers: { cookie }, redirect: "manual" });
      assert.equal(reply.status, 303);
      if (complete) {
        await confirmWeb(endpoint, reply, { product, prefix: path, completed: (response) => {
          assert.equal(response.headers.location, path);
          assert(response.headers["set-cookie"].some((v) =>
            /HttpOnly; SameSite=Strict; Path=\/; Max-Age=\d+; Secure/.test(v)
          ));
        } });
      } else {
        assert.equal(reply.headers.get("location"), path + "?cancelled");
      }
      assert.equal((await fetch(url, { headers: { cookie }, redirect: "manual" })).status, 401);

    }
    console.log(
      product,
      "disabled by default, exact identity origin, product callback, S256, redirect, cancel and replay OK",
    );
  }
  await admissionMatrix({ products, base, auth, keys, start, root, id, instance, member, syntheticReceipt });
  assert.equal(codes.size, 0, "unredeemed authorization code");
} finally {
  await stop();
  provider.close();
}
