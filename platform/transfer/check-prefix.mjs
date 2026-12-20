// Isolated OIDC test issuer. Never use test signing identities for deployment.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { syntheticPolicy, syntheticReceipt } from "../verify-legal.mjs";
import { testPort } from "./test-port.mjs";

const root = mkdtempSync(join(tmpdir(), "ddh-route-"));
const bins = resolve(process.argv[2]);
const instance = randomUUID();
const member = randomUUID();
const auth = "https://auth.example.test";
const issuer = `${auth}/auth/v1/`;
const path = "/daydream/hotel/";
const id = () => randomBytes(32).toString("base64url");
const products = ["traveler", "studio", "admin"];
const keys = Object.fromEntries(products.map((p) => [p, id()]));
const site = (p) => `https://${p}.example.test`;
const cb = (p) => `${site(p) + path}client/callback`;
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const header = { alg: "EdDSA", kid: "one", typ: "JWT" };
const encoded = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
let ticket;
const provider = createServer(async (req, res) => {
  res.setHeader("content-type", "application/json");
  const send = (value) => res.end(JSON.stringify(value));
  if (req.url === "/ready")
    return send({ id: instance, legal: syntheticPolicy, modes: ["external"], loginRevision: 0 });
  if (req.url === "/jwks")
    return send({
      keys: [{ ...publicKey.export({ format: "jwk" }), kid: "one", alg: "EdDSA", use: "sig" }],
    });
  if (req.url === "/v2") return send({ id: member, name: "test" });
  if (req.url !== "/token") {
    res.statusCode = 404;
    return send({});
  }
  let body = "";
  for await (const buf of req) body += buf;
  const q = new URLSearchParams(body);
  assert.equal(q.get("redirect_uri"), cb(ticket.product));
  assert.equal(q.get("client_id"), ticket.product);
  assert.equal(
    createHash("sha256").update(q.get("code_verifier")).digest("base64url"),
    ticket.challenge,
  );
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    aud: ticket.product,
    iss: issuer,
    sub: member,
    nonce: ticket.nonce,
    iat: now,
    exp: now + 300,
    auth_time: now,
  };
  const content = `${encoded(header)}.${encoded(claims)}`;
  send({
    id_token: `${content}.${sign(null, Buffer.from(content), privateKey).toString("base64url")}`,
  });
});
provider.listen(await testPort(), "127.0.0.1");
await once(provider, "listening");
const base = `http://127.0.0.1:${provider.address().port}`;
const processes = [];
async function start(name, env, ok = true) {
  const bind = `127.0.0.1:${await testPort()}`;
  const child = spawn(join(bins, name + (process.platform === "win32" ? ".exe" : "")), [], {
    cwd: root,
    windowsHide: true,
    stdio: ["ignore", "pipe", "ignore"],
    env: {
      SystemRoot: process.env.SystemRoot,
      PATH: process.env.PATH,
      TEMP: root,
      HOME: root,
      HOTEL_BIND: bind,
      ...env,
    },
  });
  processes.push(child);
  let listening = false;
  child.stdout.on("data", (part) => {
    listening ||= part.toString().includes("listening on");
  });
  for (let n = 0; n < 200 && !listening && child.exitCode === null; n++) await delay(25);
  assert.equal(listening, ok);
  if (!ok) assert.notEqual(child.exitCode, null);
  return `http://${bind}`;
}

try {
  const identity = { IDENTITY_ORIGIN: auth, IDENTITY_UPSTREAM: base };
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
      const cookie = login.headers.get("set-cookie").split(";")[0];
      const q = new URL((await login.json()).authorize).searchParams;
      assert.equal(q.get("redirect_uri"), cb(product));
      ticket = { product, nonce: q.get("nonce"), challenge: q.get("code_challenge") };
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
      const url = `${endpoint}/client/callback?state=${q.get("state")}${complete ? "&code=one" : ""}`;
      const reply = await fetch(url, { headers: { cookie }, redirect: "manual" });
      assert.equal(reply.status, 303);
      assert.equal(reply.headers.get("location"), path + (complete ? "" : "?cancelled"));
      assert.equal((await fetch(url, { headers: { cookie }, redirect: "manual" })).status, 401);
      if (complete)
        assert(
          /HttpOnly; SameSite=Strict; Path=\/; Max-Age=\d+; Secure/.test(
            reply.headers.get("set-cookie"),
          ),
        );
    }
    console.log(
      product,
      "disabled by default, exact identity origin, product callback, S256, redirect, cancel and replay OK",
    );
  }
} finally {
  for (const child of processes) if (child.exitCode === null) child.kill();
  provider.close();
}
