import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign,
  randomUUID as uuid,
} from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import pg from "../apps/api/node_modules/pg/esm/index.mjs";
const dbUrl = process.env.TEST_DATABASE_URL;
assert(/^postgres(?:ql)?:\/\/[^/]+@127\.0\.0\.1:\d+\/daydream_test$/.test(dbUrl));
const root = mkdtempSync(join(tmpdir(), "ddh-it-"));
const binaries = resolve(process.argv[2]);
const children = [];
const app = "http://127.0.0.1:48543";
const hotel = "http://127.0.0.1:48541";
const issuer = "http://127.0.0.1:48542";
const db = new pg.Client({ connectionString: dbUrl });
const instance = uuid();
const keys = Object.fromEntries(
  ["traveler", "admin", "studio"].map((k) => [k, randomBytes(32).toString("hex")]),
);
const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const enc = (x) => Buffer.from(JSON.stringify(x)).toString("base64url");
let auth;
const oidc = createServer(async (req, res) => {
  if (req.url === "/jwks")
    return res.end(
      JSON.stringify({
        keys: [{ kid: "test", alg: "RS256", use: "sig", ...publicKey.export({ format: "jwk" }) }],
      }),
    );
  if (req.url !== "/token") return res.writeHead(404).end();
  let b = "";
  for await (const chunk of req) b += chunk;
  const data = new URLSearchParams(b);
  assert.equal(data.get("code"), "synthetic");
  assert.equal(
    createHash("sha256").update(data.get("code_verifier")).digest("base64url"),
    auth.get("code_challenge"),
  );
  const now = Math.floor(Date.now() / 1000);
  const head = `${enc({ alg: "RS256", kid: "test" })}.${enc({
    iss: issuer,
    aud: "demo",
    sub: "alice",
    iat: now,
    exp: now + 300,
    nonce: auth.get("nonce"),
    auth_time: now,
  })}`;
  res.end(
    JSON.stringify({
      id_token: `${head}.${sign("RSA-SHA256", Buffer.from(head), privateKey).toString("base64url")}`,
    }),
  );
});
async function run(name, bind, env, health) {
  const child = spawn(join(binaries, name + (process.platform === "win32" ? ".exe" : "")), [], {
    cwd: root,
    env: { ...process.env, HOTEL_ID: instance, HOTEL_BIND: bind.slice(7), ...env },
    stdio: "inherit",
    windowsHide: true,
  });
  children.push(child);
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) throw Error(`${name} failed`);
    if (
      await fetch(bind + health)
        .then((r) => r.ok)
        .catch(() => false)
    )
      return;
    await delay(100);
  }
  throw Error("startup timed out");
}
async function rpc(
  command,
  data = {},
  product = "traveler",
  status = 200,
  subject = "alice",
  key = keys[product],
) {
  const r = await fetch(`${hotel}/v2`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-hotel-key": key },
    body: JSON.stringify({
      subject,
      authenticated: Math.floor(Date.now() / 1000),
      command,
      data,
      product,
      instance,
    }),
  });
  const value = await r.json();
  assert.equal(r.status, status, `${command} ${JSON.stringify(value)}`);
  return value;
}
try {
  await db.connect();
  const schema = `it_${randomBytes(8).toString("hex")}`;
  await db.query(`CREATE SCHEMA ${schema}`);
  await db.query(`SET search_path=${schema}`);
  const url = new URL(dbUrl);
  url.searchParams.set("options", `-csearch_path=${schema}`);
  await run(
    "hotel",
    hotel,
    {
      DATABASE_URL: url.href,
      KEY_ADMIN: keys.admin,
      KEY_STUDIO: keys.studio,
      KEY_TRAVELER: keys.traveler,
    },
    "/ready",
  );
  await db.query(
    "insert into traveler(subject,name,operator,creator) values ('alice','旅者',true,true),('bob','Bob',false,false)",
  );
  await rpc("me", {}, "admin", 403, "bob");
  await rpc("me", {}, "admin", 403, "alice", keys.traveler);
  await rpc("storage", {}, "traveler", 403);
  const { id: dream } = await rpc(
    "create",
    {
      slug: "book",
      summary: "阅读",
      category: "书籍",
      title: "书库",
      source: "https://github.com/example/book",
    },
    "studio",
  );
  const digest = "f".repeat(64);
  const revision = "a".repeat(40);
  const version = "1.0.0";
  await rpc("queue", { dream, revision }, "studio");
  await rpc("publish", { dream, digest, policy: "compatible" }, "studio", 409);
  await db.query(
    "insert into edition(dream_id,digest,version,revision,sdk,manifest) values($1,$2,$3,$4,4,'{}')",
    [dream, digest, version, revision],
  );
  await db.query("update build_job set status='verified',digest=$1", [digest]);
  await rpc("publish", { dream, digest, policy: "compatible" }, "studio");
  assert.equal((await rpc("catalog")).length, 1);
  await rpc("favorites", { ids: [dream], revision: 0 });
  await rpc("favorites", { ids: [], revision: 0 }, "traveler", 409);
  await rpc("review", { dream, score: 4, text: "好" });
  assert.equal((await rpc("reviews", { dream }))[0].score, 4);
  const data = {
    dream,
    version,
    sdk: 4,
    digest,
    epoch: 1,
    key: "book",
    value: "A",
    revision: 0,
    request: uuid(),
  };
  await rpc("write", data, "traveler", 403);
  for (const cap of ["open", "read", "write"]) await rpc("grant", { dream, cap });
  const r = await rpc("write", data);
  assert.deepEqual(await rpc("write", data), r);
  await rpc("write", { ...data, value: "X" }, "traveler", 409);
  const point = (await rpc("checkpoint", {}, "admin")).point;
  await rpc("write", { ...data, revision: r.result.revision, request: uuid(), value: "B" });
  const scope = { scope: "hotel", point, confirmScope: "hotel" };
  await rpc("inspect", scope, "studio", 403);
  const plan = await rpc("inspect", scope, "admin");
  assert.equal(plan.changes, 1);
  await rpc("restore", scope, "admin", 409);
  await rpc("restore", { ...scope, confirm: plan.plan }, "admin");
  await rpc("read", data, "traveler", 409);
  data.epoch = 2;
  const restored = (await rpc("read", data)).result;
  assert.equal(restored.value, "A");
  await rpc("delete", { ...data, revision: restored.revision, request: uuid() });
  assert.equal((await rpc("inspect", scope, "admin")).changes, 0);
  await db.query("update edition set revoked=true");
  await rpc("read", data, "traveler", 410);
  console.log(
    "PG: isolation, ACL, publication, optimistic writes, replay, rollback, deletion, revocation OK",
  );
  oidc.listen(48542, "127.0.0.1");
  await once(oidc, "listening");
  writeFileSync(join(root, "index.html"), '<html data-product="traveler"></html>');
  await run(
    "traveler",
    app,
    {
      ENABLE_WEB: "1",
      CLIENT_KEY: keys.traveler,
      WEB_ROOT: root,
      PUBLIC_ORIGIN: app,
      HOTEL_ENTRY: hotel,
      OIDC_CLIENT: "demo",
      OIDC_NATIVE_CLIENT: "desktop",
      OIDC_ISSUER: issuer,
      OIDC_AUTHORIZE: `${issuer}/auth`,
      OIDC_TOKEN: `${issuer}/token`,
      OIDC_JWKS: `${issuer}/jwks`,
    },
    "/client/info",
  );
  const post = (cmd, cookie = "", origin = app) =>
    fetch(`${app}/client/${cmd}`, {
      method: "POST",
      headers: { cookie, origin, "x-daydream": "4", "content-type": "application/json" },
      body: JSON.stringify({ command: "me", subject: "bob" }),
    });
  assert.equal((await post("login", "", "https://other.invalid")).status, 403);
  const native = async (port) =>
    fetch(`${app}/client/login`, {
      method: "POST",
      headers: { origin: app, "x-daydream": "4", "x-loopback-port": port },
    });
  assert.equal((await native("80")).status, 400);
  const options = new URL((await (await native("50001")).json()).authorize).searchParams;
  assert.equal(options.get("redirect_uri"), "http://127.0.0.1:50001/client/callback");
  assert.equal(options.get("client_id"), "desktop");
  const login = await post("login");
  auth = new URL((await login.json()).authorize).searchParams;
  const cookie = login.headers.getSetCookie()[0].split(";")[0];
  const cb = () =>
    fetch(`${app}/client/callback?state=${auth.get("state")}&code=synthetic`, {
      redirect: "manual",
      headers: { cookie },
    });
  const result = await cb();
  assert.equal(result.status, 303);
  assert.equal((await cb()).status, 401);
  const session = result.headers.getSetCookie()[0].split(";")[0];
  assert.equal((await (await post("rpc", session)).json()).name, "旅者");
  assert.equal((await post("logout", session)).status, 200);
  assert.equal((await post("rpc", session)).status, 401);
  console.log(
    "OIDC test issuer: S256, session, callback replay, cross-origin rejection and logout OK",
  );
} finally {
  for (const child of children.reverse())
    if (child.exitCode === null) {
      child.kill();
      await once(child, "exit");
    }
  oidc.close();
  await db.end();
}
