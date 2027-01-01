// Shared by the HTTP admission checks and the browser invitation test.
// The OIDC issuer and cloud replies are local fixtures only.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { createServer } from "node:http";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { testPort } from "../transfer/test-port.mjs";
import { syntheticPolicy } from "../verify-legal.mjs";

export const id = () => randomBytes(32).toString("base64url");

export function testIssuer({
  auth,
  instance,
  member,
  products,
  cb,
  accounts = new Map([["fixture@example.test", member]]),
  legal = syntheticPolicy,
  business,
  observe = () => {},
  onError,
}) {
  const issuer = `${auth}/auth/v1/`;
  const encoded = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const header = { alg: "EdDSA", kid: "one", typ: "JWT" };
  const sessions = new Map();
  const codes = new Map();
  async function reply(req, res) {
    res.setHeader("content-type", "application/json");
    const send = (value) => res.end(JSON.stringify(value));
    observe(req.url.split("?")[0]);
    if (req.url === "/ready")
      return send({ id: instance, legal, modes: ["external", "internal"], loginRevision: 0 });
    if (req.url === "/jwks")
      return send({
        keys: [{ ...publicKey.export({ format: "jwk" }), kid: "one", alg: "EdDSA", use: "sig" }],
      });
    if (req.url === "/v2") {
      let raw = "";
      for await (const part of req) raw += part;
      const message = JSON.parse(raw);
      assert([...accounts.values()].includes(message.subject));
      assert.equal(message.instance, instance);
      if (business)
        return send(
          business(message, (status) => {
            res.statusCode = status;
          }),
        );
      if (message.command === "endCloudLogin") return send({ closed: true });
      return send({
        id: member,
        name: "test",
        product: message.product,
        instance,
        operation: message.command,
      });
    }
    if (req.url.startsWith("/auth/v1/")) {
      assert.equal(req.headers.host, new URL(auth).host);
      assert.equal(req.headers.origin, auth);
      assert.equal(req.headers["x-identity-key"], undefined);
      if (req.url === "/auth/v1/oidc/session") {
        assert.equal(req.method, "POST");
        const cookie = `private-issuer-session=${id()}`;
        const csrf = id();
        sessions.set(cookie, { csrf });
        res.writeHead(201, { "set-cookie": `${cookie}; Path=/; HttpOnly; Secure; SameSite=Lax` });
        return send({ csrf_token: csrf });
      }
      const session = sessions.get(req.headers.cookie);
      assert(session);
      if (req.url.startsWith("/auth/v1/oidc/authorize?")) {
        assert.equal(req.method, "GET");
        const params = new URL(req.url, auth).searchParams;
        const product = params.get("client_id");
        assert(products.includes(product));
        const redirect = params.get("redirect_uri");
        assert([cb(product), `${auth}/${product}/client/callback`].includes(redirect));
        assert.equal(params.get("code_challenge_method"), "S256");
        session.params = params;
        res.writeHead(200, { "content-type": "text/html" });
        return res.end("<main>private-issuer-document</main>");
      }
      if (req.url === "/auth/v1/users/register") {
        res.statusCode = 404;
        return send({});
      }
      assert.equal(req.method, "POST");
      assert.equal(req.headers["x-csrf-token"], session.csrf);
      if (req.url === "/auth/v1/pow") {
        session.challenge = `fixture-${id()}`;
        res.writeHead(200, { "content-type": "text/plain" });
        return res.end(session.challenge);
      }
      assert.equal(req.url, "/auth/v1/oidc/authorize");
      let raw = "";
      for await (const part of req) raw += part;
      const data = JSON.parse(raw);
      const params = session.params;
      const subject = accounts.get(data.email);
      assert(subject);
      assert.equal(data.password, "synthetic-test-only");
      assert(session.challenge);
      assert.equal(data.pow, session.challenge);
      for (const field of [
        "client_id",
        "state",
        "nonce",
        "redirect_uri",
        "code_challenge",
        "code_challenge_method",
      ])
        assert.equal(data[field], params.get(field));
      assert.deepEqual(data.scopes, ["openid"]);
      sessions.delete(req.headers.cookie);
      const code = id();
      codes.set(code, {
        subject,
        product: data.client_id,
        redirect: data.redirect_uri,
        nonce: data.nonce,
        challenge: data.code_challenge,
      });
      const target = new URL(data.redirect_uri);
      target.searchParams.set("state", data.state);
      target.searchParams.set("code", code);
      res.writeHead(202, { location: target.href });
      return res.end();
    }
    if (req.url !== "/token") {
      res.statusCode = 404;
      return send({});
    }
    let body = "";
    for await (const buf of req) body += buf;
    const q = new URLSearchParams(body);
    const ticket = codes.get(q.get("code"));
    assert(ticket);
    codes.delete(q.get("code"));
    assert.equal(q.get("redirect_uri"), ticket.redirect);
    assert.equal(q.get("client_id"), ticket.product);
    assert.equal(
      createHash("sha256").update(q.get("code_verifier")).digest("base64url"),
      ticket.challenge,
    );
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      aud: ticket.product,
      iss: issuer,
      sub: ticket.subject,
      nonce: ticket.nonce,
      iat: now,
      exp: now + 300,
      auth_time: now,
    };
    const content = `${encoded(header)}.${encoded(claims)}`;
    send({
      id_token: `${content}.${sign(null, Buffer.from(content), privateKey).toString("base64url")}`,
    });
  }
  const provider = createServer((req, res) => {
    const response = reply(req, res);
    if (onError) response.catch((error) => onError(res, error));
    return response;
  });
  return { provider, codes };
}

export function processesIn(root, bins) {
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
        TOKIO_WORKER_THREADS: "2",
        ...env,
      },
    });
    let failed;
    child.once("error", (error) => {
      failed = error;
    });
    processes.push(child);
    let listening = false;
    child.stdout.on("data", (part) => {
      listening ||= part.toString().includes("listening on");
    });
    for (let n = 0; n < 200 && !failed && !listening && child.exitCode === null; n++)
      await delay(25);
    if (failed) throw failed;
    assert.equal(listening, ok);
    if (!ok) assert.notEqual(child.exitCode, null);
    return `http://${bind}`;
  }
  return {
    start,
    async stop() {
      await Promise.all(
        processes.map(
          (child) =>
            new Promise((resolve) => {
              if (!child.pid || child.exitCode !== null || child.signalCode !== null)
                return resolve();
              child.once("exit", resolve);
              child.kill();
            }),
        ),
      );
    },
  };
}
