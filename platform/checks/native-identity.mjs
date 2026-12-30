// Synthetic OIDC and hotel peers. The product, gateway, hotel sign-in UI,
// scoped TLS relay and signed receipt are the actual compiled Rust services.
import assert from "node:assert/strict";
import { createHash, createHmac, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto";

const secret = () => randomBytes(32).toString("base64url");
const encode = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");

export function identityPeers(origin, instance) {
  const visit = randomBytes(32);
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const client = secret();
  const password = secret();
  const codes = new Map();
  const jars = new Map();
  const staged = new Map();
  const active = new Map();
  const users = { a: randomUUID(), b: randomUUID() };
  const mac = (message) => createHmac("sha256", visit).update(message).digest("base64url");
  const cloud = (lane) => (lane === "a" ? ["cloudPrivacyRead"] : []);

  function hotel(v) {
    assert.equal(v.instance, instance);
    assert.equal(v.product, "traveler");
    const lane = v.subject;
    assert(Object.hasOwn(users, lane));
    if (v.command === "endCloudLogin") {
      staged.delete(v.visit);
      active.delete(v.visit);
      return { closed: true };
    }
    if (v.interactive) {
      assert.equal(v.command, "me");
      assert.equal(v.confirmedLogin, false);
      assert.equal(v.privacySession, null);
      const [ver, stamp, preset, perms, tag] = v.visitReceipt.split(".");
      assert.equal(ver, "v2");
      assert.equal(preset, "temporary");
      const granted = Buffer.from(perms, "base64url").toString();
      assert.equal(granted, cloud(lane).join(","));
      assert.equal(tag, mac(["ddh", "visit/2", stamp, v.visit, "", preset, granted].join(".")));
      assert(!active.has(v.visit));
      staged.set(v.visit, lane);
    } else if (v.confirmedLogin) {
      assert.equal(v.command, "me");
      assert.equal(staged.get(v.visit), lane);
      staged.delete(v.visit);
      const approval = v.privacySession;
      assert.equal(approval.transport, "tunnel");
      assert.equal(approval.operation, v.visit);
      assert.equal(approval.origin, origin);
      assert.equal(approval.mode, "internal");
      assert.equal(approval.web, false);
      assert.equal(approval.proof, mac(JSON.stringify([
        "ddh-cloud-privacy-v1", "login",
        [instance, "traveler", v.visit, "internal", origin, false, approval.issued, "ddh-native"],
      ])));
      active.set(v.visit, lane);
    } else {
      assert.equal(active.get(v.visit), lane);
      if (v.command === "pushDevice") {
        assert.equal(v.data.op, "forget");
        return { closed: true };
      }
      if (v.command === "catalog") return { account: users[lane], result: "library-" + lane };
      assert.equal(v.command, "me");
    }
    return {
      id: users[lane],
      instance,
      product: "traveler",
      name: "Account " + lane,
      legalSequence: 1,
      visitActive: true,
      visitConfigured: true,
      loginChoices: {
        preset: "temporary", cloudPrivacy: lane === "a", cloudAllowed: cloud(lane),
      },
    };
  }

  async function respond(req, res) {
    assert.equal(req.headers["x-route"], undefined);
    assert.equal(req.headers["proxy-authorization"], undefined);
    assert(!req.headers.cookie?.includes("route="));
    const parts = [];
    for await (const chunk of req) parts.push(chunk);
    const body = Buffer.concat(parts).toString();
    res.setHeader("content-type", "application/json");
    if (req.url === "/v2") {
      assert.equal(req.headers["x-hotel-key"], client);
      return res.end(JSON.stringify(hotel(JSON.parse(body))));
    }
    if (req.url === "/jwks") {
      return res.end(JSON.stringify({
        keys: [{ kid: "native", alg: "RS256", use: "sig", ...publicKey.export({ format: "jwk" }) }],
      }));
    }
    if (req.url === "/token") {
      const form = new URLSearchParams(body);
      const context = codes.get(form.get("code"));
      assert(context);
      codes.delete(form.get("code"));
      assert.equal(form.get("client_id"), "ddh-native");
      assert.equal(form.get("redirect_uri"), context.redirect_uri);
      assert.equal(createHash("sha256").update(form.get("code_verifier")).digest("base64url"), context.code_challenge);
      const now = Math.floor(Date.now() / 1000);
      const jwt = encode({ kid: "native", alg: "RS256" }) + "." + encode({
        nonce: context.nonce, iat: now, auth_time: now, exp: now + 900,
        iss: origin + "/auth/v1/", aud: "ddh-native", sub: context.lane,
      });
      const signature = sign("RSA-SHA256", Buffer.from(jwt), privateKey);
      return res.end(JSON.stringify({ id_token: jwt + "." + signature.toString("base64url") }));
    }
    assert.equal(req.headers.host, new URL(origin).host);
    assert.equal(req.headers["x-identity-key"], undefined);
    if (req.url === "/auth/v1/oidc/session") {
      assert.equal(req.headers.cookie, undefined);
      const jar = "__Host-only=" + secret();
      const csrf = secret();
      jars.set(jar, csrf);
      res.writeHead(201, { "Set-Cookie": jar + "; Secure; HttpOnly; Path=/" });
      return res.end(JSON.stringify({ csrf_token: csrf, id: secret() }));
    }
    const csrf = jars.get(req.headers.cookie);
    assert(csrf);
    if (req.url.startsWith("/auth/v1/oidc/authorize?")) return res.end("{}");
    assert.equal(req.url, "/auth/v1/oidc/authorize");
    assert.equal(req.method, "POST");
    assert.equal(req.headers["x-csrf-token"], csrf);
    jars.delete(req.headers.cookie);
    const input = JSON.parse(body);
    assert.equal(input.password, password);
    const lane = input.email.split("@")[0];
    assert(Object.hasOwn(users, lane));
    assert.equal(input.email, lane + "@example.test");
    assert.equal(input.code_challenge_method, "S256");
    const code = secret();
    const callback = new URL(input.redirect_uri);
    callback.searchParams.set("code", code);
    callback.searchParams.set("state", input.state);
    codes.set(code, {
      lane, nonce: input.nonce, code_challenge: input.code_challenge, redirect_uri: input.redirect_uri,
    });
    return res.writeHead(202, { location: callback.href }).end();
  }
  return { client, visit: visit.toString("base64url"), users, active, staged, respond, password, cloud };
}
