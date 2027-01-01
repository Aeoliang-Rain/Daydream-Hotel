import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";

// The disposable integration hotel and its identity gateway share this
// fixture key. The business RPC receives only the signed login session.
export function visitReceipt(key, operation, binding = "", permissions = "cloudPrivacyRead") {
  const issued = Date.now();
  const tag = createHmac("sha256", key)
    .update(`ddh.visit/2.${issued}.${operation}.${binding}.custom.${permissions}`)
    .digest("base64url");
  return ["v2", issued, ...(binding ? [binding] : []), "custom",
    Buffer.from(permissions).toString("base64url"), tag].join(".");
}

export async function personalSession({ rpc, hotel, instance, visitKey }, subject, product = "traveler") {
  const policy = await (await fetch(`${hotel}/ready`)).json();
  const legal = {
    issue: policy.legal.digest,
    accepted: policy.legal.agreementDigest,
    informed: policy.legal.privacyDigest,
  };
  const issued = Math.floor(Date.now() / 1000);
  const operation = randomBytes(32).toString("hex");
  const mode = "external";
  const origin = "https://identity.example.test";
  const client = "integration";
  const sign = (purpose, value) => createHmac("sha256", visitKey)
    .update(JSON.stringify(["ddh-cloud-privacy-v1", purpose, value]))
    .digest("base64url");
  const privacySession = {
    issued, expires: issued + 3600, mode, operation, origin, client, web: false,
    revision: policy.loginRevision,
    proof: sign("login", [instance, product, operation, mode, origin, false, issued, client, policy.loginRevision]),
  };
  const common = { privacySession, visit: operation, authenticated: issued };
  const me = await rpc("me", { legal }, product, 200, subject,
    undefined, undefined, true, undefined,
    { ...common, confirmedLogin: true, visitExpires: privacySession.expires,
      visitReceipt: visitReceipt(visitKey, operation, "", "") });
  const call = (cmd, data = {}, status = 200) => rpc(
    cmd, data, product, status, subject, undefined, undefined, false, undefined, common,
  );
  async function gateway(fields, status = 200) {
    // Match the key order of serde_json::Value when signing a gateway message.
    const body = Object.fromEntries(Object.entries({
      ...fields, issued: Math.floor(Date.now() / 1000),
    }).sort(([a], [b]) => a.localeCompare(b)));
    const response = await fetch(`${hotel}/private/cloud-approval`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-hotel-privacy-signature": sign("gateway", body) },
      body: JSON.stringify(body),
    });
    const raw = await response.text();
    assert.equal(response.status, status, `${fields.action} ${raw.slice(0, 280)}`);
    return raw ? JSON.parse(raw) : {};
  }
  async function decide(prompt, kind, request, op = "confirm_once") {
    const { id } = prompt;
    assert.equal(prompt.state, "pending");
    assert.equal((await call("checkManagePrompt", { prompt: id })).state, "pending");
    const shown = await gateway({ action: "manage_show", id });
    assert.equal(shown.operation, operation);
    assert.equal(shown.display.confirmation, kind);
    assert.equal(shown.display.request, request);
    assert.equal(shown.display.actor, me.id);
    const result = await gateway({ action: "manage_apply", operation, op, id, review: shown.review });
    assert.equal(result.saved, true);
    const polled = await call("checkManagePrompt", { prompt: id });
    if (op === "cancel") assert.equal(polled.state, "cancelled");
    else assert.deepEqual(polled.actionTaken, { confirmed: kind, request });
    return shown.display.detail;
  }
  async function device(nonce) {
    return decide(await call("openCloudManage", { kind: "device", nonce }), "device", nonce);
  }
  return { me, call, decide, device, gateway, operation };
}
