import { businessLayer, notebookRoutes } from "./checks/business.mjs";
import { personalSession } from "./checks/personal-confirmation.mjs";
import { strict as assert } from "node:assert";
import { createHash, sign, randomUUID as uuid } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  cloudFunctions,
  connectorAdministration,
  functionAdministration,
  functionApproval,
  listConnectors,
} from "./sdk/dist/functions.js";
import { verifyProgram } from "./sdk/dist/program.js";
import { fixtureSource } from "./checks/verify-source.mjs";

import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:https";
import { join } from "node:path";

export async function prepareConnectors(root, handlePush) {
  const tmp = mkdtempSync(join(root, "test-connector-"));
  const file = (name) => join(tmp, name);
  const credentials = Object.fromEntries(
    ["traveler", "instance", "creator"].map((n) => [n, randomBytes(32).toString("hex")]),
  );
  const attempts = [];
  const sends = [];
  const receipts = new Map();
  let server;
  function close() {
    if (server) {
      server.closeAllConnections();
      server.close();
    }
    rmSync(tmp, { recursive: true, force: true });
  }
  try {
    const openssl = (...args) =>
      execFileSync("openssl", args, { cwd: tmp, windowsHide: true, stdio: "ignore" });
    writeFileSync(file("openssl.cnf"), "[req]\ndistinguished_name=subject\n[subject]\n");
    const keygen = ["req", "-config", "openssl.cnf", "-nodes", "-newkey", "rsa:2048"];
    openssl(
      ...keygen,
      "-x509",
      "-days",
      "2",
      "-subj",
      "/CN=Daydream Test CA",
      "-keyout",
      "ca.key",
      "-out",
      "ca.crt",
      "-addext",
      "basicConstraints=critical,CA:TRUE",
      "-addext",
      "keyUsage=critical,keyCertSign,cRLSign",
    );
    openssl(
      ...keygen,
      "-new",
      "-keyout",
      "server.key",
      "-out",
      "server.req",
      "-subj",
      "/CN=connector.test",
    );
    writeFileSync(
      file("ext"),
      "subjectAltName=DNS:connector.test,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n",
    );
    openssl(
      "x509",
      "-req",
      "-in",
      "server.req",
      "-CA",
      "ca.crt",
      "-CAkey",
      "ca.key",
      "-set_serial",
      "2",
      "-days",
      "2",
      "-extfile",
      "ext",
      "-out",
      "server.crt",
    );
    server = createServer(
      { cert: readFileSync(file("server.crt")), key: readFileSync(file("server.key")) },
      async (req, res) => {
        if (handlePush && req.url.startsWith("/wake/")) return handlePush(req, res);
        const id = req.headers["idempotency-key"];
        if (req.url === "/deliver") {
          let text = "";
          for await (const chunk of req) text += chunk;
          const body = JSON.parse(text);
          sends.push({ id, method: req.method, body, authorization: req.headers.authorization });
          if (req.method !== "POST" || !id || id !== body.id || req.headers.authorization ||
              req.headers.cookie || Object.keys(body).sort().join(",") !== "id,input")
            return res.writeHead(400).end();
          if (body.input.test === "redirect")
            return res.writeHead(307, { Location: "/charges" }).end();
          return res.writeHead(200, { "content-type": "application/json" })
            .end(JSON.stringify({ id, accepted: true }));
        }
        const payer = Object.keys(credentials).find(
          (k) => req.headers.authorization === `Bearer ${credentials[k]}`,
        );
        attempts.push({ method: req.method, url: req.url, id, payer });
        if (!payer || req.url !== "/charges") return res.writeHead(403).end();
        if (req.method === "POST") {
          let text = "";
          for await (const b of req) text += b;
          const { input, ceiling } = JSON.parse(text);
          if (ceiling !== 10 || receipts.has(id)) return res.writeHead(409).end();
          if (input.test === "redirect") return res.writeHead(307, { Location: "/other" }).end();
          receipts.set(id, { id, state: "charged", cost: 10 });
          // Keep the HTTP response open past the transport timeout after booking the charge.
          if (input.test === "lost") return;
        }
        res
          .writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify(receipts.get(id) ?? { id, state: "pending", cost: 0 }));
      },
    );
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const endpoint = `https://connector.test:${server.address().port}/charges`;
    const delivery = new URL("/deliver", endpoint).href;
    const relayCa = readFileSync(file("ca.crt"), "utf8");
    const configure = (whitelist) =>
      writeFileSync(
        file("services.json"),
        JSON.stringify([
          { id: "test", endpoint, relayCa, address: "127.0.0.1", maxCost: 10, whitelist },
          { id: "deliver", endpoint: delivery, relayCa, address: "127.0.0.1",
            maxCost: 0, whitelist, outboundSend: true },
        ]),
      );
    configure(true);
    writeFileSync(file("master"), randomBytes(32), { mode: 0o600 });
    return {
      env: {
        FUNCTION_CONNECTORS_FILE: file("services.json"),
        FUNCTION_MASTER_FILE: file("master"),
      },
      testOrigin: `https://127.0.0.1:${server.address().port}`,
      certificate: file("ca.crt"),
      credentials,
      attempts,
      sends,
      delivery,
      receipts,
      configure,
      endpoint,
      close,
    };
  } catch (e) {
    close();
    throw e;
  }
}

// A tiny signed Wasm test guest with the same ddh_input/ddh_invoke ABI as
// the Rust example. It accepts the proposed operation without seeing keys.
function checkModule() {
  const value = Buffer.from('{"value":{"accepted":true}}');
  const head = Buffer.from(
    "0061736d01000000010a0260017f017f6000017e03030200010503010001072303066d656d6f72790200096464685f696e70757400000a6464685f696e766f6b6500010a0c0205004180010b040042",
    "hex",
  );
  return Buffer.concat([
    head,
    Buffer.from([value.length, 11, 11, value.length + 6, 1, 0, 65, 0, 11, value.length]),
    value,
  ]);
}

function canonical(v) {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === "object")
    return Object.fromEntries(
      Object.keys(v)
        .sort()
        .map((k) => [k, canonical(v[k])]),
    );
  return v;
}

function digest(pkg) {
  const meta = structuredClone(pkg);
  for (const layer of Object.values(meta.layers)) layer.body = undefined;
  return createHash("sha256")
    .update(JSON.stringify(canonical(meta)))
    .digest("hex");
}

async function verifyCharges({ rpc, db, admin, publish, fixture, base, pkg, loginArgs }) {
  const { attempts, receipts, endpoint, credentials } = fixture;
  const service = structuredClone(pkg);
  service.version = "0.2.0";
  const action = service.actions[0];
  const name = "service.charge";
  const wasm = checkModule();
  assert(WebAssembly.validate(wasm));
  service.layers.issuer.body = wasm.toString("base64url");
  service.layers.issuer.sha256 = createHash("sha256").update(wasm).digest("hex");
  service.layers.main.allow = [name];
  service.resources = [{ ...pkg.resources[0], id: "invoice", label: "账单备注", access: "owner" }];
  Object.assign(action, {
    name,
    permission: name,
    sideEffect: "payment",
    risk: "high",
    input: { test: "string" },
    output: { accepted: "boolean" },
    cloud: {
      operation: "connector",
      service: "test",
      target: endpoint,
      method: "POST",
      purpose: "确认单次服务调用",
      categories: ["业务编号"],
      payers: ["creator", "traveler", "instance"],
      estimated: 100,
      ceiling: 10,
    },
  });
  service.layers.main.requires = { bridge: 1 };
  service.layers.bridge = businessLayer(service, [
    ...notebookRoutes("invoice"),
    { intent: "bill.pay", operation: name, input: { test: { $: "test" } }, display: "all" },
  ], { issuer: 1 });
  const ctx = await publish(service, "4f".repeat(32), base);
  const dream = ctx.dream;
  const target = { dream, digest: ctx.digest, name, actionVersion: 1 };
  const actor = { ...ctx, ...target, source: "main" };
  const settings = await admin.settings();
  let policy = await admin.save({ ...settings, enabled: true });
  const mode = async (network) => {
    policy = await admin.save({ ...policy, network });
  };
  const select = (payer, test = "ordinary") => ({ request: uuid(), input: { test }, payer });
  const logins = {
    alice: await personalSession(loginArgs, "alice"),
    bob: await personalSession(loginArgs, "bob"),
  };
  const proposal = (selection, subject = "alice") =>
    cloudFunctions(logins[subject].call, ctx).requestCharge(name, 1, selection);
  const allow = async (selection, subject = "alice") => {
    const prompt = await proposal(selection, subject);
    const shown = await logins[subject].decide(prompt, "payment", selection.request);
    assert.equal(shown.action, name);
    assert.equal(shown.package, ctx.digest);
    assert.equal(shown.payer, selection.payer);
    assert.deepEqual(shown.input, selection.input);
  };
  const invoke = (s, status = 200, subject = "alice") =>
    logins[subject].call("callFunction", { ...actor, ...s }, status);
  const transport = (product) => (name, data) => rpc(name, data, product);
  const caller = cloudFunctions(logins.alice.call, ctx);
  const lookup = async (product, subject = "alice") =>
    listConnectors((name, data) => rpc(name, data, product, 200, subject), dream);
  for (const product of ["admin", "studio", "traveler"]) {
    const visible = await lookup(product);
    assert.equal(visible.length, 1);
    assert.equal(visible[0].digest, ctx.digest);
    assert.equal(visible[0].active, true);
    assert.equal(visible[0].declared.ceiling, 10);
    assert.deepEqual(visible[0].uses, service.actions[0].cloud.payers);
    assert(!("operation" in visible[0].declared));
    const page = await rpc("listConnectors", { dream, pageSize: 1 }, product);
    assert.deepEqual(page.items, visible);
    assert.equal(page.after, undefined);
  }
  await rpc("listConnectors", { dream }, "studio", 403, "bob");
  const creator = connectorAdministration(transport("studio"), target);
  const hotel = connectorAdministration(transport("admin"), target);
  const traveler = connectorAdministration(rpc, target);
  assert.equal((await caller.access(name, 1)).confirmEach, true);
  assert.equal((await invoke(select("creator"), 403)).error, "EGRESS_DENIED");
  await mode("approval");
  const application = await creator.apply(0);
  await rpc(
    "reviewConnector",
    { ...target, decision: "approved", revision: application.revision, limit: 60 },
    "studio",
    403,
  );
  assert.equal((await invoke(select("creator"), 403)).error, "EGRESS_DENIED");
  const review = await hotel.decide(application.revision, "approved", 60);
  assert.equal((await creator.status()).limit, 60);
  assert.equal((await invoke(select("instance"), 403)).error, "SERVICE_KEY_REQUIRED");
  await rpc(
    "setServiceKey",
    { ...target, payer: "creator", credential: credentials.creator, budget: 100 },
    "traveler",
    403,
  );
  const first = await creator.grant("creator", 10, credentials.creator);
  const member = await traveler.grant("traveler", 30, credentials.traveler);
  const shared = await hotel.grant("instance", 30, credentials.instance);
  // Pause an isolated PostgreSQL fixture after reservation, then queue the
  // real administrator revocation before the first dispatch can acquire its
  // shared lock. This also verifies that timeout reconciliation is distinct.
  const held = select("instance");
  await allow(held, "bob");
  const policyBefore = await rpc("sdkPolicy", {}, "admin");
  const gate = async (key) => {
    const until = Date.now() + 10000;
    while (Date.now() < until) {
      if (
        (
          await db.query(
            "SELECT 1 FROM pg_locks WHERE locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND objid=$1 AND NOT granted",
            [key],
          )
        ).rowCount
      )
        return;
      await new Promise((resolve) => setTimeout(resolve, 15));
    }
    throw Error("MISSING_POLICY_INTERLEAVE");
  };
  await db.query(`CREATE FUNCTION qa_reservation_pause() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN PERFORM pg_advisory_xact_lock(208095);RETURN NEW; END;$$;
    CREATE TRIGGER qa_reservation_pause AFTER INSERT ON connector_charge FOR EACH ROW EXECUTE FUNCTION qa_reservation_pause();`);
  await db.query("SELECT pg_advisory_lock(208095)");
  const pendingRequest = invoke(held, [200, 403, 409], "bob").catch((error) => ({
    error: error.message,
  }));
  let change;
  try {
    await gate(208095);
    change = rpc(
      "setSdkPolicy",
      { revision: policyBefore.revision, cap: "cloudCompute", mode: "disabled", rules: [] },
      "admin",
    );
    await gate(208002);
  } finally {
    await db.query("SELECT pg_advisory_unlock(208095)");
    await db.query(
      "DROP TRIGGER qa_reservation_pause ON connector_charge;DROP FUNCTION qa_reservation_pause()",
    );
  }
  const edited = await change;
  assert.equal((await pendingRequest).error, "POLICY_CHANGED");
  assert.equal(attempts.length, 0);
  const returned = await hotel.charges("instance");
  assert.equal(returned.accounts[0].held, 0);
  assert.equal(returned.accounts[0].spent, 0);
  assert.equal(returned.charges[0].state, "declined");
  await rpc(
    "setSdkPolicy",
    { revision: edited.revision, cap: "cloudCompute", mode: "open", rules: [] },
    "admin",
  );
  console.log("Connector policy: revoked after reserve, no HTTP dispatch, held funds released OK");
  const outboundLimit = async (runtime) => {
    const { revision } = await rpc("sdkPolicy", {}, "admin");
    await rpc("setQuota", { revision, scope: "instance", target: null, runtime }, "admin");
  };
  const limits = async () => (await rpc("check", { ...ctx, limits: true })).result;
  try {
    await outboundLimit({ connectorCostPerDay: 0 });
    assert.equal((await limits()).remainingConnectorCost, 0);
    const freeOnly = select("creator");
    await allow(freeOnly);
    assert.equal((await invoke(freeOnly, 429)).error, "CONNECTOR_DAILY_LIMIT");
    assert.equal((await creator.charges("creator")).accounts[0].held, 0);
    await outboundLimit({ connectorCallsPerMinute: 0 });
    assert.equal((await limits()).remainingConnectorCalls, 0);
    const paused = select("creator");
    await allow(paused);
    assert.equal((await invoke(paused, 429)).error, "CONNECTOR_RATE_LIMIT");
    assert.equal((await creator.charges("creator")).accounts[0].held, 0);
    const replay = await invoke(paused);
    assert.equal(replay.replay, true);
    assert.equal(replay.billing.state, "declined");
    assert.equal(attempts.length, 0);
  } finally {
    await outboundLimit(null);
  }
  const once = select("creator");
  assert.equal((await invoke(once, 403)).error, "PAYMENT_CONFIRMATION_REQUIRED");
  await logins.alice.call("allowFunction", { ...actor, ...once, allow: true }, 403);
  const cancelled = await proposal(once);
  await invoke(once, 403);
  await logins.alice.decide(cancelled, "payment", once.request, "cancel");
  await invoke(once, 403);
  await allow(once);
  const alternate = await personalSession(loginArgs, "alice");
  await alternate.call("callFunction", { ...actor, ...once }, 403);
  await invoke({ ...once, input: { test: "changed" } }, 403);
  await invoke({ ...once, target: "https://example.test/" }, 400);
  await invoke({ ...once, payer: "instance" }, 403);
  assert.equal(attempts.length, 0);
  const reply = await caller.charge(name, 1, once);
  assert.equal(reply.billing.payer, "creator");
  assert.equal(reply.billing.cost, 10);
  assert.equal((await invoke(once)).replay, true);
  assert.equal(attempts.length, 1);
  assert.equal(attempts[0].payer, "creator");
  assert.equal((await creator.charges("creator")).accounts[0].spent, 10);
  const paymentPoint = (await rpc("checkpoint", {}, "admin")).point;
  await rpc("records", {
    ...ctx,
    resource: "invoice",
    operation: {
      kind: "commit",
      request: uuid(),
      actions: [{ kind: "kvSet", key: "note", value: "paid" }],
    },
  });
  await creator.revoke("creator", first.key);
  await invoke(once, 403);
  await invoke(select("creator"), 403);
  assert.equal(attempts.length, 1);
  await mode("whitelist");
  fixture.configure(false);
  assert.equal((await invoke(select("traveler"), 403)).error, "EGRESS_DENIED");
  assert.equal(attempts.length, 1);
  fixture.configure(true);
  const personal = select("traveler");
  await allow(personal);
  await invoke(personal, 403, "bob");
  await invoke(personal);
  assert.equal((await traveler.charges("traveler")).accounts[0].spent, 10);
  assert.equal(attempts.at(-1).payer, "traveler");
  await traveler.revoke("traveler", member.key);
  await invoke(personal, 403);
  assert.equal(attempts.length, 2);
  await mode("declared");
  const lost = select("instance", "lost");
  await allow(lost);
  assert.equal((await invoke(lost, 503)).error, "CHARGE_PENDING");
  assert.equal((await hotel.charges("instance")).accounts[0].held, 10);
  // The unresolved POST occupies the same UTC-day cap as settled charges,
  // including other payers. GET reconciliation needs no fresh reservation.
  const dailyUsage = async () => (await db.query(
    "SELECT coalesce(sum(CASE WHEN state='pending' THEN ceiling ELSE cost END),0)::int AS n FROM connector_charge WHERE created>=date_trunc('day',clock_timestamp(),'UTC')",
  )).rows[0].n;
  await outboundLimit({ connectorCostPerDay: await dailyUsage() });
  assert.equal((await limits()).remainingConnectorCost, 0);
  const blocked = select("instance");
  await allow(blocked);
  assert.equal((await invoke(blocked, 429)).error, "CONNECTOR_DAILY_LIMIT");
  assert.equal((await hotel.charges("instance")).accounts[0].held, 10);
  const resolved = await invoke(lost);
  await outboundLimit(null);
  assert.equal(resolved.billing.state, "charged");
  assert.equal(resolved.replay, true);
  assert.deepEqual(
    attempts.slice(-2).map((r) => r.method),
    ["POST", "GET"],
  );
  assert.equal(attempts.at(-1).payer, "instance");
  assert.equal((await hotel.charges("instance")).accounts[0].held, 0);
  assert.equal((await hotel.charges("instance")).accounts[0].spent, 10);
  await hotel.revoke("instance", shared.key);
  const budget = await hotel.grant("instance", 30, credentials.instance);
  const batch = Array.from({ length: 10 }, () => select("instance"));
  const subject = (i) => (i % 2 ? "bob" : "alice");
  for (const [i, op] of batch.entries())
    await allow(op, subject(i));
  const responses = await Promise.all(batch.map((op, i) => invoke(op, [200, 409], subject(i))));
  assert.equal(responses.filter((r) => r.billing?.state === "charged").length, 3);
  assert.equal(responses.filter((r) => r.error === "BUDGET_EXCEEDED").length, 7);
  assert.equal(receipts.size, 6);
  const ledger = await hotel.charges("instance");
  assert.equal(ledger.accounts[0].spent, 30);
  assert.equal(ledger.accounts[0].held, 0);
  assert.equal(ledger.accounts[0].id, budget.key);
  await rpc("connectorCharges", { ...target, payer: "instance" }, "traveler", 403);
  // Two people choose different funded keys. The shared ceiling allows
  // exactly one new POST across the two otherwise independent accounts.
  await hotel.revoke("instance", budget.key);
  await hotel.grant("instance", 20, credentials.instance);
  const independent = await creator.grant("creator", 20, credentials.creator);
  const choices = [select("creator"), select("instance")];
  const prior = attempts.length;
  const usage = await dailyUsage();
  await outboundLimit({ connectorCostPerDay: usage + 10 });
  try {
    for (const [i, op] of choices.entries()) await allow(op, subject(i));
    const race = await Promise.all(choices.map((op, i) => invoke(op, [200, 429], subject(i))));
    const winner = race.findIndex((r) => r.billing?.state === "charged");
    assert.notEqual(winner, -1);
    assert.equal(race[1 - winner].error, "CONNECTOR_DAILY_LIMIT");
    assert.equal(race[winner].billing.payer, choices[winner].payer);
    assert.equal((await invoke(choices[winner], 200, subject(winner))).replay, true);
    assert.equal(attempts.length, prior + 1);
    assert.equal(attempts.at(-1).payer, choices[winner].payer);
    assert.equal(await dailyUsage(), usage + 10);
    assert.equal((await limits()).remainingConnectorCost, 0);
  } finally {
    await outboundLimit(null);
    await creator.revoke("creator", independent.key);
  }
  await mode("approval");
  const pending = select("instance");
  await allow(pending);
  await hotel.decide(review.revision, "revoked");
  await invoke(pending, 403);
  await invoke(select("instance"), 403);
  const before = attempts.length;
  await mode("whitelist");
  const relay = await creator.grant("creator", 10, credentials.creator);
  const redirect = select("creator", "redirect");
  await allow(redirect);
  assert.equal((await invoke(redirect, 503)).error, "CHARGE_PENDING");
  assert.equal(attempts.length, before + 1);
  assert(attempts.every((v) => v.url === "/charges"));
  const swapped = structuredClone(service);
  swapped.version = "0.3.0";
  swapped.actions[0].cloud.target = endpoint.replace("connector.test", "unapproved.test");
  const changed = await publish(swapped, "50".repeat(32), ctx.digest);
  assert.deepEqual(
    (await lookup("traveler")).map((x) => [x.digest, x.active]),
    [
      [changed.digest, true],
      [ctx.digest, false],
    ],
  );
  assert.deepEqual(
    (await lookup("traveler", "bob")).map((x) => x.digest),
    [changed.digest],
  );
  assert.equal((await lookup("studio")).length, 2);
  assert.equal((await lookup("admin")).length, 2);
  // A second normal publication exercises an actual page boundary. Do not
  // split a dream's historical billing entries from its active declaration.
  const source = fixtureSource(db, "service-index");
  const other = await rpc("create", {
    slug: "service-index", title: "目录分页验证", summary: "另一份服务", category: "生活", source,
  }, "studio");
  await publish(service, "51".repeat(32), undefined, { dream: other.id, source });
  for (const product of ["traveler", "studio", "admin"]) {
    const original = await listConnectors(transport(product));
    assert.deepEqual(await rpc("listConnectors", {}, product), { items: original });
    const page1 = await rpc("listConnectors", { pageSize: 1 }, product);
    assert.equal(page1.after, page1.items[0].dream);
    const page2 = await rpc("listConnectors", { pageSize: 1, after: page1.after }, product);
    assert.equal(page2.after, undefined);
    assert.equal(new Set(page1.items.map((item) => item.dream)).size, 1);
    assert.equal(new Set(page2.items.map((item) => item.dream)).size, 1);
    assert.notEqual(page1.items[0].dream, page2.items[0].dream);
    const paged = [...page1.items, ...page2.items];
    assert.deepEqual(paged, original);
  }
  await rpc("listConnectors", { pageSize: 0 }, "traveler", 400);
  console.log("PASS connector directory pagination, historical scopes and configuration refresh");
  await rpc(
    "allowFunction",
    { ...actor, ...changed, ...select("instance"), allow: true },
    "traveler",
    403,
  );
  await creator.revoke("creator", relay.key);
  assert.equal(attempts.length, before + 1);
  const scan = JSON.stringify([
    ledger,
    reply,
    resolved,
    await creator.status(),
    await traveler.charges("traveler"),
    (await db.query("SELECT detail FROM event_log WHERE detail->>'dream'=$1", [dream])).rows,
    (await db.query("SELECT encode(sealed,'escape') FROM connector_key WHERE dream=$1", [dream]))
      .rows,
  ]);
  for (const value of Object.values(credentials)) assert(!scan.includes(value));
  // Dream data may roll back. External effects, held budgets and revoked
  // authorities are not dream data and must never rewind with it.
  const restore = { dream, point: paymentPoint, scope: "dream", confirmScope: "dream" };
  const accounts = async () =>
    (
      await db.query(
        "SELECT id,payer,budget,held,spent,sealed IS NULL AS revoked FROM connector_key WHERE dream=$1 ORDER BY id",
        [dream],
      )
    ).rows;
  const states = async () =>
    (
      await db.query(
        "SELECT id, state,cost,request FROM connector_charge WHERE dream=$1 ORDER BY id",
        [dream],
      )
    ).rows;
  const beforeAccount = await accounts();
  const beforeStates = await states();
  assert(beforeAccount.find((row) => row.id === first.key).revoked);
  assert(beforeStates.some((row) => row.state === "pending"));
  assert.equal((await creator.status()).decision, "revoked");
  const plan = await rpc("inspect", restore, "admin");
  assert.equal(plan.changes, 1);
  await rpc("restore", { ...restore, confirm: plan.plan }, "admin");
  await invoke(once, [403, 409]);
  await invoke(redirect, [403, 409]);
  assert.equal((await creator.status()).decision, "revoked");
  assert.deepEqual(await accounts(), beforeAccount);
  assert.deepEqual(await states(), beforeStates);
  assert.equal(attempts.length, before + 1);
  console.log(
    "Connector restore: no dispatch or reconciliation replay, charged and pending bills unchanged, held budgets and revoked keys/approval preserved",
  );
  await admin.save({ ...settings, revision: policy.revision });
  console.log(
    "Connectors: four egress modes, pinned TLS, no redirects, one-shot consent, three independent key owners, two travelers sharing 3 of 10 reservations, timeout followed by GET, upgraded target rejected, credential scan",
  );
}

export async function verifyFunctions(loginArgs) {
  const { rpc, db, builder, instance, connectors } = loginArgs;
  const admin = functionAdministration((name, data = {}) => rpc(name, data, "admin"));
  const settings = await admin.settings();
  assert.equal(settings.enabled, false);
  assert.equal(settings.network, "off");
  await rpc("setFunctionPolicy", { ...settings, enabled: true }, "studio", 403);
  const source = fixtureSource(db, "cloud-points");
  const { id: dream } = await rpc(
    "create",
    {
      slug: "cloud-points",
      title: "晨光积分",
      summary: "每天领取一份积分",
      category: "生活",
      source,
    },
    "studio",
  );
  const pkg = JSON.parse(
    readFileSync(new URL("./fixtures/programs/points/dream.json", import.meta.url), "utf8"),
  );
  assert.equal(pkg.layers.issuer.kind, "wasm");
  const primary = { dream, source };
  async function publish(pkg, revision, base, { dream, source } = primary) {
    const h = digest(pkg);
    const signature = sign(
      null,
      Buffer.from(["ddh-program-v1", instance, dream, revision, source, h].join("\n")),
      builder.privateKey,
    );
    await rpc("queue", { dream, revision }, "studio");
    await db.query(
      "insert into edition(dream_id,digest,version,revision,sdk,manifest,signature) values($1,$2,$3,$4,5,$5,$6)",
      [dream, h, pkg.version, revision, pkg, signature],
    );
    await db.query(
      "update build_job set status='verified',digest=$1 where dream_id=$2 and revision=$3",
      [h, dream, revision],
    );
    const draft = (await rpc("jobs", { dream }, "studio")).find((job) => job.digest === h);
    assert.equal(draft.version, pkg.version);
    assert.equal(draft.protocolVersion, 5);
    assert.equal(draft.manifestVersion, 1);
    assert.equal(draft.sdkVersion, pkg.sdkVersion);
    assert.equal(draft.published, false);
    assert(!("source_guard" in draft));
    const details = await rpc("releaseDetails", { dream, digest: h }, "studio");
    assert.equal(details.revision, revision);
    assert.equal(details.digest, h);
    for (const [name, layer] of Object.entries(details.manifest.layers)) {
      assert.equal(layer.sha256, pkg.layers[name].sha256);
      assert(!("body" in layer));
    }
    if (base) {
      const denied = await rpc(
        "open",
        {
          dream,
          digest: h,
          version: pkg.version,
          sdk: 5,
          protocolVersion: 5,
          manifestVersion: 1,
          hostSdkVersion: pkg.sdkVersion,
        },
        "traveler",
        410,
      );
      assert.equal(denied.error, "VERSION_REVOKED");
    }
    await rpc("publish", { dream, digest: h, policy: "compatible", base }, "studio");
    const ctx = {
      dream,
      digest: h,
      version: pkg.version,
      sdk: 5,
      protocolVersion: 5,
      manifestVersion: 1,
      hostSdkVersion: "0.5.1",
    };
    let listing;
    for (let offset = 0; !listing; offset += 24) {
      const list = await rpc("catalog", { limit: 24, offset, protocol: 5 });
      listing = list.find((v) => v.id === dream);
      if (list.length < 24) break;
    }
    assert.ok(listing);
    const managed = pkg.resources.some((r) => r.access === "owner");
    assert.equal(listing.manifest.managedRecords, managed);
    assert(!JSON.stringify(listing).includes(pkg.layers.issuer.body));
    for (const actor of ["alice", "bob"]) {
      await rpc(
        "allowProgram",
        { dream, digest: h, allow: managed ? ["localCompute", "read", "write"] : ["localCompute"] },
        "traveler",
        200,
        actor,
      );
      const reply = await rpc("open", ctx, "traveler", 200, actor);
      assert(!("body" in reply.result.layers.issuer));
      await verifyProgram(reply.result, h);
      ctx.epoch = reply.epoch;
    }
    return ctx;
  }
  const ctx = await publish(pkg, "4d".repeat(32));
  const name = "points.claim";
  const target = { ...ctx, name, source: "main", actionVersion: 1 };
  const operate = (extra = {}, status = 200, actor = "alice") =>
    rpc(
      "callFunction",
      { ...target, request: uuid(), input: {}, ...extra },
      "traveler",
      status,
      actor,
    );
  const access = cloudFunctions(rpc, ctx);
  const consent = functionApproval(rpc, ctx, "main");
  const caps = () => rpc("capabilities", { dream });
  assert(!(await caps()).available.includes("cloudCompute"));
  assert.equal((await access.access(name, 1)).enabled, false);
  assert.equal((await operate({}, 403)).error, "FUNCTION_DISABLED");
  await rpc("allowFunction", { ...target, allow: true }, "traveler", 403);
  let enabled = await admin.save({ ...settings, enabled: true });
  assert.equal(enabled.network, "off");
  await rpc("setFunctionPolicy", settings, "admin", 409);
  assert.equal((await access.access(name, 1)).allowed, false);
  assert.equal((await operate({}, 403)).error, "FUNCTION_CONSENT_REQUIRED");
  await consent(name, 1, true);
  assert.equal((await access.access(name, 1)).allowed, true);
  assert((await caps()).available.includes("cloudCompute"));
  assert.deepEqual((await caps()).functions, [
    { package: ctx.digest, source: "main", name, version: 1 },
  ]);
  assert.equal((await operate({}, 403, "bob")).error, "FUNCTION_CONSENT_REQUIRED");
  for (const extra of [
    { actor: uuid() },
    { operation: "daily" },
    { amount: 100 },
    { input: { amount: 100 } },
    { day: "2000-01-01" },
    { member: uuid() },
    { input: { balance: 100 } },
    { url: "https://example.com/" },
  ]) {
    await operate(extra, 400);
  }
  for (const extra of [
    { source: "issuer" },
    { name: "points.mint" },
    { actionVersion: 2 },
    { source: "missing" },
  ])
    await operate(extra, 403);
  await operate({ epoch: ctx.epoch + 1 }, 409);
  await operate({ dream: uuid() }, 403);
  // A second installation of the very same package must not inherit
  // either the function approval or a daily balance from the first.
  const { signedExample } = await import("./verify-sessions.mjs");
  const second = await signedExample(
    { rpc, db, builder, instance },
    "points",
    "另一份积分",
    "independent-points",
  );
  assert.notEqual(second.dream, dream);
  assert.equal(second.digest, ctx.digest);
  await rpc("allowProgram", { dream: second.dream, digest: second.digest, allow: ["localCompute"] });
  second.epoch = (await rpc("open", second)).epoch;
  assert.equal((await operate(second, 403)).error, "FUNCTION_CONSENT_REQUIRED");
  for (const extra of [
    { resource: "personal" },
    { input: { resource: "personal", operation: { kind: "kvGet", key: "first" } } },
    { input: { dream: second.dream, resource: "ledger" } },
  ]) {
    const rejection = await operate(extra, 400);
    assert.equal(rejection.error, "INVALID_FUNCTION");
    assert.equal(rejection.value, undefined);
  }
  const elsewhere = await db.query(
    "SELECT 1 FROM function_award WHERE dream=$1 UNION ALL SELECT 1 FROM function_receipt WHERE dream=$1",
    [second.dream],
  );
  assert.equal(elsewhere.rowCount, 0);
  await rpc("withdraw", { dream: second.dream, base: second.digest }, "studio");
  console.log(
    "Function scope: same signed package, separate approvals, private database and cross-dream resource overrides rejected",
  );
  await rpc(
    "write",
    { ...ctx, key: "@record/function/balance", request: uuid(), revision: 0, value: 100 },
    "traveler",
    403,
  );
  await rpc(
    "records",
    {
      ...ctx,
      resource: "ledger",
      operation: {
        kind: "commit",
        request: uuid(),
        actions: [{ kind: "kvSet", key: "balance", value: 100 }],
      },
    },
    "traveler",
    403,
  );
  const quota = { scope: "dream", target: dream, item: 65536, bytes: 0, dream };
  const revision = (await rpc("sdkPolicy", {}, "admin")).revision;
  const limit = await rpc("setQuota", { ...quota, revision }, "admin");
  const request = uuid();
  assert.equal((await operate({ request }, 409)).error, "QUOTA_EXCEEDED");
  const counts = async () =>
    (
      await db.query(
        "select (select count(*)::int from function_award where dream=$1) awards,(select count(*)::int from journal where dream_id=$1) entries,(select count(*)::int from function_receipt where dream=$1) receipts",
        [dream],
      )
    ).rows[0];
  assert.deepEqual(await counts(), { awards: 0, entries: 0, receipts: 0 });
  await rpc("setQuota", { ...quota, inherit: true, revision: limit.revision }, "admin");
  const [one, two] = await Promise.all([access.invoke(name, 1, {}, request), operate()]);
  assert.equal(Number(one.value.awarded) + Number(two.value.awarded), 1);
  assert.equal(one.value.amount + two.value.amount, 10);
  assert.equal(one.value.balance, 10);
  assert.equal(two.value.balance, 10);
  assert.deepEqual(await access.invoke(name, 1, {}, request), { ...one, replay: true });
  assert.deepEqual(await counts(), { awards: 1, entries: 1, receipts: 2 });
  await rpc("allowFunction", { ...target, allow: true }, "traveler", 200, "bob");
  assert.equal((await operate({ request }, 200, "bob")).value.awarded, true);
  assert.deepEqual(await counts(), { awards: 2, entries: 2, receipts: 3 });
  enabled = await admin.save({ ...enabled, perMinute: 0 });
  await operate({}, 429);
  assert.equal((await operate({ request })).replay, true);
  enabled = await admin.save({ ...enabled, perMinute: 60 });
  await consent(name, 1, false);
  assert.deepEqual((await caps()).functions, []);
  await operate({ request }, 403);
  await consent(name, 1, true);
  const replacement = structuredClone(pkg);
  replacement.version = "0.1.1";
  replacement.actions[0].version = 2;
  replacement.layers.bridge = businessLayer(replacement, [{
    intent: "visit.checkIn", operation: name, version: 2, source: "main", input: {}, display: "all",
  }], { issuer: 1 });
  replacement.layers.viewer = { ...replacement.layers.main, allow: [] };
  const next = await publish(replacement, "4e".repeat(32), ctx.digest);
  const changed = { ...next, actionVersion: 2 };
  await operate(changed, 403);
  const studio = (cmd, data, status = 200) => rpc(cmd, data, "studio", status);
  await rpc("check", ctx);
  await studio("withdraw", { dream, base: ctx.digest }, 409);
  await db.query("update traveler set creator=true where subject='bob'");
  try {
    assert.deepEqual(await rpc("jobs", { dream }, "studio", 200, "bob"), []);
    await rpc("releaseDetails", { dream, digest: next.digest }, "studio", 403, "bob");
    await rpc("withdraw", { dream, base: next.digest }, "studio", 403, "bob");
  } finally {
    await db.query("update traveler set creator=false where subject='bob'");
  }
  assert((await studio("jobs", { dream })).every((j) => j.published && j.dream_id === dream));
  const count = await Promise.all(
    [1, 2].map(() => rpc("withdraw", { dream, base: next.digest }, "studio", [200, 409])),
  );
  assert.equal(count.filter((r) => r.withdrawn).length, 1);
  assert.equal(count.filter((r) => r.error === "WRITE_CONFLICT").length, 1);
  assert(!(await rpc("catalog")).some((e) => e.id === dream));
  for (const r of [ctx, next]) await rpc("check", r, "traveler", 403);
  await studio("publish", { dream, digest: next.digest, policy: "compatible", base: null });
  assert.equal((await rpc("check", ctx, "traveler", 409)).error, "UPDATE_REQUIRED");
  assert.equal((await rpc("check", next, "traveler", 403)).error, "CONSENT_REQUIRED");
  await rpc("allowProgram", { dream, digest: next.digest, allow: ["localCompute"] });
  await rpc("check", next);
  console.log(
    "Studio: scoped jobs, signed metadata only, unpublished denial, concurrent withdrawal and explicit republish without previous versions OK",
  );
  assert(!(await caps()).available.includes("cloudCompute"));
  await rpc(
    "allowFunction",
    { ...target, ...changed, source: "viewer", allow: true },
    "traveler",
    403,
  );
  await rpc("allowFunction", { ...target, ...changed, allow: true });
  assert.equal((await operate({ ...changed, request }, 409)).error, "IDEMPOTENCY_CONFLICT");
  assert.equal((await operate(changed)).value.awarded, false);
  assert.equal((await operate(changed)).value.balance, 10);
  const audit = (
    await db.query(
      "select detail from event_log where action='callFunction' and detail->>'dream'=$1",
      [dream],
    )
  ).rows;
  assert.equal(audit.length, 5);
  for (const { detail } of audit) {
    assert(detail.fuel > 0 && detail.fuel <= 2000000);
    assert.equal(detail.network, "off");
    assert(!("input" in detail));
  }
  await rpc("revoke", { dream, cap: "open" });
  await operate(changed, 403);
  await rpc("allowProgram", { dream, digest: next.digest, allow: ["localCompute"] });
  await operate(changed, 403);
  await admin.save({ ...settings, revision: enabled.revision });
  assert.equal((await counts()).awards, 2);
  assert.equal(
    (await db.query("select count(*)::int n from function_grant where dream=$1", [dream])).rows[0]
      .n,
    0,
  );
  if (connectors)
    await verifyCharges({ rpc, db, admin, publish, fixture: connectors, base: next.digest, pkg, loginArgs });
  console.log(
    "Functions: signed hotel Wasm, default denial, package and frontend scope, two actors, concurrent daily claims, replay, grant revocation, generation, quota rollback and fuel audit",
  );
}
