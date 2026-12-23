import assert from "node:assert/strict";

export async function verifyProtocol({ rpc, db, hotel, data }) {
  const get = () => rpc("protocolPolicy", {}, "admin");
  const params = async (protocol, operation) => ({
    protocol,
    operation,
    revision: (await get()).revision,
  });
  const preview = async (protocol, operation) =>
    rpc("previewProtocol", await params(protocol, operation), "admin");
  const save = (review, status = 200) =>
    rpc("setProtocol", { ...review, confirm: true }, "admin", status);
  const change = async (protocol, operation) => save(await preview(protocol, operation));
  const ready = async (expected) => {
    const result = await fetch(`${hotel}/ready`).then((r) => r.json());
    assert.equal(result.protocolVersion, 5);
    assert.equal(result.manifestVersion, 1);
    assert.deepEqual(result.protocols, expected);
    assert.deepEqual((await rpc("catalog"))[0].protocols, expected);
  };
  await rpc("protocolPolicy", {}, "studio", 403);
  await rpc("setProtocol", {}, "traveler", 403);
  await rpc("previewProtocol", await params(6, "pin"), "admin", 400);
  const initial = await get();
  assert.deepEqual(
    initial.items.map((i) => i.status),
    ["default", "default", "disabled", "disabled", "disabled"],
  );
  const next = await preview(4, "rollover");
  assert.equal(next.travelers, 1);
  assert.equal(next.versions, 1);
  assert.equal(next.items[0].digest, data.digest);
  assert.equal(next.items[0].dream, data.dream);
  assert.equal(next.to, "disabled");
  await save(next, 400);
  const pin = await preview(4, "pin");
  await save({ ...pin, operation: "hold" }, 409);
  await save({ ...pin, confirmation: null }, 409);
  await rpc("grant", { dream: data.dream, cap: "open" }, "traveler", 200, "bob");
  assert.equal((await save(pin, 409)).error, "PROTOCOL_REVIEW_STALE");
  assert.equal((await preview(4, "pin")).travelers, 2);
  await rpc("revoke", { dream: data.dream, cap: "open" }, "traveler", 200, "bob");
  await change(4, "pin");
  await save(pin, 409);
  await change(2, "pin");
  await ready([5, 4, 2]);
  await change(2, "reset");
  await ready([5, 4]);
  const watch = () =>
    rpc("watchEditions", {
      bindings: [{ ...data, protocolVersion: 4, hostSdkVersion: "0.5.1", manifestVersion: 1 }],
    });
  const active = await watch();
  const stop = await preview(4, "hold");
  const outcomes = await Promise.all([save(stop, [200, 409]), save(stop, [200, 409])]);
  assert.equal(outcomes.filter((r) => r.error === "PROTOCOL_REVIEW_STALE").length, 1);
  assert.equal(active.rows[0].state, "CURRENT");
  assert.equal((await watch()).rows[0].reason, "PROTOCOL_HELD");
  await ready([5]);
  await rpc("previewProtocol", await params(4, "pin"), "admin", 400);
  for (const cmd of ["open", "check", "write"])
    assert.equal((await rpc(cmd, data, "traveler", 409)).error, "PROTOCOL_HELD");
  const restored = await change(4, "release");
  assert.equal(restored.items.find((i) => i.protocol === 4).status, "pinned");
  await rpc("open", data);
  await change(4, "disable");
  assert.equal((await rpc("open", data, "traveler", 409)).error, "PROTOCOL_DISABLED");
  await change(4, "reset");
  await ready([5, 4]);
  await db.query("UPDATE edition SET revoked=true WHERE digest=$1", [data.digest]);
  assert.equal((await rpc("open", data, "traveler", 410)).error, "VERSION_REVOKED");
  await db.query("UPDATE edition SET revoked=false WHERE digest=$1", [data.digest]);
  assert.equal(
    (await db.query("SELECT count(*)::int n FROM event_log WHERE action='setProtocol'")).rows[0].n,
    7,
  );
  console.log(
    "S6.6 rollover preview, cohort changes, concurrent hold, pin retention, denied live operations and independent revocation OK",
  );
}

export async function verifyProgramHold({ rpc, ctx, db }) {
  async function change(operation) {
    const { revision } = await rpc("protocolPolicy", {}, "admin");
    const r = await rpc("previewProtocol", { protocol: 5, operation, revision }, "admin");
    assert.ok(r.items.some((x) => x.digest === ctx.digest));
    const { confirmation } = r;
    await rpc(
      "setProtocol",
      { protocol: 5, operation, revision, confirmation, confirm: true },
      "admin",
    );
  }
  const { id } = await rpc("me");
  const pair = [ctx.dream, id];
  await db.query(
    "INSERT INTO app_member(dream, account) VALUES ($1,$2) ON CONFLICT DO NOTHING",
    pair,
  );
  const run = (
    await db.query(
      "INSERT INTO cloud_run(actor,dream,package,source,operation,epoch,expires) VALUES($2,$1,$3,'review','test-hold',1,now()+interval '1 minute') RETURNING id",
      [...pair, ctx.digest],
    )
  ).rows[0].id;
  const lease = (
    await db.query(
      "INSERT INTO net_lease(dream,actor,binding,persistent,service,provider,caps,generation,expires) VALUES($1,$2,'hold',false,'x','developer','{}',1,now()+interval '1 minute') RETURNING id",
      pair,
    )
  ).rows[0].id;
  const cursor = (
    await db.query(
      "INSERT INTO managed_subscription(dream,actor,scope,generation,known) VALUES ($1,$2,'hold',1,'{}') RETURNING cursor_id",
      pair,
    )
  ).rows[0].cursor_id;
  const file = (
    await db.query(
      "INSERT INTO attachment(dream_id,traveler_id,request_id,bytes,kind,name,epoch,expected) VALUES($1,$2,gen_random_uuid(),30,'file','hold',1,$3) RETURNING id",
      [...pair, ctx.digest],
    )
  ).rows[0].id;
  await change("hold");
  const entry = (await rpc("catalog")).find((x) => x.id === ctx.dream);
  assert.equal(entry.protocolHeld, true);
  assert.deepEqual(entry.protocols, [4]);
  assert.equal((await rpc("allowProgram", ctx, "traveler", 409)).error, "PROTOCOL_HELD");
  assert.equal((await rpc("check", ctx, "traveler", 409)).error, "PROTOCOL_HELD");
  await change("release");
  const left = await db.query(
    "SELECT EXISTS(SELECT 1 FROM cloud_run WHERE id=$1) AS running, EXISTS(SELECT 1 FROM net_lease WHERE id=$2) AS lease,EXISTS(SELECT 1 FROM managed_subscription WHERE cursor_id=$3) AS subscription, (SELECT cancelled FROM attachment WHERE id=$4) AS cancelled",
    [run, lease, cursor, file],
  );
  assert.deepEqual(left.rows[0], {
    running: false,
    lease: false,
    subscription: false,
    cancelled: true,
  });
  assert.equal((await rpc("check", ctx)).state, "CURRENT");
  console.log(
    "S6.6 signed program blocked by protocol hold, resumed under its original permissions",
  );
}
