// Run against a disposable instance after real browser authentication.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { attachBusiness } from "./business.mjs";
import { currentProgram, stageProgram } from "./program-fixture.mjs";
import { fixtureSource } from "./verify-source.mjs";

export async function verifyEditions({
  db,
  rpc,
  builder,
  instance,
  app,
  alice,
  session,
  send,
  slowSession,
}) {
  const source = fixtureSource(db, "reading-room");
  const { id: dream } = await rpc(
    "create",
    { title: "晨读", summary: "短篇", category: "书籍", slug: "reading-room", source },
    "studio",
  );
  let base;
  async function publish(n, policy, until) {
    const version = `1.0.${n}`;
    const revision = String(n).repeat(40);
    const pkg = currentProgram({ version, title: "晨读" });
    const edition = await stageProgram(
      { rpc, db, builder, instance },
      { dream, revision, source, pkg },
    );
    const digest = edition.digest;
    await rpc("publish", { dream, digest, policy, base, until }, "studio");
    base = digest;
    return edition;
  }
  const first = await publish(1, "compatible");
  const throughClient = async (command, data, status = 200) => {
    const res = await send("rpc", session, alice.context, { command, data });
    const value = await res.json();
    assert.equal(res.status, status, [command, value?.error].join(" "));
    return value;
  };
  await throughClient("allowProgram", {
    dream,
    digest: first.digest,
    allow: ["localCompute", "read", "write"],
  });
  const live = await throughClient("open", first);
  const { epoch } = live;
  const dispatch = await attachBusiness(throughClient, first, live);
  const useNotebook = async (intent, input) => {
    const turn = await dispatch(intent, input);
    const { operation, resource } = turn.call.input;
    if (operation.kind === "commit") operation.request = randomUUID();
    const value = await throughClient("records", {
      ...first,
      epoch,
      operation,
      resource,
      dreamCall: turn.ticket,
    });
    return turn.present(value);
  };
  // Reopening a running package without explicit restart must not disrupt
  // the already attached local backend or reset its frontend channel.
  assert.equal((await throughClient("open", first, 403)).error, "ALREADY_RUNNING");
  const saved = "saved";
  const key = "read";
  const read = (edition) =>
    rpc("records", {
      ...edition,
      epoch,
      resource: "notebook",
      operation: { kind: "kvGet", key },
    });
  const bindings = [{ ...first, epoch }];
  const get = async (command, status) => {
    const res = await send("rpc", session, alice.context, { command, data: { bindings } });
    assert.equal(res.status, status);
    const text = await res.text();
    if (!text)
      return res.ok
        ? {}
        : { error: res.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE" };
    try {
      return JSON.parse(text);
    } catch {
      return {
        error: res.ok
          ? "INVALID_RESPONSE"
          : res.status === 408
            ? "REQUEST_TIMEOUT"
            : "UPSTREAM_UNAVAILABLE",
      };
    }
  };
  await get("watchEditions", 403);
  const { ticket } = await get("versionChannel", 200);
  const endpoint = `${app.replace("http:", "ws:")}/client/versions`;
  const open = (origin, cookie = session) =>
    new WebSocket(endpoint, { headers: cookie ? { origin, cookie } : { origin } });
  const timeout = () => ({ signal: AbortSignal.timeout(14000) });
  await once(open("https://other.invalid"), "error", timeout());
  await once(open(app, ""), "error", timeout());
  // Four tabs on another account have connected but are still waiting to
  // send their first message. One stays idle until the server reclaims it.
  const slowTabs = async () => {
    const tabs = Array.from({ length: 4 }, () => open(app, slowSession));
    await Promise.all(tabs.map((ws) => once(ws, "open", timeout())));
    return tabs;
  };
  const slow = await slowTabs();
  const idle = once(slow[0], "close", timeout());
  const started = performance.now();
  const socket = open(app);
  let otherRejected = 0;
  const rejection = () => {
    otherRejected++;
  };
  socket.addEventListener("error", rejection);
  const state = async (expected) => {
    const [msg] = await once(socket, "message", timeout());
    const items = JSON.parse(msg.data);
    assert.equal(items.length, 1);
    const [e] = items;
    assert.equal(e.digest, first.digest);
    assert.equal(e.state, expected);
    assert.equal(e.manifest, undefined);
    return e;
  };
  try {
    await once(socket, "open", timeout());
    socket.send(ticket);
    assert.equal((await state("CURRENT")).target, first.digest);
    socket.removeEventListener("error", rejection);
    const firstMs = Math.round(performance.now() - started);
    assert.equal(otherRejected, 0);
    assert.ok(slow.every((ws) => ws.readyState === WebSocket.OPEN));
    await Promise.all(
      slow.slice(1).map(async (ws) => {
        const closed = once(ws, "close", timeout());
        ws.close();
        await closed;
      }),
    );
    await idle;
    const reopened = await slowTabs();
    for (const ws of reopened) ws.close();
    console.log("Edition fairness", { firstMs, otherRejected, reclaimed: reopened.length });
    const replay = open(app);
    await once(replay, "open", timeout());
    replay.send(ticket);
    await once(replay, "close", timeout());
    const available = state("UPDATE_AVAILABLE");
    const next = await publish(2, "compatible");
    assert.equal((await available).target, next.digest);
    await useNotebook("book.save", { key, value: saved });
    assert.equal((await useNotebook("book.read", { key })).value, saved);
    const snapshot = await read(next);
    assert.equal(snapshot.value, saved);
    // These identical cloud-side operations exercise transaction admission
    // independently of the client, which is also entitled to stop stale runs.
    const write = () => ({
      ...first,
      epoch,
      resource: "notebook",
      operation: {
        kind: "commit",
        request: randomUUID(),
        actions: [{ kind: "kvSet", key, value: "stale", revision: snapshot.revision }],
      },
    });
    const restrict = {
      dream,
      base,
      digest: first.digest,
      policy: "deadline",
      until: Math.floor(Date.now() / 1000) + 120,
    };
    await rpc("restrictEdition", restrict, "studio", 403);
    await rpc("restrictEdition", { ...restrict, base: first.digest }, "admin", 409);
    await rpc("restrictEdition", { ...restrict, digest: base }, "admin", 400);
    const warning = state("UPDATE_AVAILABLE");
    await rpc("restrictEdition", restrict, "admin");
    assert.equal((await warning).deadline, restrict.until);
    assert.equal((await rpc("check", first)).deadline, restrict.until);
    assert.equal((await useNotebook("book.read", { key })).value, saved);
    await rpc("restrictEdition", { ...restrict, until: restrict.until + 30 }, "admin", 409);
    await rpc("publish", { ...restrict, policy: "compatible" }, "studio", 409);
    const soon = state("UPDATE_AVAILABLE");
    const until = Math.floor(Date.now() / 1000) + 4;
    const current = await publish(3, "deadline", until);
    assert.equal((await soon).deadline, until);
    assert.equal((await state("UPDATE_REQUIRED")).target, current.digest);
    const attempts = Array.from({ length: 6 }, write);
    const replies = await Promise.all(
      attempts.map((data) => rpc("records", data, "traveler", 409)),
    );
    assert.ok(replies.every((r) => r.error === "UPDATE_REQUIRED"));
    assert.equal((await throughClient("check", { ...first, epoch }, 409)).error, "UPDATE_REQUIRED");
    assert.deepEqual(await read(current), snapshot);
    const history = await rpc("editionHistory", { dream, base }, "admin");
    assert.equal(history.items.length, 2);
    assert.ok(history.items.every((e) => e.expired && !e.revoked));
    const stop = state("VERSION_REVOKED");
    await rpc("restrictEdition", { ...restrict, base, policy: "revoke" }, "admin");
    assert.equal((await stop).target, undefined);
    assert.equal((await rpc("records", attempts[0], "traveler", 410)).error, "VERSION_REVOKED");
    assert.equal((await rpc("open", first, "traveler", 410)).error, "VERSION_REVOKED");
    const audit = await db.query(
      "select detail from event_log where action='restrictEdition' and detail->>'digest'=$1 order by n",
      [first.digest],
    );
    assert.deepEqual(
      audit.rows.map((r) => r.detail.policy),
      ["deadline", "revoke"],
    );
    const off = state("DENIED");
    await rpc("withdraw", { dream, base }, "studio");
    assert.equal((await off).reason, "UNKNOWN_PACKAGE");
    console.log(
      "Edition stream: single-use tickets, compatibility, shortened deadline, concurrent writes, emergency revocation and withdrawal OK",
    );
  } finally {
    for (const ws of slow) ws.close();
    socket.close();
  }
}
