// Two ordinary creators use the same hotel, binaries and test accounts.
// The public source and user input are fixtures. See verify-creator-runtime
// for the precise boundary of the local execution check.
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { creatorRuntime } from "./checks/verify-creator-runtime.mjs";
import { sdkVersion, verifyProgram } from "./sdk/dist/index.js";
import { surfaceFailures } from "./sdk/dist/windows.js";
import { agreement, issue } from "./verify-legal.mjs";

const allow = ["localCompute", "localState"];

// Standalone builder installations may not include Web tooling. Preserve the
// original guest ABI check there without counting it as a traveler session.
async function guestAbi(result, text) {
  const { instance } = await WebAssembly.instantiate(
    Buffer.from(result.layers.notebook.body, "base64url"),
    {},
  );
  const { memory, ddh_input, ddh_invoke } = instance.exports;
  const data = Buffer.from(
    JSON.stringify({ name: "notes.append", version: 1, input: { text }, state: {}, revision: 0 }),
  );
  const ptr = ddh_input(data.length);
  new Uint8Array(memory.buffer, ptr, data.length).set(data);
  const output = ddh_invoke();
  const reply = JSON.parse(
    Buffer.from(memory.buffer, Number(output >> 32n), Number(output & 0xffffffffn)),
  );
  assert.deepEqual(reply.value.lines, [text]);
}

function surfaces(requirements, narrowed) {
  const desktop = {
    device: "desktop",
    width: 840,
    height: 560,
    mode: "fullscreen",
    input: ["pointer"],
  };
  assert.deepEqual(surfaceFailures(requirements, { ...desktop, platform: "windows" }), []);
  assert.deepEqual(
    surfaceFailures(requirements, {
      ...desktop,
      device: "phone",
      platform: "android",
      width: 390,
      height: 740,
      input: ["touch"],
    }),
    narrowed ? ["PLATFORM"] : [],
  );
  const browser = { ...desktop, platform: "web", backend: "browser" };
  assert.deepEqual(surfaceFailures(requirements, browser), []);
  const nativeOnly = { ...requirements, platforms: ["windows", "android"] };
  assert(surfaceFailures(nativeOnly, browser).includes("PLATFORM"));
}

async function notes(run, expected, write = false, options = {}) {
  const result = write
    ? await run.invoke("notes.append", { text: expected.at(-1) }, options)
    : await run.invoke("notes.list", {}, options);
  assert.deepEqual(result.value, { lines: expected, notice: "" });
  assert.equal(result.revision, expected.length);
  assert(result.fuel > 0);
  return result;
}

async function firstVisit(edition, line) {
  await edition.accept();
  const run = await edition.open();
  if (!run) return; // The isolated builder verified only the ABI.
  await assert.rejects(edition.open(), { message: "ALREADY_RUNNING" });
  const request = randomUUID();
  const saved = await notes(run, [line], true, { request });
  const repeated = await notes(run, [line], true, { request });
  assert.deepEqual(repeated, { ...saved, replayed: true });
  await run.close();
  await assert.rejects(run.invoke("notes.list"), { message: "SESSION_CLOSED" });
  const reopened = await edition.open();
  assert.notEqual(reopened.restart.session, run.restart.session);
  await notes(reopened, [line]);
  return reopened;
}

export async function verifyCreators({ rpc, db, until, base, revision, serve, instance, root }) {
  const runtime = await creatorRuntime(root);
  const original = JSON.parse(
    readFileSync(new URL("./fixtures/programs/notes/dream.json", import.meta.url)),
  );
  const studio = (actor, command, data, status = 200) => rpc(command, data, status, actor);
  const traveler = (actor, command, data, status = 200) => rpc(command, data, status, actor, true);
  const catalog = (actor) => traveler(actor, "catalog", {});
  const make = async (owner, reader, slug) => {
    const { id: dream } = await studio(owner, "create", {
      slug,
      title: slug,
      summary: "Mutual use",
      category: "Test",
      source: `${base}/maker/${slug}`,
    });
    const account = await traveler(reader, "me", {});
    assert.equal(account.product, "traveler");
    assert.equal(account.instance, instance);
    assert.equal(account.id, (await studio(reader, "me", {})).id);
    return { owner, reader, dream, account };
  };
  const release = async ({ owner, reader, dream, client }, n, previous = null) => {
    const pkg = { ...original, version: `0.2.${n}` };
    // This is a real signed change of supported platforms. Keep the notebook
    // storage contract intact and the other creator's release untouched.
    if (previous) pkg.requirements = { ...pkg.requirements, platforms: ["windows", "web"] };
    const raw = Buffer.from(JSON.stringify(pkg));
    const hash = createHash("sha256").update(raw).digest("hex");
    const commit = revision(n);
    serve(n, raw);
    const { id } = await studio(owner, "queue", { dream, revision: commit });
    const job = await until(async () => {
      const row = (await studio(owner, "jobs", { dream })).find((item) => item.id === id);
      return row && !["queued", "building"].includes(row.status) && row;
    }, 60000);
    assert.equal(job.status, "verified");
    assert.equal(job.recipe.revision, commit);
    assert.equal(job.recipe.source, hash);
    const { digest } = job;
    await verifyProgram(pkg, digest);
    const candidate = { dream, digest };
    assert.equal((await studio(owner, "releaseDetails", candidate)).revision, commit);
    assert.equal((await catalog(reader)).find((r) => r.id === dream)?.digest ?? null, previous);
    await studio(reader, "releaseDetails", candidate, 403);
    await studio(reader, "studioCapabilities", candidate, 403);
    await studio("admin", "studioCapabilities", candidate, 403);
    await traveler(owner, "studioCapabilities", candidate, 403);
    const beforeTerms = await studio(owner, "studioCapabilities", candidate);
    assert.equal(beforeTerms.candidate.signed, true);
    assert.equal(beforeTerms.candidate.input, true);
    assert.equal(beforeTerms.candidate.eligible, false);
    assert.equal(beforeTerms.terms, null);
    assert.equal(beforeTerms.inputSha256, hash);
    assert.equal(beforeTerms.revision, commit);
    assert.equal(beforeTerms.quota.remaining, beforeTerms.quota.limit - beforeTerms.quota.pending);
    assert.equal(beforeTerms.host.tools, false);
    assert.equal(beforeTerms.authorization.publish, true);
    // No prepared acceptance records. Publish real terms against the new package.
    const policy = await issue(
      (cmd, data, role, status) => rpc(cmd, data, status, owner, role === "traveler"),
      candidate,
      previous !== null,
    );
    const reviewed = await studio(owner, "studioCapabilities", candidate);
    assert.equal(reviewed.base, previous);
    assert.equal(reviewed.candidate.eligible, true);
    assert.equal(reviewed.terms, policy.digest);
    const candidateReview = { job: id, revision: commit, inputSha256: hash, terms: policy.digest };
    const request = { ...candidate, base: previous, policy: "compatible", candidateReview };
    for (const stale of [{ inputSha256: "f".repeat(64) }, { terms: "e".repeat(64) }]) {
      const denied = await studio(
        owner,
        "publish",
        {
          ...request,
          candidateReview: { ...candidateReview, ...stale },
        },
        409,
      );
      assert.equal(denied.error, "CANDIDATE_CHANGED");
    }
    await studio(reader, "publish", request, 403);
    await traveler(owner, "publish", request, 403);
    const signed = await studio(owner, "publish", request);
    const after = await studio(owner, "studioCapabilities", candidate);
    assert.equal(after.candidate.current, true);
    assert.equal(after.candidate.eligible, false);
    assert.equal(signed.revision, commit);
    assert.equal(signed.digest, digest);
    assert.equal(signed.inputSha256, hash);
    assert.equal(signed.job, id);
    assert.equal(signed.terms, policy.digest);
    assert.equal(signed.publisher, (await studio(owner, "me", {})).id);
    const receipts = await db.query(
      "SELECT detail FROM event_log WHERE action='releaseConfirmed' AND detail->>'job'=$1",
      [id],
    );
    assert.deepEqual(receipts.rows, [{ detail: signed }]);
    const notice = await traveler(reader, "legalRead", candidate);
    assert.equal(notice.state.accepted, false);
    assert.equal(notice.snapshot.digest, signed.terms);
    assert.equal(notice.snapshot.scope, `${dream}@${digest}`);
    const identity = {
      ...candidate,
      version: pkg.version,
      sdk: 5,
      protocolVersion: 5,
      manifestVersion: 1,
      hostSdkVersion: sdkVersion,
    };
    const denied = await traveler(reader, "allowProgram", { ...candidate, allow }, 403);
    assert.equal(denied.error, "DREAM_TERMS_REQUIRED");
    assert.equal((await traveler(reader, "open", identity, 403)).error, "DREAM_TERMS_REQUIRED");
    console.log("Creator receipt", { instance, owner, reader, dream, commit, digest });
    const accept = async () => {
      await traveler(reader, "legalAccept", { ...candidate, ...agreement(notice.snapshot) });
      await traveler(reader, "allowProgram", { ...candidate, allow });
      assert.deepEqual((await traveler(reader, "permissions", { dream })).sort(), [...allow, "open"]);
    };
    const open = async (prior, status = 200) => {
      const listing = (await catalog(reader)).find((r) => r.id === dream);
      assert.equal(listing.digest, digest);
      const load = async () => {
        const reply = await traveler(reader, "open", identity, status);
        if (reply.error) throw Error(reply.error);
        const { result } = reply;
        assert.equal(reply.state, "CURRENT");
        assert.equal(reply.target, digest);
        await verifyProgram(result, digest);
        assert.equal(result.version, identity.version);
        assert.equal(result.layers.notebook.sha256, original.layers.notebook.sha256);
        assert.deepEqual(result.requirements, listing.manifest.requirements);
        surfaces(result.requirements, !!previous);
        return reply;
      };
      const run = client ? await client.open(identity, listing, load, prior) : undefined;
      if (!client) {
        await guestAbi((await load()).result, reader);
        await traveler(reader, "close", { dream });
      }
      await studio(reader, "withdraw", { dream, base: digest }, 403);
      assert.equal((await catalog(reader)).find((entry) => entry.id === dream).digest, digest);
      return run;
    };
    return { identity, accept, open, notice };
  };

  const first = await make("maker", "second", "first-author");
  const other = await make("second", "maker", "second-author");
  assert.notEqual(first.account.id, other.account.id);
  assert.notEqual(first.dream, other.dream);
  try {
    for (const project of [first, other])
      project.client = runtime?.(project.account, (...args) => traveler(project.reader, ...args));
    const a = await release(first, 721);
    const b = await release(other, 722);
    assert.notEqual(a.identity.digest, b.identity.digest);
    const left = await firstVisit(a, "second");
    const right = await firstVisit(b, "maker");
    const watch = async (project, edition, state, target) => {
      const { rows } = await traveler(project.reader, "watchEditions", {
        bindings: [edition.identity],
      });
      assert.equal(rows.length, 1);
      assert.equal(rows[0].dream, project.dream);
      assert.equal(rows[0].digest, edition.identity.digest);
      assert.equal(rows[0].state, state);
      assert.equal(rows[0].target, target);
    };
    await watch(first, a, "CURRENT", a.identity.digest);
    await watch(other, b, "CURRENT", b.identity.digest);
    const next = await release(first, 723, a.identity.digest);
    const target = next.identity.digest;
    assert.notEqual(target, a.identity.digest);
    assert.notEqual(next.notice.snapshot.agreementDigest, a.notice.snapshot.agreementDigest);
    assert.equal((await traveler(first.reader, "check", a.identity)).state, "UPDATE_AVAILABLE");
    assert.equal((await traveler(other.reader, "check", b.identity)).state, "CURRENT");
    await watch(first, a, "UPDATE_AVAILABLE", target);
    await watch(other, b, "CURRENT", b.identity.digest);
    if (!runtime) {
      await next.accept();
      await next.open();
      await b.open();
      console.log("Creator API and guest ABI only. Traveler runtime and persistence NOT RUN (no esbuild)");
      return;
    }

    // No acceptance yet. A denied restart must leave the compatible session
    // intact. The other account keeps its original session and channel.
    await assert.rejects(next.open(left, 403), { message: "DREAM_TERMS_REQUIRED" });
    const draft = ["second", "before switch"];
    await notes(left, draft, true, { target });
    await notes(right, ["maker", "during update"], true);

    // Tighten the old edition only, then verify no late write reached disk.
    const old = { dream: first.dream, base: target, digest: a.identity.digest };
    await studio("admin", "restrictEdition", { ...old, policy: "force" });
    await watch(first, a, "UPDATE_REQUIRED", target);
    await assert.rejects(
      left.invoke("notes.append", { text: "expired" }, { status: 409 }),
      { message: "UPDATE_REQUIRED" },
    );
    await next.accept();
    const switched = await next.open(left);
    assert.notEqual(switched.restart.session, left.restart.session);
    assert.equal(switched.restart.digest, target);
    assert.equal(switched.restart.epoch, left.restart.epoch);
    await assert.rejects(left.invoke("notes.list"), { message: "SESSION_CLOSED" });
    await notes(switched, draft);
    const written = [...draft, "after switch"];
    await notes(switched, written, true);
    await studio("admin", "restrictEdition", { ...old, policy: "revoke" });
    await watch(first, a, "VERSION_REVOKED", undefined);
    assert.equal((await traveler(first.reader, "open", a.identity, 410)).error, "VERSION_REVOKED");

    // Revoking localState while running must stop the next mutation. Re-grant
    // only that missing permission and read from a new session to prove it.
    await traveler(first.reader, "revoke", { dream: first.dream, cap: "localState" });
    await assert.rejects(
      switched.invoke("notes.append", { text: "revoked" }, { status: 403 }),
      { message: "CONSENT_REQUIRED" },
    );
    const parallel = ["maker", "during update", "after revocation"];
    await notes(right, parallel, true);
    await switched.close();
    await traveler(first.reader, "allowProgram", {
      dream: first.dream,
      digest: target,
      allow,
      review: ["localState"],
    });
    const reopened = await next.open();
    await notes(reopened, written);
    await reopened.close();
    assert.equal(right.restart.digest, b.identity.digest);
    await watch(other, b, "CURRENT", b.identity.digest);
    await right.close();
    const unchanged = await b.open();
    await notes(unchanged, parallel);
    await unchanged.close();
    console.log(
      "Creator API + traveler Runs in Node: mutual use, disk readback, restart, cutoff and revocation OK",
    );
  } finally {
    first.client?.dispose();
    other.client?.dispose();
  }
}
