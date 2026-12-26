import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { Client } from "../apps/api/node_modules/pg/esm/index.mjs";

function summarizeEarlySettlement(settled) {
  if (!settled.ok) return `rejected: ${settled.error?.message ?? String(settled.error)}`;
  const value = settled.value;
  if (value && typeof value === "object") {
    return JSON.stringify({
      status: value.status,
      code: value.error?.code,
      coordinationState: value.error?.details?.coordinationState ?? value.data?.coordinationState,
      completed: value.error?.details?.completed ?? value.data?.completed,
    });
  }
  return String(value);
}

async function waitForLock(db, table, mode = "ShareLock", inflight = undefined) {
  let settled = null;
  if (inflight) {
    inflight.then(
      (value) => {
        settled = { ok: true, value };
      },
      (error) => {
        settled = { ok: false, error };
      },
    );
  }
  for (let i = 0; i < 1500; i++) {
    const r = await db.query(
      `SELECT FROM pg_locks WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database())
       AND relation=$1::regclass AND mode=$2 AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))`,
      [table, mode],
    );
    if (r.rowCount) return;
    if (settled) {
      throw Error(
        `Operation settled before ${mode} waiter appeared on ${table}: ${summarizeEarlySettlement(settled)}`,
      );
    }
    await sleep(20);
  }
  throw Error(`No ${mode} waiter for ${table}`);
}

export async function testRevocation(unused, request) {
  const env = process.env;
  const sub = env.TEST_IDENTITY_SUB;
  const platform = new Client({ connectionString: env.TEST_PLATFORM_URL });
  const db = new Client({ connectionString: env.TEST_IDENTITY_URL });
  const writer = new Client({ connectionString: env.TEST_IDENTITY_URL });
  const token = randomBytes(32).toString("base64url");
  const id = () => randomBytes(12).toString("hex");
  const other = id();
  const now = Math.floor(Date.now() / 1000);
  const verifier = `http://127.0.0.1:${env.TEST_VERIFIER_PORT}/internal/v1/users/${sub}/token-counts`;
  const verifyHeaders = { authorization: `Bearer ${env.RAUTHY_REVOCATION_VERIFIER_TOKEN}` };
  await platform.connect();
  try {
    await db.connect();
    await writer.connect();
    const {
      rows: [user],
    } = await platform.query("SELECT id FROM users WHERE oidc_subject=$1", [sub]);
    const endpoint = `../admin/users/${user.id}/`;
    await platform.query(
      `INSERT INTO users(username,display_name,email,role,instance_id,oidc_issuer,oidc_subject)
      VALUES ('operator2','Admin','admin@example.test','admin',$1,$2,$3)`,
      [env.INSTANCE_ID, env.OIDC_ISSUER_URL, other],
    );
    await platform.query(
      `INSERT INTO sessions(user_id,token_digest,channel,session_epoch,expires_at,absolute_expires_at)
      SELECT id,$1,'native_rust',0,now()+interval '1 hour',now()+interval '2 hours' FROM users WHERE oidc_subject=$2`,
      [createHash("sha256").update(token).digest("hex"), other],
    );
    const admin = (action) => request(endpoint + action, {}, token);
    const params = new URLSearchParams({
      instanceId: env.INSTANCE_ID,
      opId: randomUUID(),
      userId: user.id,
      oidcIssuer: env.OIDC_ISSUER_URL,
      targetUserEpoch: "1",
    });
    const counts = () => fetch(`${verifier}?${params}`, { headers: verifyHeaders });
    assert.equal((await fetch(verifier)).status, 401);
    assert.equal((await fetch(verifier, { headers: verifyHeaders })).status, 400);
    assert.equal((await counts()).status, 409);
    const privileges = await db.query(`SELECT
        has_function_privilege('rauthy_revocation_ro','public.rauthy_count_active_tokens(text)','EXECUTE') AS count,
        has_function_privilege('rauthy_revocation_ro','public.rauthy_guard_credential_write()','EXECUTE') AS guard`);
    assert.deepEqual(privileges.rows, [{ count: true, guard: false }]);
    assert.equal(
      (
        await db.query(
          `SELECT FROM unnest(ARRAY['users','sessions','refresh_tokens','refresh_tokens_devices','user_consents']) t WHERE has_table_privilege('rauthy_revocation_ro',t,'SELECT,INSERT,UPDATE,DELETE')`,
        )
      ).rowCount,
      0,
    );
    assert.equal(
      (await db.query("SELECT FROM public.users WHERE id=$1 AND enabled", [sub])).rowCount,
      1,
    );
    await db.query(
      `INSERT INTO users(id,email,given_name,roles,created_at,enabled,email_verified)
      VALUES($1,'control@example.test','Control','rauthy_admin',$2,true,true)`,
      [other, now],
    );
    async function insert(kind, uid, client = db, state = "auth") {
      if (kind === "sessions")
        await client.query(
          "INSERT INTO sessions(id,user_id,csrf_token,last_seen,exp,state,is_mfa) VALUES($1,$2,$3,$4,$5,$6,false)",
          [id(), uid, id(), now, now + 3600, state],
        );
      else if (kind === "refresh_tokens")
        await client.query(
          "INSERT INTO refresh_tokens(id,user_id,nbf,exp,is_mfa) VALUES($1,$2,$3,$4,false)",
          [id(), uid, now, now + 3600],
        );
      else {
        const device = id();
        await client.query(
          `INSERT INTO devices(id,client_id,user_id,name,created,access_exp,peer_ip)
          VALUES($1,'daydream-native',$2,'sample',$3,$4,'127.0.0.1')`,
          [device, uid, now, now + 3600],
        );
        await client.query(
          "INSERT INTO refresh_tokens_devices(id,user_id,device_id,nbf,exp) VALUES($1,$2,$3,$4,$5)",
          [id(), uid, device, now, now + 3600],
        );
      }
    }
    const kinds = ["refresh_tokens", "refresh_tokens_devices", "sessions"];
    for (const uid of [sub, other]) {
      await db.query(
        `INSERT INTO user_consents(user_id,client_id,resource,scopes,created,updated,ip) VALUES($1,'daydream-native','','openid',$2,$2,'127.0.0.1') ON CONFLICT DO NOTHING`,
        [uid, now],
      );
      await insert(kinds[1], uid);
    }
    await insert(kinds[0], other);
    const total = async (uid) =>
      (
        await db.query(
          `SELECT
      (SELECT count(*)::int FROM refresh_tokens WHERE user_id=$1) plain,
      (SELECT count(*)::int FROM refresh_tokens_devices WHERE user_id=$1) device,
      (SELECT count(*)::int FROM sessions WHERE user_id=$1 AND state <> 'logged_out') sessions,
      (SELECT count(*)::int FROM user_consents WHERE user_id=$1) consent`,
          [uid],
        )
      ).rows[0];
    const before = await total(sub);
    assert(before.plain > 0 && before.device > 0 && before.consent > 0);
    for (const [state, value] of Object.entries({
      Auth: "auth",
      Init: "init",
      LoggedOut: "logged_out",
      Unknown: "unknown",
    })) {
      await db.query(
        `INSERT INTO sessions(id,user_id,csrf_token,last_seen,exp,state,is_mfa)
         SELECT substr(md5(random()::text),1,24),$1,md5(random()::text),$2::bigint-i,$2::bigint+3600+i,$3,false FROM generate_series(1,23) i`,
        [other, now, value],
      );
      const q = new URLSearchParams({ session_state: state });
      const seen = new Set();
      for (;;) {
        const r = await fetch(`${env.OIDC_ISSUER_URL}sessions?${q}`, {
          headers: { authorization: `API-Key ${env.RAUTHY_ADMIN_KEY}` },
        });
        assert.equal(r.status, 206, state);
        const page = await r.json();
        const next = r.headers.get("x-continuation-token");
        if (!page.length) {
          assert.equal(next, null);
          break;
        }
        assert(next && !seen.has(next) && seen.size < 10);
        seen.add(next);
        q.set("continuation_token", next);
      }
      assert(seen.size >= 2);
      console.log(state, 206, seen.size, "pages plus empty terminator");
    }
    const snapshot = async () =>
      (
        await db.query(
          `SELECT sha256(convert_to(row_to_json(snapshot)::text,'UTF8')) AS digest FROM (SELECT
          (SELECT jsonb_agg(c ORDER BY c.user_id,c.client_id,c.resource) FROM user_consents c WHERE c.user_id IN ($1,$2)) consents,
          (SELECT to_jsonb(u) FROM users u WHERE u.id=$2) subject,
          (SELECT jsonb_agg(d ORDER BY d.id) FROM devices d WHERE d.user_id=$2) devices,
          (SELECT jsonb_agg(s ORDER BY s.id) FROM sessions s WHERE s.user_id=$2) sessions,
          (SELECT jsonb_agg(r ORDER BY r.id) FROM refresh_tokens r WHERE r.user_id=$2) plain,
          (SELECT jsonb_agg(d ORDER BY d.id) FROM refresh_tokens_devices d WHERE d.user_id=$2) device) snapshot`,
          [sub, other],
        )
      ).rows[0];
    const control = await snapshot();
    let op;
    const pending = async (promise, healthy) => {
      const r = await promise;
      assert.equal(r.status, 503, r.error?.code);
      assert.equal(r.error.code, "REVOCATION_INCOMPLETE");
      const result = r.error.details;
      op ??= result.opId;
      assert.equal(result.opId, op);
      assert.equal(result.targetUserEpoch, "1");
      assert.equal(result.completed, false);
      if (healthy) {
        assert.equal(result.coordinationState, "pending_forge_confirmation");
        assert.equal(result.idpReceipt.activeRefreshTokensCount, 0);
        assert.equal(result.idpReceipt.activeSessionsCount, 0);
      } else assert.equal(result.idpReceipt, null);
      const {
        rows: [stored],
      } = await platform.query(
        `SELECT o.status,o.idp_receipt,u.status AS principal,u.authz_revocation_epoch AS epoch
         FROM revocation_operations o JOIN users u ON u.id=o.user_id WHERE o.op_id=$1`,
        [op],
      );
      assert.equal(stored.status, "pending");
      assert.equal(stored.principal, "disabled");
      assert.equal(stored.epoch, "1");
      assert.deepEqual(stored.idp_receipt, result.idpReceipt);
      assert.equal((await admin("reactivate")).status, 503);
    };
    // Keep the issuer's original read open until the final platform UPDATE.
    await db.query("BEGIN ISOLATION LEVEL READ COMMITTED");
    assert.equal(
      (await db.query("SELECT enabled FROM users WHERE id=$1", [sub])).rows[0].enabled,
      true,
    );
    await db.query("SAVEPOINT blocker");
    await db.query("LOCK TABLE sessions IN ROW EXCLUSIVE MODE");
    // A normal in-flight issuance holds the user lock until commit. It cannot
    // race past a committed disable. Independently stall the drain until timeout.
    await writer.query("BEGIN");
    await insert("sessions", sub, writer);
    const first = admin("deactivate");
    let firstSettled = null;
    first.then(
      (value) => {
        firstSettled = { ok: true, value };
      },
      (error) => {
        firstSettled = { ok: false, error };
      },
    );
    for (let i = 0; ; i++) {
      const waiting = await writer.query(
        "SELECT FROM pg_locks WHERE locktype='transactionid' AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))",
      );
      if (waiting.rowCount) break;
      if (firstSettled) {
        throw Error(
          `Disable settled before waiting for credential writer: ${summarizeEarlySettlement(firstSettled)}`,
        );
      }
      assert(i < 1000, "Disable did not wait for credential writer");
      await sleep(20);
    }
    await writer.query("COMMIT");
    await waitForLock(db, "sessions", "ShareLock", first);
    await pending(first, false);
    await db.query("ROLLBACK TO blocker");
    console.log("Session writer serialized before disable, drain timeout left no receipt");
    params.set("opId", op);
    await platform.query("BEGIN");
    await platform.query("LOCK TABLE revocation_operations IN SHARE MODE");
    const saving = admin("deactivate");
    await waitForLock(platform, "revocation_operations", "RowExclusiveLock", saving);
    assert.equal(
      (
        await platform.query(
          `SELECT FROM pg_stat_activity WHERE datname=current_database()
       AND pg_backend_pid()=ANY(pg_blocking_pids(pid))
       AND query ILIKE '%UPDATE revocation_operations SET idp_receipt%'`,
        )
      ).rowCount,
      1,
    );
    const rejected = async (write) => {
      await db.query("SAVEPOINT attempt");
      await assert.rejects(write, { code: "23514" });
      await db.query("ROLLBACK TO attempt");
    };
    for (const kind of kinds) {
      await rejected(() => insert(kind, sub));
      await rejected(() =>
        db.query(
          `UPDATE ${kind} SET user_id=$1 WHERE user_id=$2 ${kind === "sessions" ? "AND state='auth'" : ""}`,
          [sub, other],
        ),
      );
      console.log(
        kind,
        "early enabled read, final receipt UPDATE blocked, INSERT/UPDATE rejected 23514",
      );
    }
    await rejected(() => insert("sessions", sub, db, "init"));
    await rejected(() => insert("sessions", sub, db, "unknown"));
    await insert("sessions", sub, db, "logged_out");
    await rejected(() => db.query("UPDATE sessions SET state='auth' WHERE user_id=$1", [sub]));
    await db.query("UPDATE sessions SET state='logged_out' WHERE user_id=$1", [sub]);
    assert.equal(
      (await db.query("SELECT session_count FROM public.rauthy_count_active_tokens($1)", [sub]))
        .rows[0].session_count,
      0,
    );
    await db.query("DELETE FROM sessions WHERE user_id=$1 AND state='logged_out'", [sub]);
    await db.query("COMMIT");
    await platform.query("COMMIT");
    await pending(saving, true);
    assert.deepEqual(await total(sub), {
      plain: 0,
      device: 0,
      sessions: 0,
      consent: before.consent,
    });
    assert.deepEqual(await snapshot(), control);
    if (unused) {
      const stale = await request("native/session", unused);
      assert.equal(stale.status, 401);
      assert.equal(stale.error.code, "STALE_PRE_DEACTIVATION_PROOF");
    }
    // A logged-out row is inactive in storage, but still present in the
    // management view. A DB zero alone must not suffice for the receipt.
    await insert("sessions", sub, db, "logged_out");
    assert.equal((await (await counts()).json()).activeSessionsCount, 0);
    await pending(admin("deactivate"), false);
    await pending(admin("deactivate"), true);
    console.log("Management session after DB zero blocked the receipt");
    // Exercise the drain independently of the issuance guard. Only the fixture
    // transaction sees enabled=true, and it commits disabled with one residual.
    // No trigger is disabled and the platform never sees an enabled user.
    const residual = async (kind) => {
      await db.query("BEGIN");
      await db.query("UPDATE users SET enabled=true WHERE id=$1", [sub]);
      await insert(kind, sub);
      await db.query("UPDATE users SET enabled=false WHERE id=$1", [sub]);
    };
    for (const kind of kinds) {
      await residual(kind);
      const reading = counts();
      await waitForLock(db, kind, "ShareLock", reading);
      await db.query("COMMIT");
      const v = await (await reading).json();
      assert.equal(v.totalActiveRefreshTokensCount, Number(kind !== "sessions"));
      assert.equal(v.activeSessionsCount, Number(kind === "sessions"));
      assert.equal(v.plainRefreshTokensCount, Number(kind === "refresh_tokens"));
      assert.equal(v.deviceRefreshTokensCount, Number(kind === "refresh_tokens_devices"));
      await pending(admin("deactivate"), false);
      await pending(admin("deactivate"), true);
      // The platform has already sampled zero. Block its node snapshot, then
      // commit a residual while the final identity drain is waiting on its table.
      await platform.query("BEGIN");
      await platform.query("LOCK TABLE api_gateway_nodes IN ROW EXCLUSIVE MODE");
      const waiting = admin("deactivate");
      await waitForLock(platform, "api_gateway_nodes", "ShareLock", waiting);
      await residual(kind);
      await platform.query("COMMIT");
      await waitForLock(db, kind, "ShareLock", waiting);
      await db.query("COMMIT");
      await pending(waiting, false);
      assert.equal((await db.query(`SELECT FROM ${kind} WHERE user_id=$1`, [sub])).rowCount, 1);
      await pending(admin("deactivate"), true);
      assert.deepEqual(await snapshot(), control);
      console.log(kind, "writer drained, late commit observed, retry stable, reactivation denied");
    }
    assert.deepEqual(await total(sub), {
      plain: 0,
      device: 0,
      sessions: 0,
      consent: before.consent,
    });
    assert.deepEqual(await snapshot(), control);
    console.log(
      "Real revocation",
      before,
      "=>",
      await total(sub),
      "control unchanged, Forge pending",
    );
  } finally {
    await Promise.all([platform.end(), db.end(), writer.end()]);
  }
}
