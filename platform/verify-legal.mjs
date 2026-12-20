import { strict as assert } from "node:assert";

// For the disposable verifier only. No network mail or third party processing.
export function reviewed(editor, name) {
  const draft = {
    mode: "default",
    language: "zh-CN",
    facts: {},
    uses: [],
    reviewedFlows: editor.context.flowsDigest,
  };
  for (const [field, label] of editor.editor.fields)
    draft.facts[field] = `${label}已在隔离测试环境核对，无外部数据流`;
  Object.assign(draft.facts, {
    name,
    operator: "隔离环境验收服务",
    support: "help@hotel.localhost",
    privacy: "privacy@hotel.localhost",
  });
  const flow = {};
  for (const [field, label] of editor.editor.process)
    flow[field] = `${label}仅在临时测试期间处理合成数据`;
  draft.uses.push(
    { ...flow, code: "entry", optional: false, onlineDays: 1, archiveDays: 1 },
    { ...flow, code: "extra", optional: true, onlineDays: 1, archiveDays: 2 },
  );
  return draft;
}

export function agreement(record) {
  return { issue: record.digest, informed: record.privacyDigest, accepted: record.agreementDigest };
}

export async function issue(rpc, scope = {}, custom = false) {
  const role = scope.dream ? "studio" : "admin";
  const first = await rpc("legalEditor", scope, role);
  const draft = reviewed(first, role === "studio" ? "书库" : "白日梦酒店");
  if (custom)
    Object.assign(draft, {
      mode: "custom",
      privacy: `${first.editor.template.privacy}\n本次修订隐私说明`,
      terms: `${first.editor.template.terms}\n本次修订协议`,
    });
  await rpc("legalDraft", { ...scope, base: first.base, draft }, role);
  const result = await rpc("legalEditor", scope, role);
  assert.deepEqual(result.preview.missing, []);
  const { snapshot } = result.preview;
  assert.ok(!snapshot.terms.includes("{{") && !snapshot.privacy.includes("{{"));
  assert.equal(snapshot.mode, custom ? "custom" : "default");
  assert.equal(snapshot.terms.includes("本次修订协议"), custom);
  assert.equal(snapshot.privacy.includes("本次修订隐私说明"), custom);
  const request = { ...scope, base: result.base, review: snapshot.digest, confirmed: true };
  await rpc("legalPublish", { ...request, confirmed: false }, role, 409);
  await rpc("legalPublish", { ...request, review: "0".repeat(64) }, role, 409);
  const { published } = await rpc("legalPublish", request, role);
  assert.deepEqual(published, snapshot);
  await rpc("legalPublish", request, role, scope.dream ? 409 : 401);
  return published;
}

export async function verifyLegal({ db, rpc, scope = {} }) {
  const role = scope.dream ? "studio" : "admin";
  await rpc("legalRead", scope, "traveler", 409);
  await rpc("legalEditor", scope, "traveler", scope.dream ? 403 : 409);
  const editor = await rpc("legalEditor", scope, role);
  const draft = reviewed(editor, "测试");
  await rpc(
    "legalDraft",
    { ...scope, base: editor.base, draft: { ...draft, uses: {} } },
    role,
    400,
  );
  draft.facts.privacy = "test@example.org";
  draft.uses[0].onlineDays = 8;
  await rpc("legalDraft", { ...scope, base: editor.base, draft }, role);
  await rpc("legalDraft", { ...scope, base: editor.base, draft }, role, 409);
  const invalid = await rpc("legalEditor", scope, role);
  assert.ok(invalid.preview.missing.length >= 2);
  await rpc("legalPublish", { ...scope, base: invalid.base, confirmed: true }, role, 400);
  const old = await issue(rpc, scope);
  const accept = { ...scope, ...agreement(old) };
  let oldSequence;
  if (!scope.dream) {
    oldSequence = await confirm(db, rpc, old);
    const parallel = await Promise.all(
      Array.from({ length: 4 }, () =>
        rpc("me", { legal: agreement(old) }, "traveler", 200, "alice", undefined, undefined, true),
      ),
    );
    assert.equal(
      parallel.every((row) => row.legalSequence === oldSequence),
      true,
    );
  }
  await rpc("legalAccept", { ...accept, accepted: old.privacyDigest }, "traveler", 400);
  await rpc("legalAccept", { ...accept, issue: "a".repeat(64) }, "traveler", 409);
  const allowed = await rpc("legalAccept", accept);
  assert.deepEqual(allowed, { accepted: true, choices: {} });
  assert.equal((await rpc("legalRead", scope, "traveler", 200, "bob")).state.accepted, false);
  await rpc("legalChoice", { ...accept, purpose: "missing", allow: true }, "traveler", 403);
  assert.equal(
    (await rpc("legalChoice", { ...accept, purpose: "extra", allow: true })).choices.extra,
    true,
  );
  if (scope.dream) {
    assert.equal((await rpc("legalWithdraw", accept)).accepted, false);
  } else {
    const retract = () =>
      rpc(
        "legalWithdraw",
        accept,
        "traveler",
        [200, 401],
        "alice",
        undefined,
        undefined,
        false,
        oldSequence,
      );
    const results = await Promise.all(Array.from({ length: 4 }, retract));
    assert.equal(results.filter((row) => row.accepted === false).length, 1);
    assert.equal(results.filter((row) => row.error === "LEGAL_LOGIN_REQUIRED").length, 3);
    const state = await confirm(db, rpc, old);
    assert.ok(state > oldSequence);
    await rpc(
      "me",
      { legalSequence: state },
      "traveler",
      401,
      "alice",
      undefined,
      undefined,
      false,
      oldSequence,
    );
    await rpc("me", {}, "traveler", 200, "alice", undefined, undefined, false, state);
    console.log(
      "PASS concurrent sign-in, concurrent withdrawal, fresh consent cannot revive previous session",
    );
  }
  assert.equal((await rpc("legalAccept", accept)).choices.extra, false);
  if (scope.dream) {
    await db.query(
      "INSERT INTO net_endpoint(dream,service,layer,urls) VALUES($1,'agreement','studio',ARRAY['https://receiver.localhost/data'])",
      [scope.dream],
    );
    await rpc("legalAccept", accept, "traveler", 409);
    await db.query("DELETE FROM net_endpoint WHERE dream=$1 AND service='agreement'", [
      scope.dream,
    ]);
  } else {
    await db.query("UPDATE push_channel SET enabled=true WHERE channel='system'");
    await rpc("me", {}, "traveler", 409);
    assert.equal((await rpc("me", {}, "admin")).setupOnly, true);
    await db.query("UPDATE push_channel SET enabled=false WHERE channel='system'");
  }
  console.log("PASS newly introduced recipient pauses unreviewed processing", role);
  const latest = await issue(rpc, scope, true);
  assert.equal(latest.prior, old.digest);
  assert.deepEqual(await rpc("legalRead", { ...scope, version: old.digest }), old);
  await rpc("legalRead", { ...scope, version: "0".repeat(64) }, "traveler", 403);
  if (scope.dream) await rpc("legalRead", { version: old.digest }, "traveler", 403);
  assert.equal(latest.revision, old.revision + 1);
  assert.equal((await rpc("legalRead", scope)).state.accepted, false);
  await rpc("legalAccept", accept, "traveler", scope.dream ? 409 : 401);
  if (!scope.dream) await confirm(db, rpc, latest);
  await assert.rejects(
    db.query("UPDATE legal_issue SET digest=digest WHERE digest=$1", [old.digest]),
    /immutable/,
  );
  assert.deepEqual(
    (await db.query("SELECT snapshot FROM legal_issue WHERE digest=$1", [old.digest])).rows[0]
      .snapshot,
    old,
  );
  assert.ok((await rpc("legalAccept", { ...scope, ...agreement(latest) })).accepted);
  console.log("PASS standard/custom, stale, missing, withdrawal, isolation", role);
  return latest;
}

async function confirm(db, rpc, policy) {
  const [account] = (await db.query("SELECT id FROM traveler WHERE subject='alice'")).rows;
  await rpc("me", {}, "traveler", 401);
  const reply = await rpc(
    "me",
    { legal: agreement(policy) },
    "traveler",
    200,
    "alice",
    undefined,
    undefined,
    true,
  );
  assert.equal(reply.id, account.id);
  assert.ok(Number.isSafeInteger(reply.legalSequence) && reply.legalSequence > 0);
  return reply.legalSequence;
}

// Fixture-only adapters. Run after the dedicated first-use and stale version checks,
// inside the verifier's disposable schema. The hotel binary has no test mode.
export const syntheticReceipt = {
  issue: "e".repeat(64),
  informed: "a".repeat(64),
  accepted: "b".repeat(64),
};
export const syntheticPolicy = {
  digest: syntheticReceipt.issue,
  agreementDigest: syntheticReceipt.accepted,
  privacyDigest: syntheticReceipt.informed,
};
export async function readyAccounts(db, fixtures = true) {
  // Existing test account and first published test hotel policy. Transfer tests build
  // their source database offline and carry the same immutable records on takeover.
  await db.query(
    `
 INSERT INTO legal_issue(scope,revision,digest,snapshot,source,reviewer)
 SELECT 'hotel',1,$1,$2::jsonb||jsonb_build_object('context',jsonb_build_object('receivers',legal_receivers('hotel'))),'{}',id FROM traveler
 WHERE operator AND NOT EXISTS(SELECT 1 FROM legal_issue WHERE scope='hotel') LIMIT 1`,
    [syntheticPolicy.digest, syntheticPolicy],
  );
  await db.query(`
 INSERT INTO legal_event(account,issue,action)
 SELECT a.id,p.digest,act FROM traveler a CROSS JOIN
 (SELECT DISTINCT ON (scope) digest FROM legal_issue ORDER BY scope,revision DESC)p
 CROSS JOIN unnest(ARRAY['informed','accepted']) act
 WHERE NOT EXISTS (SELECT 1 FROM legal_event x WHERE x.account=a.id AND x.issue=p.digest)
 `);
  if (!fixtures) return;
  await db.query(`
 CREATE FUNCTION fixture_issue() RETURNS trigger LANGUAGE plpgsql AS $$
 DECLARE issue_key text; subject_scope text;
 BEGIN
  subject_scope:=NEW.dream_id::text||'@'||NEW.digest;
  issue_key:=encode(sha256(convert_to(subject_scope,'UTF8')),'hex');
  INSERT INTO legal_issue(scope,revision,digest,source,reviewer,snapshot)
  SELECT subject_scope,1,issue_key,'{}',d.owner_id,
    jsonb_build_object('instance',i.id,'scope',subject_scope,'digest',issue_key,
     'revision',1,'name',d.title,'date','2000-01-01','operator','隔离环境测试主体',
     'context',jsonb_build_object('receivers',legal_receivers(subject_scope)),
     'privacyDigest',repeat('a',64),'agreementDigest',repeat('b',64),
     'terms','验收环境测试协议','privacy','仅处理合成输入','optional','[]'::jsonb)
  FROM dream d CROSS JOIN hotel_instance i WHERE d.id=NEW.dream_id ON CONFLICT DO NOTHING;
  INSERT INTO legal_event(account,issue,action)
   SELECT id,issue_key,x FROM traveler CROSS JOIN unnest(ARRAY['informed','accepted']) x;
  RETURN NEW;
 END;$$;
 CREATE TRIGGER fixture_issue AFTER INSERT ON edition FOR EACH ROW EXECUTE FUNCTION fixture_issue();
 CREATE FUNCTION fixture_terms() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  INSERT INTO legal_event(account,issue,action)
   SELECT NEW.id,p.digest,act FROM (SELECT DISTINCT ON (scope) digest FROM legal_issue ORDER BY scope,revision DESC)p CROSS JOIN unnest(ARRAY['informed','accepted']) act;
  RETURN NEW;
 END;$$;
 CREATE TRIGGER fixture_terms AFTER INSERT ON traveler FOR EACH ROW EXECUTE FUNCTION fixture_terms();
 -- Disposable suites exercising different network/notification settings also
 -- need a new publication and account decisions for each synthetic recipient.
 CREATE FUNCTION fixture_routes() RETURNS trigger LANGUAGE plpgsql AS $$
 DECLARE old_issue legal_issue; target text; published text; current_routes jsonb;
 BEGIN
  IF TG_TABLE_NAME='push_channel' THEN target:='hotel'; ELSE target:=NEW.dream::text; END IF;
  FOR old_issue IN SELECT DISTINCT ON (scope) * FROM legal_issue WHERE split_part(scope,'@',1)=target ORDER BY scope,revision DESC
  LOOP
   current_routes:=legal_receivers(old_issue.scope);
   IF old_issue.snapshot->'context'->'receivers' @> current_routes THEN CONTINUE; END IF;
   published:=encode(sha256(convert_to(old_issue.digest||current_routes::text,'UTF8')),'hex');
   INSERT INTO legal_issue(scope,revision,digest,prior,snapshot,source,reviewer)
    VALUES(old_issue.scope,old_issue.revision+1,published,old_issue.digest,
     jsonb_set(old_issue.snapshot,'{context,receivers}',current_routes)||jsonb_build_object('digest',published,'revision',old_issue.revision+1,'prior',old_issue.digest),
     old_issue.source,old_issue.reviewer);
   INSERT INTO legal_event(account,issue,action)
    SELECT subject.account,published,decision FROM
    (SELECT DISTINCT ON (account) account,action FROM legal_event WHERE issue=old_issue.digest AND purpose='' AND action<>'informed'
     ORDER BY account,sequence DESC) subject CROSS JOIN unnest(ARRAY['informed','accepted']) decision
    WHERE subject.action='accepted';
  END LOOP;
  RETURN NEW;
 END;$$;
 CREATE TRIGGER fixture_network AFTER INSERT OR UPDATE ON net_endpoint FOR EACH ROW EXECUTE FUNCTION fixture_routes();
 CREATE TRIGGER fixture_connectors AFTER INSERT OR UPDATE ON connector_scope FOR EACH ROW EXECUTE FUNCTION fixture_routes();
 CREATE TRIGGER fixture_push AFTER INSERT OR UPDATE ON push_channel FOR EACH ROW EXECUTE FUNCTION fixture_routes();
 `);
}

export async function verifyRights({ db, rpc, dream }) {
  const result = await db.query(
    "INSERT INTO traveler(subject,name) VALUES ('rights-qa','Rights') RETURNING id",
  );
  const actor = result.rows[0].id;
  await db.query(
    "INSERT INTO member_card(dream,account,member,nickname,joined) VALUES($1,$2,gen_random_uuid(),'Synthetic',true)",
    [dream, actor],
  );
  const call = (data, status = 200, subject = "rights-qa") =>
    rpc("legalRights", data, "traveler", status, subject);
  const admin = (body, status = 200) => rpc("legalRights", body, "admin", status);
  const profile = await call({ op: "export" });
  assert.equal(profile.members[0].nickname, "Synthetic");
  assert.deepEqual(Object.keys(profile).sort(), [
    "decisions",
    "favorites",
    "id",
    "members",
    "name",
  ]);
  await call({ op: "queue" }, 403);
  const request = { op: "request", reason: "Synthetic request", kind: "access" };
  const { id } = await call(request);
  assert.equal((await admin({ op: "queue" })).find((row) => row.id === id).status, "new");
  await call({ op: "cancel", id, revision: 1 }, 403, "bob");
  await admin({ op: "complete", id, revision: 1, response: "Unverified" }, 403);
  await admin({ op: "verify", id, revision: 1, response: "Checked" });
  await admin({ op: "refuse", id, revision: 2, response: "" }, 400);
  await admin({ op: "refuse", id, revision: 2, response: "Explanation and complaint channel" });
  await call({ op: "appeal", id, revision: 3 });
  await admin({ op: "verify", id, revision: 4, response: "Same reviewer" }, 403);
  await call({ op: "cancel", id, revision: 4 });
  await call({ ...request, kind: "close" }, 409);
  const closure = (await call({ ...request, kind: "close", confirm: "close" })).id;
  await admin({ op: "verify", id: closure, revision: 1, response: "Checked" });
  await admin({ op: "complete", id: closure, revision: 2, response: "Not confirmed" }, 409);
  await admin({
    op: "complete",
    id: closure,
    revision: 2,
    response: "Account closed",
    confirm: "close",
  });
  await call({ op: "list" }, 403);
  const states = await db.query(
    "SELECT enabled, EXISTS(SELECT FROM member_card WHERE account=$1) visible, EXISTS(SELECT FROM legal_restriction WHERE account=$1) frozen FROM traveler WHERE id=$1",
    [actor],
  );
  assert.deepEqual(states.rows[0], { enabled: false, visible: false, frozen: true });
  console.log("PASS export, account scope, verify, reason, appeal, dual closure and restriction");
}
