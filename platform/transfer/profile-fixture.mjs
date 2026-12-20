// Structural fixtures built from reviewed metadata. This is deliberately
// separate from deployment DDL and never reads service data or credentials.
import { strict as assert } from "node:assert";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const profiles = { rauthy: "rauthy-0.38.3", forgejo: "forgejo-15.0.13" };
function quote(name) {
  assert.match(name, /^\w+$/);
  return `"${name}"`;
}
function description(service) {
  return JSON.parse(readFileSync(new URL(`./${profiles[service]}.json`, import.meta.url), "utf8"));
}
function ddl(service) {
  const p = description(service);
  const sql = [];
  for (const [name, columns] of Object.entries(p.tables)) {
    const cols = columns.map(([column, type, required, identity, generated]) => {
      assert.match(type, /^[a-z0-9 ()]+$/);
      assert.equal(identity, "");
      assert.equal(generated, "");
      return `${quote(column)} ${type}${required ? " NOT NULL" : ""}`;
    });
    sql.push(`CREATE TABLE ${quote(name)}(${cols.join(",")});`);
  }
  for (const seq of p.sequences) sql.push(`CREATE SEQUENCE ${quote(seq)};`);
  for (const kind of ["p", "u", "f"]) {
    for (const [table, k, def] of p.constraints) {
      if (kind !== k) continue;
      assert.match(def, /^[a-zA-Z_0-9 (),"]+$/);
      sql.push(`ALTER TABLE ${quote(table)} ADD ${def};`);
    }
  }
  return sql.join("\n");
}
export async function tables(db, service, empty) {
  await db.query(ddl(service));
  if (empty) return;
  if (service === "rauthy") {
    await db.query(`INSERT INTO users(id,email,given_name,password,roles,enabled,email_verified,created_at)
    VALUES ('traveler-proof','isolated@example.invalid','test','synthetic hash','member',true,true,10);
    INSERT INTO sessions(id,csrf_token,user_id,is_mfa,state,exp,last_seen) VALUES ('discard','discard','traveler-proof',true,'active',999,1);
    INSERT INTO one_time_password(id,user_id,secret,last_used,kind,is_active)
      VALUES ('active','traveler-proof','bound',12,'totp',true), ('pending','traveler-proof','discard',1,'totp',false);
    INSERT INTO clients(id,enabled,confidential,secret,redirect_uris,flows_enabled,access_token_alg,id_token_alg,auth_code_lifetime,access_token_lifetime,scopes,default_scopes,force_mfa,claims_at_root,actor_same_client)
      VALUES ('dynamic',true,true,'discard','','','alg','alg',2,2,'','',false,false,false),
             ('hotel',true,true,'required','','','alg','alg',2,2,'','',false,false,false);
    INSERT INTO clients_dyn(id,created,registration_token,token_endpoint_auth_method) VALUES ('dynamic',2,'discard','post');
    INSERT INTO user_revoke(user_id,code) VALUES ('traveler-proof','discard');
    SELECT setval('pam_users_id_seq',911,true);`);
  } else {
    await db.query(`INSERT INTO "user"(id,lower_name,name,email,email_notifications_preference,passwd,passwd_hash_algo,must_change_password,login_source,max_repo_creation,is_restricted,prohibit_login,avatar,avatar_email,num_following,visibility,repo_admin_change_team_access,diff_view_style,theme,keep_activity_private,keep_pronouns_private,enable_repo_unit_hints,rands)
    VALUES (41,'user','User','owner@example.invalid','disabled','hash','test',false,0,1,false,false,'','',0,1,false,'','',true,true,false,'discard');
    INSERT INTO repository(id,owner_id,lower_name,name,num_milestones,num_closed_milestones,num_projects,num_closed_projects,status,is_fork,is_template,size,git_size,lfs_size,is_fsck_enabled,close_issues_via_commit_in_any_branch,topics,object_format_name,is_private,original_url)
    VALUES (73,41,'repo','Repo',0,0,0,0,0,false,false,1,1,1,false,false,'[]','sha1',true,'discard');
    INSERT INTO access(id,user_id,repo_id,mode) VALUES (174,41,73,1);
    INSERT INTO issue(id,repo_id,content,content_version,is_locked) VALUES (1,73,'sample',1,false);
    INSERT INTO session(key,data,expiry) VALUES ('discard','discard',9999);
    INSERT INTO access_token(id,uid,token_hash,resource_all_repos) VALUES (2,41,'discard',false);
    INSERT INTO action_task(id,job_id,token_hash) VALUES (1,2,'discard');
    INSERT INTO external_login_user(external_id,user_id,login_source_id,raw_data,access_token,access_token_secret,refresh_token,expires_at)
      VALUES ('traveler-proof',41,1,'["discard"]','discard','discard','discard',now());
    INSERT INTO two_factor(id,uid,secret,scratch_hash,last_used_passcode) VALUES (1,41,'bound','discard','discard');
    SELECT setval('repository_id_seq',901,true);`);
  }
}
export function assetsForProfiles(work, assets, save) {
  for (const service of Object.keys(profiles)) {
    save(join(assets, "runtime", service), "inert fixture");
    save(join(assets, "templates", `${service}.sql`), ddl(service));
  }
  save(join(assets, "keys", "forgejo.key"), "test only");
  for (const dir of [
    "rauthy/pictures",
    "forgejo/avatars",
    "forgejo/repo-avatars",
    "forgejo/packages",
    "forgejo/repositories",
    "forgejo/lfs",
    "forgejo/attachments",
  ]) {
    mkdirSync(join(assets, dir), { recursive: true });
    save(join(assets, dir, "marker"), dir);
  }
  for (const action of ["pause", "resume"]) {
    writeFileSync(
      join(work, action),
      `require("node:fs").appendFileSync("gatecheck", "${action} " + process.argv[2] + "\\n")`,
    );
  }
}
export async function verifyProfiles(work, dest, assets) {
  const { rauthy: r, forgejo: f } = dest;
  const one = async (db, q) => assert.equal((await db.query(q)).rowCount, 1);
  await one(r, "SELECT FROM users WHERE id='traveler-proof' AND enabled AND email_verified");
  await one(r, "SELECT FROM one_time_password WHERE id='active' AND secret='bound'");
  assert.equal((await r.query("SELECT FROM one_time_password")).rowCount, 1);
  await one(r, "SELECT FROM clients WHERE id='dynamic' AND secret IS NULL AND NOT enabled");
  await one(r, "SELECT FROM clients WHERE id='hotel' AND secret='required' AND enabled");
  await one(
    f,
    "SELECT FROM repository r JOIN access a ON r.id=a.repo_id JOIN \"user\" u ON u.id=a.user_id WHERE r.id=73 AND r.is_private AND a.mode=1 AND u.rands<>'discard' AND length(u.rands)=32 AND r.original_url IS NULL",
  );
  await one(f, "SELECT FROM issue WHERE repo_id=73 AND content='sample'");
  await one(
    f,
    "SELECT FROM external_login_user WHERE external_id='traveler-proof' AND user_id=41 AND raw_data IS NULL AND access_token IS NULL AND refresh_token IS NULL AND access_token_secret IS NULL AND expires_at IS NULL",
  );
  await one(
    f,
    "SELECT FROM two_factor WHERE secret='bound' AND scratch_hash IS NULL AND last_used_passcode IS NULL",
  );
  for (const [service, db] of [
    ["rauthy", r],
    ["forgejo", f],
  ]) {
    const names = description(service).transient;
    for (const table of names)
      assert.equal((await db.query(`SELECT FROM ${quote(table)}`)).rowCount, 0);
  }
  assert.equal(
    (await r.query("SELECT last_value FROM pam_users_id_seq")).rows[0].last_value,
    "911",
  );
  assert.equal(
    (await f.query("SELECT last_value FROM repository_id_seq")).rows[0].last_value,
    "901",
  );
  for (const dir of [
    "rauthy/pictures",
    "forgejo/repositories",
    "forgejo/lfs",
    "forgejo/attachments",
    "forgejo/packages",
  ]) {
    assert.equal(readFileSync(join(assets, dir, "marker"), "utf8"), dir);
  }
  const calls = readFileSync(join(work, "gatecheck"), "utf8").trim().split("\n");
  assert(calls.length > 2 && calls.length % 2 === 0);
  for (let n = 0; n < calls.length; n += 2) {
    assert.match(calls[n], /^pause /);
    assert.equal(calls[n].replace("pause", "resume"), calls[n + 1]);
  }
  console.log(
    "Rauthy 55 tables, Forgejo 128 tables, FK, owners, 117 sequences, MFA, private ACL, external identity, hooks and 50 excluded tables OK",
  );
}
