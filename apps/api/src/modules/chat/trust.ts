import { sql } from "drizzle-orm";
import { z } from "zod";
import { register, uuid } from "./keys.js";
import {
  type Actor,
  type State,
  type Tx,
  active,
  binary,
  jcs,
  lockDevice,
  requireThat,
  revocationHook,
  rows,
  signature,
  state,
} from "./state.js";

const identity = z
  .object({
    deviceId: uuid,
    identityDhPubKeyBase64: z.string().length(44),
    identitySignPubKeyBase64: z.string().length(44),
  })
  .strict();
const request = z
  .object({
    nonce: uuid,
    device: identity,
    signature: z.string().length(88),
    operation: z.enum([
      "join",
      "resume",
      "cancel",
      "recover",
      "approve",
      "deny",
      "reset",
      "decline",
      "revoke",
    ]),
    target: z.string().max(1200),
    bundle: z.unknown().optional(),
  })
  .strict();
type Public = z.infer<typeof identity>;
type Application = {
  id: string;
  userId: string;
  deviceId: string;
  identity: Public;
  status: string;
  createdAt: string;
  expiresAt: string;
  changedAt: string;
};
const columns = sql`id,user_id as "userId",device_id as "deviceId",identity,status,created_at as "createdAt",expires_at as "expiresAt",changed_at as "changedAt"`;
const deny = (ok: unknown) => requireThat(ok, 403, "FORBIDDEN_ROLE");
export async function trusted(tx: Tx, a: Actor, tag: string) {
  const [row] = await rows<{ id: string }>(
    tx,
    sql`select d.device_id as id from chat_trusted_sessions t join chat_device_keys d using(instance_id,user_id,device_id)
 where t.session_tag=${tag} and t.instance_id=${a.instance} and t.user_id=${a.user} and d.revoked_at is null`,
  );
  return row?.id;
}
export async function challenge(tx: Tx, a: Actor, tag: string) {
  await tx.execute(sql`delete from chat_device_challenges where expires_at<=now()`);
  const [row] = await rows<{ nonce: string }>(
    tx,
    sql`insert into chat_device_challenges(instance_id,user_id,session_tag)
 select ${a.instance},${a.user},${tag} where (select count(*) from chat_device_challenges where session_tag=${tag}) < 32 returning nonce`,
  );
  requireThat(row, 429, "RATE_LIMITED");
  return row;
}
export async function listRequests(tx: Tx, a: Actor, tag: string, admin: boolean) {
  deny(await trusted(tx, a, tag));
  if (admin) deny(a.admin);
  return rows<Application>(
    tx,
    sql`select ${columns} from chat_device_requests where instance_id=${a.instance} and
 ${admin ? sql`status='recovery' and user_id<>${a.user} and expires_at>now()` : sql`user_id=${a.user} and (expires_at>now() or status in ('registered','revoked','denied'))`}
 order by changed_at desc limit 32`,
  );
}
export async function manage(tx: Tx, a: Actor, s: State, tag: string, data: unknown) {
  const { nonce, device, operation, target, signature: sig, bundle } = request.parse(data);
  const { instance: i, user: u } = a;
  const d = device.deviceId;
  const [token] = await rows(
    tx,
    sql`delete from chat_device_challenges where instance_id=${i} and user_id=${u}
 and session_tag=${tag} and nonce=${nonce} and expires_at>clock_timestamp() returning nonce`,
  );
  deny(token);
  const payload = { instanceId: i, userId: u, nonce, device, operation, target };
  signature(device.identitySignPubKeyBase64, "trust", payload, sig);
  deny(binary(device.identityDhPubKeyBase64, 32).some(Boolean));
  const [known] = await rows<{ userId: string; dh: string; pk: string; revoked: boolean }>(
    tx,
    sql`select user_id as "userId",identity_dh_pub_key_base64 dh,identity_sign_pub_key_base64 pk,revoked_at is not null revoked from chat_device_keys where instance_id=${i} and device_id=${d}`,
  );
  const matches =
    known?.userId === u &&
    known.dh === device.identityDhPubKeyBase64 &&
    known.pk === device.identitySignPubKeyBase64;
  const bind = async () => {
    await tx.execute(
      sql`insert into chat_trusted_sessions values(${tag},${i},${u},${d}) on conflict(session_tag) do update set device_id=excluded.device_id`,
    );
    return { status: "trusted" };
  };
  if (operation === "resume" || operation === "join") {
    if (known) {
      deny(matches);
      if (known.revoked) return { status: "revoked" };
      return bind();
    }
    const [existing] = await rows(
      tx,
      sql`select 1 from chat_device_keys where instance_id=${i} and user_id=${u} limit 1`,
    );
    if (!existing) {
      if (!bundle) return { status: "enroll" };
      await register(tx, a, s, { ...device, preKeys: bundle }, true);
      return bind();
    }
    await tx.execute(
      sql`update chat_device_requests set status='cancelled',changed_at=clock_timestamp() where instance_id=${i} and user_id=${u} and expires_at<=now() and status in ('pending','recovery','approved')`,
    );
    const [prior] = await rows<Application & { decided_by: string | null; signer: string | null }>(
      tx,
      sql`select ${columns},decided_by,signer from chat_device_requests where instance_id=${i} and device_id=${d} and expires_at>now() order by created_at desc limit 1`,
    );
    if (prior) {
      deny(prior.userId === u && jcs(prior.identity) === jcs(device));
      if (prior.status === "approved") {
        if (!bundle) return { status: "enroll" };
        // Re-check the signer at consumption. An expired approval cannot orphan the account.
        if (prior.decided_by === null && prior.signer === null) {
          const [receipt] = await rows(
            tx,
            sql`update chat_local_recoveries set consumed_at=clock_timestamp()
where request_id=${prior.id} and instance_id=${i} and user_id=${u} and device_id=${d}
and identity=${JSON.stringify(device)}::jsonb and consumed_at is null returning request_id`,
          );
          deny(receipt);
        } else {
          requireThat(prior.signer && prior.decided_by, 403, "FORBIDDEN_ROLE");
          const approver = { instance: i, user: prior.decided_by, admin: false };
          await active(tx, approver);
          deny(approver.user === u || approver.admin);
          await lockDevice(tx, i, prior.signer, prior.decided_by);
        }
        if (prior.decided_by !== u) {
          const all = await rows<{ id: string }>(
            tx,
            sql`select device_id as id from chat_device_keys where instance_id=${i} and user_id=${u} and revoked_at is null`,
          );
          for (const item of all)
            await revocationHook.onPrincipalRevoked(tx, {
              instanceId: i,
              userId: u,
              deviceId: item.id,
              reason: "device_revoked",
              targetUserEpoch: "0",
            });
          await tx.execute(
            sql`update chat_device_requests set status='cancelled',changed_at=clock_timestamp() where instance_id=${i} and user_id=${u} and status in ('pending','recovery','approved')`,
          );
          await tx.execute(
            sql`delete from chat_trusted_sessions where instance_id=${i} and user_id=${u}`,
          );
        }

        const current = await state(tx, i);
        await register(tx, a, current, { ...device, preKeys: bundle }, true);
        await tx.execute(
          sql`update chat_device_requests set status='registered',changed_at=clock_timestamp() where id=${prior.id}`,
        );
        return bind();
      }
      if (prior.status === "pending" || prior.status === "recovery" || operation === "resume")
        return prior;
    }
    if (operation !== "join") return { status: "new" };
    const [created] = await rows<Application>(
      tx,
      sql`insert into chat_device_requests(instance_id,user_id,device_id,identity,session_tag,status)
 select ${i},${u},${d},${JSON.stringify(device)}::jsonb,${tag},'pending'
 where (select count(*) from chat_device_requests where instance_id=${i} and user_id=${u} and created_at>now()-interval '15 minutes')<12 returning ${columns}`,
    );
    requireThat(created, 429, "RATE_LIMITED");
    return created;
  }
  if (operation === "cancel" || operation === "recover") {
    const [row] = await rows<Application>(
      tx,
      sql`update chat_device_requests set status=${operation === "cancel" ? "cancelled" : "recovery"},changed_at=clock_timestamp()
 where instance_id=${i} and user_id=${u} and device_id=${d} and identity=${JSON.stringify(device)}::jsonb and id=${uuid.parse(target)} and expires_at>now() and status in ('pending','recovery') returning ${columns}`,
    );
    deny(row);
    return row;
  }
  deny(matches && !known?.revoked && (await trusted(tx, a, tag)) === d);
  if (operation === "revoke") {
    const id = uuid.parse(target);
    await lockDevice(tx, i, id, u);
    // manage runs under the instance state FOR UPDATE lock, also held across
    // enrollment and rotation. Two concurrent revocations cannot both pass.
    const [remaining] = await rows(
      tx,
      sql`select 1 from chat_device_keys where instance_id=${i}
      and user_id=${u} and device_id<>${id} and revoked_at is null limit 1`,
    );
    requireThat(remaining, 409, "CONFLICT_VERSION");
    await revocationHook.onPrincipalRevoked(tx, {
      instanceId: i,
      userId: u,
      deviceId: id,
      reason: "device_revoked",
      targetUserEpoch: "0",
    });
    await tx.execute(sql`insert into chat_device_requests(instance_id,user_id,device_id,identity,session_tag,status,decided_by,signer,proof)
 values(${i},${u},${id},'{}',${tag},'revoked',${u},${d},${JSON.stringify({ payload, sig })})`);
    return { status: "revoked" };
  }
  const admin = operation === "reset" || operation === "decline";
  const id = uuid.parse(target.split(":")[0]);
  const [r] = await rows<Application>(
    tx,
    sql`select ${columns} from chat_device_requests where id=${id} and instance_id=${i} and expires_at>clock_timestamp() for update`,
  );
  requireThat(r && r.status === (admin ? "recovery" : "pending"), 409, "CONFLICT_VERSION");
  deny(target === `${r.id}:${jcs(r.identity)}` && d !== r.deviceId);
  deny(admin ? a.admin && r.userId !== u : r.userId === u);
  const owner = { instance: i, user: r.userId, admin: false };
  await active(tx, owner);
  const status = operation === "deny" || operation === "decline" ? "denied" : "approved";
  await tx.execute(
    sql`update chat_device_requests set status=${status},decided_by=${u},signer=${d},proof=${JSON.stringify({ payload, sig })},changed_at=clock_timestamp() where id=${id}`,
  );
  return { status };
}
