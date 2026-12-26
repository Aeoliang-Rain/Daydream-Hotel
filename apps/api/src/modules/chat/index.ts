import type { KeyTransparencyLogEntry, SealedEpochSenderKeyEnvelope } from "@daydream/contracts";
import { sql } from "drizzle-orm";
import { getCookie } from "hono/cookie";
import { z } from "zod";
import type { AppConfig } from "../../config.js";
import type { AppDatabase } from "../../db/index.js";
import { mac, matches, nativeMarker, sessionCookie } from "../../lib/auth.js";
import { ok } from "../../lib/http.js";
import { createOpenApiRouter } from "../../lib/openapi.js";
import { createRawResponse } from "../../lib/response.js";
import { requireAuthUser } from "../../middlewares/auth-guard.js";
import { claim, deliver, register, remaining, seq, uuid } from "./keys.js";
import { detach, download, reclaimProvider, recoverWrites, upload } from "./media.js";
import { events, history, mutate, recalibrate, send, snapshot } from "./messages.js";
import {
  type Actor,
  ChatError,
  type Services,
  type State,
  type Tx,
  active,
  expired,
  requireThat,
  revocationHook,
  rotate,
  rows,
  state,
} from "./state.js";
import { challenge, listRequests, manage, trusted } from "./trust.js";

const MAX_PUBLISHED_BACKUPS_PER_USER = 4;

export function mountChat(db: AppDatabase, config: AppConfig, services?: Services) {
  const router = createOpenApiRouter();
  if (services) {
    services.registerChatRevocationHook(revocationHook);
    services.quota.registerChatReclaimProvider(reclaimProvider(services.quota));
  }
  router.all("/*", async (c) => {
    try {
      const user = requireAuthUser(c);
      const session = c.get("session");
      requireThat(services, 503, "CHAT_UNAVAILABLE");
      const { instanceId: i, quota: q } = services;
      const a: Actor = { instance: i, user: user.id, admin: user.role === "admin" };
      const req = c.req.raw;
      const url = new URL(req.url);
      requireThat(
        !url.search &&
          !req.headers.has("x-daydream-caller-scope") &&
          !req.headers.has("x-daydream-sandbox-gen"),
        403,
        "FORBIDDEN_ROLE",
      );
      const origin = req.headers.get("origin");
      requireThat(session, 403, "FORBIDDEN_ROLE");
      const activeSession = session;
      const tag = mac(config.authSecret, `chat-trust:${activeSession.id}`);
      const isNative = activeSession.channel === "native_rust";
      const browserContextFree = ![...req.headers.keys()].some((name) => {
        const key = name.toLowerCase();
        return (
          key === "cookie" || key === "origin" || key === "referer" || key.startsWith("sec-fetch-")
        );
      });
      let csrf: string | null = null;
      if (isNative) {
        requireThat(nativeMarker(req.headers) && browserContextFree, 403, "FORBIDDEN_ROLE");
      } else {
        requireThat(
          activeSession.channel === "web_cookie" &&
            !config.singleOriginNative &&
            !req.headers.has("authorization") &&
            (!origin || origin === config.appOrigin),
          403,
          "FORBIDDEN_ROLE",
        );
        const token = getCookie(c, sessionCookie);
        requireThat(token, 403, "FORBIDDEN_ROLE");
        csrf = mac(config.authSecret, `csrf:${token}`);
      }
      const write = <T>(f: (tx: Tx, s: State) => Promise<T>) =>
        db.transaction(async (tx) => {
          const s = await state(tx, i);
          await active(tx, a);
          return f(tx, s);
        });
      const withActive = <T>(f: (tx: Tx) => Promise<T>) =>
        db.transaction(async (tx) => {
          await active(tx, a);
          return f(tx);
        });
      const path = url.pathname.slice("/api/v1/chat/".length);
      const [kind, id, action, tail, extra] = path.split("/");
      if (req.method === "GET") {
        if (path === "session") {
          // Fast read-only path: only acquire chat_instance_state FOR UPDATE
          // if the instance row has not been initialized yet or the epoch is due.
          const currentRows = await rows<State>(
            db,
            sql`select instance_id as instance,active_channel_epoch_id::text as epoch,active_roster_version::text as roster,last_event_seq::text as seq,latest_kt_seq::text as kt,latest_kt_entry_sha256 as digest
 from chat_instance_state where instance_id=${i}`,
          );
          const current = currentRows[0];
          let needsRotate = !current;
          if (current) {
            await active(db as unknown as Tx, a);
            needsRotate = await expired(db as unknown as Tx, current);
          }
          if (needsRotate) {
            await write(async (tx, s) => {
              if (await expired(tx, s)) await rotate(tx, s, false);
            });
          }
          const historyKeyTag = mac(config.authSecret, `chat-history:${activeSession.id}`);
          return ok(c, {
            instanceId: i,
            userId: user.id,
            admin: a.admin,
            historyKeyTag,
            csrf: isNative ? null : csrf,
          });
        }
        if (path === "trust" || path === "trust/recovery")
          return ok(
            c,
            await withActive((tx) => listRequests(tx, a, tag, path === "trust/recovery")),
          );
        const bound = await db.transaction((tx) => trusted(tx, a, tag));
        requireThat(bound, 403, "RECIPIENT_REVOKED");
        if (path === "trust/bound") return ok(c, { deviceId: bound });
        if (path === "recalibrate") return ok(c, await recalibrate(db, a));
        if (kind === "events" && !action) return ok(c, await events(db, a, seq.parse(id)));
        if (kind === "transparency" && !action) {
          const entries = await rows<{ entry: KeyTransparencyLogEntry }>(
            db,
            sql`select entry from chat_key_transparency_log where instance_id=${i} and kt_seq>${seq.parse(id)} order by kt_seq limit 512`,
          );
          return ok(
            c,
            entries.map((x) => x.entry),
          );
        }
        if (kind === "media" && (action === "original" || action === "thumbnail") && !tail) {
          const res = await download(
            db,
            a,
            uuid.parse(id),
            action === "thumbnail",
            q,
            config.uploadDir,
            req.signal,
          );
          return createRawResponse(c, res.body, {
            status: res.status,
            headers: res.headers,
          });
        }
        if (kind === "devices" && action === "mailbox" && !extra) {
          const since = tail && seq.parse(tail);
          const device = uuid.parse(id);
          requireThat(device === bound, 403, "RECIPIENT_REVOKED");
          return ok(
            c,
            await db.transaction(async (tx) => {
              const s = await state(tx, i, false);
              requireThat(
                (
                  await rows(
                    tx,
                    sql`select 1 from chat_device_keys where instance_id=${i} and user_id=${a.user} and device_id=${device} and revoked_at is null`,
                  )
                ).length,
                403,
                "RECIPIENT_REVOKED",
              );
              const incoming = await rows<{ envelope: SealedEpochSenderKeyEnvelope }>(
                tx,
                sql`select envelope from chat_epoch_sender_keys where instance_id=${i} and channel_epoch_id=${s.epoch} and recipient_device_id=${device}`,
              );
              // Only the original, still-authorized recipient can finish pending messages.
              // Limit handoff to senders in the same bounded window as recalibration.
              const closing =
                since && BigInt(since) < BigInt(s.epoch)
                  ? await rows<{
                      epoch: string;
                      roster: string;
                      incoming: SealedEpochSenderKeyEnvelope[];
                    }>(
                      tx,
                      sql`with recent as (
                      select channel_epoch_id,sender_device_id,lifecycle_state from chat_messages
                      where instance_id=${i} order by event_seq desc limit 100
                    )
                    select k.channel_epoch_id::text as epoch,e.roster_version::text as roster,
                           jsonb_agg(k.envelope) as incoming
                    from chat_epoch_sender_keys k join chat_channel_epochs e using(instance_id,channel_epoch_id)
                    where k.instance_id=${i} and k.recipient_device_id=${device}
                      and k.channel_epoch_id>=${since} and k.channel_epoch_id<${s.epoch}
                      and exists (select 1 from recent r where r.channel_epoch_id=k.channel_epoch_id
                        and r.sender_device_id=k.sender_device_id and r.lifecycle_state='active')
                    group by k.channel_epoch_id,e.roster_version order by k.channel_epoch_id`,
                    )
                  : [];
              const sent = await rows<{ id: string }>(
                tx,
                sql`select recipient_device_id as id from chat_epoch_sender_keys where instance_id=${i} and channel_epoch_id=${s.epoch} and sender_device_id=${device}`,
              );
              return {
                epoch: s.epoch,
                roster: s.roster,
                remaining: await remaining(tx, i, device),
                closing,
                incoming: incoming.map((x) => x.envelope),
                sent: sent.map((x) => x.id),
              };
            }, snapshot),
          );
        }
        if (path === "backups") {
          return ok(
            c,
            await rows(
              db,
              sql`select archive_id as "archiveId", encrypted_archive as ciphertext, created_at as "createdAt"
                from chat_encrypted_key_backups where instance_id=${i} and user_id=${a.user} and part=0
                order by publication_order desc limit 10`,
            ),
          );
        }
        if (kind === "backups" && id && !action) {
          return ok(
            c,
            await rows(
              db,
              sql`select part,encrypted_archive as ciphertext from chat_encrypted_key_backups b
            where instance_id=${i} and user_id=${a.user} and archive_id=${uuid.parse(id)} and part>0
            and exists(select 1 from chat_encrypted_key_backups h where h.instance_id=b.instance_id
              and h.user_id=b.user_id and h.archive_id=b.archive_id and h.part=0) order by part`,
            ),
          );
        }
        throw new ChatError(404, "RESOURCE_NOT_FOUND");
      }
      requireThat(req.method === "POST", 403, "FORBIDDEN_ROLE");
      if (isNative) {
        requireThat(nativeMarker(req.headers) && browserContextFree, 403, "FORBIDDEN_ROLE");
      } else {
        requireThat(
          csrf !== null &&
            origin === config.appOrigin &&
            matches(csrf, req.headers.get("X-Daydream-CSRF") ?? ""),
          403,
          "FORBIDDEN_ROLE",
        );
      }
      if (path === "trust/challenge") return ok(c, await withActive((tx) => challenge(tx, a, tag)));
      if (path === "trust") {
        requireThat(req.headers.get("content-type")?.split(";")[0] === "application/json");
        const input: unknown = await req.json();
        return ok(c, await write((tx, s) => manage(tx, a, s, tag, input)));
      }
      const bound = await db.transaction((tx) => trusted(tx, a, tag));
      requireThat(bound, 403, "RECIPIENT_REVOKED");
      if (path === "media/upload") {
        const response = await upload(db, a, req, config.uploadDir, q);
        return ok(c, response);
      }
      requireThat(req.headers.get("content-type")?.split(";")[0] === "application/json");
      const data: unknown = await req.json();
      if (path === "history") return ok(c, await history(db, a, data));
      if (path === "prekeys") {
        requireThat((data as { deviceId?: string })?.deviceId === bound, 403, "FORBIDDEN_ROLE");
        return ok(c, await write((tx, s) => register(tx, a, s, data, false)));
      }
      if (path === "prekeys/claim") {
        c.get("routeLimits")?.chatPrekeyClaimLimiter.consume(a.user);
        return ok(
          c,
          await write((tx, s) =>
            claim(tx, a, s, data, { deduplicate: true, expectedSenderDeviceId: bound }),
          ),
        );
      }
      if (path === "sender-keys") return ok(c, await write((tx, s) => deliver(tx, a, s, data)));
      if (path === "messages") return ok(c, await write((tx, s) => send(tx, a, s, data, services)));
      if (path === "backups") {
        c.get("routeLimits")?.chatBackupLimiter.consume(a.user);
        const input = z
          .object({
            archiveId: uuid,
            part: z.number().int().min(0).max(25),
            parts: z.number().int().min(1).max(25).optional(),
            ciphertext: z
              .string()
              .min(60)
              .max(250000)
              .regex(/^[\w+/]+=*$/),
          })
          .strict()
          .parse(data);
        await withActive(async (tx) => {
          // Serialize per-user backup quota enforcement without locking chat_instance_state.
          await tx.execute(
            sql`select pg_advisory_xact_lock(hashtextextended('chat-backup:' || ${i} || ':' || ${a.user}, 0))`,
          );
          // Part zero is the immutable encrypted manifest. Staging rows alone never publish a batch.
          const stored = await rows<{ part: number }>(
            tx,
            sql`select part from chat_encrypted_key_backups
            where instance_id=${i} and user_id=${a.user} and archive_id=${input.archiveId} order by part`,
          );
          requireThat(!stored.some((row) => row.part === 0), 409, "CONFLICT_VERSION");
          if (input.part === 0) {
            requireThat(
              stored.length === input.parts && stored.every((row, n) => row.part === n + 1),
              409,
              "CONFLICT_VERSION",
            );
          } else {
            requireThat(input.parts === undefined);
            // Keep at most 1 unpublished staged archive per user by pruning older abandoned drafts.
            if (stored.length === 0) {
              await tx.execute(sql`delete from chat_encrypted_key_backups b
                where b.instance_id=${i} and b.user_id=${a.user} and b.archive_id<>${input.archiveId} and b.part>0
                  and not exists(select 1 from chat_encrypted_key_backups h
                    where h.instance_id=b.instance_id and h.user_id=b.user_id and h.archive_id=b.archive_id and h.part=0)`);
            }
          }
          await tx.execute(sql`insert into chat_encrypted_key_backups(instance_id,user_id,archive_id,part,encrypted_archive)
            values(${i},${a.user},${input.archiveId},${input.part},${input.ciphertext})`);
          if (input.part === 0) {
            // Retain only the latest N published archives per user atomically.
            await tx.execute(sql`delete from chat_encrypted_key_backups
              where instance_id=${i} and user_id=${a.user}
                and archive_id in (
                  select archive_id from chat_encrypted_key_backups
                  where instance_id=${i} and user_id=${a.user} and part=0
                  order by publication_order desc
                  offset ${MAX_PUBLISHED_BACKUPS_PER_USER}
                )`);
          }
        });
        return ok(c, { saved: true });
      }
      requireThat(!tail && !extra && action && id, 404, "RESOURCE_NOT_FOUND");
      uuid.parse(id);
      if (
        (kind === "cards" && action === "launch-check") ||
        (kind === "messages" && ["pin", "star", "recall", "delete"].includes(action))
      ) {
        const result = await write((tx, s) => mutate(tx, a, s, id, action, data, services));
        if ("pending" in result && result.pending) {
          await Promise.all(result.pending.map((blob) => q.confirmPhysicalUnlinkAndRelease(blob)));
          return ok(c, {});
        }
        return ok(c, result);
      }
      throw new ChatError(404, "RESOURCE_NOT_FOUND");
    } catch (error) {
      const fault = (error as { code?: string }).code;
      if (fault === "THUMBNAIL_QUOTA_EXCEEDED" || fault === "INSUFFICIENT_STORAGE")
        return c.json({ ok: false, error: { code: fault, message: fault } }, 507);
      if (error instanceof ChatError)
        return c.json(
          { ok: false, error: { code: error.code, message: error.code } },
          error.status,
        );
      if (error instanceof z.ZodError || error instanceof SyntaxError)
        return c.json(
          { ok: false, error: { code: "VALIDATION_FAILED", message: "请求格式无效" } },
          400,
        );
      if ((error as { cause?: { code?: string } })?.cause?.code === "23505")
        return c.json({ ok: false, error: { code: "DUPLICATE_ENTRY", message: "重复记录" } }, 409);
      throw error;
    }
  });
  return router;
}

export async function maintain(db: AppDatabase, services: Services, uploadDir?: string) {
  const { instanceId: i, quota: q } = services;
  const pending = await db.transaction(async (tx) => {
    const s = await state(tx, i);
    if (await expired(tx, s)) await rotate(tx, s, false);
    await tx.execute(sql`delete from chat_encrypted_key_backups b where b.instance_id=${i}
      and b.part>0 and b.created_at < now()-interval '24 hours'
      and not exists(select 1 from chat_encrypted_key_backups h where h.instance_id=b.instance_id
        and h.user_id=b.user_id and h.archive_id=b.archive_id and h.part=0)`);
    await tx.execute(
      sql`delete from chat_device_challenges where instance_id=${i} and expires_at <= clock_timestamp()`,
    );
    if (uploadDir) await recoverWrites(tx, i, uploadDir, q);
    return detach(tx, i, q);
  });
  for (const blob of pending) await q.confirmPhysicalUnlinkAndRelease(blob);
  await q.reclaimChatMediaIfNeeded(i);
}
