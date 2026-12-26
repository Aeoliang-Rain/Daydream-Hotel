import type {
  ChatRevocationHook,
  DeactivateUserResult,
  ForgeRevocationAdapter,
  ForgeRevocationReceipt,
  IdpRevocationReceipt,
} from "@daydream/contracts";
import { sql } from "drizzle-orm";
import { z } from "zod";
import type { AppConfig } from "../../config.js";
import { type Tx, first, rows } from "../../db/index.js";
import { AppException } from "../../lib/http.js";
import { internalServiceUrl } from "../../lib/internal-url.js";
import { deleteSessionsByUser } from "../../lib/session-cleanup.js";
import { readBounded } from "../../middlewares/boundary.js";
import { closeUserStreams } from "../miniapps/events.js";

type Binding = Pick<
  IdpRevocationReceipt,
  "opId" | "instanceId" | "userId" | "targetUserEpoch" | "oidcIssuer" | "oidcSubject"
>;
type Op = Binding & {
  globalRevocationSeq: string;
  status: "pending" | "completed";
  idpReceipt: IdpRevocationReceipt | null;
  forgeReceipt: ForgeRevocationReceipt | null;
};
const fields = sql`op_id "opId", instance_id "instanceId",user_id "userId",target_user_epoch::text "targetUserEpoch",oidc_issuer "oidcIssuer",oidc_subject "oidcSubject",global_revocation_seq::text "globalRevocationSeq",status,idp_receipt "idpReceipt",forge_receipt "forgeReceipt"`;
function ensure(ok: unknown): asserts ok {
  if (!ok) throw new Error("Unconfirmed revocation");
}
function bound(o: Op): Binding {
  const { opId, instanceId, userId, targetUserEpoch, oidcIssuer, oidcSubject } = o;
  return { opId, instanceId, userId, targetUserEpoch, oidcIssuer, oidcSubject };
}
async function admin(c: AppConfig, path: string, method = "GET", data?: unknown) {
  ensure(c.rauthyAdminKey);
  const url = internalServiceUrl(c.authOrigin, c.authInternalOrigin, c.oidcIssuerUrl + path);
  const r = await fetch(url, {
    method,
    headers: { authorization: `API-Key ${c.rauthyAdminKey}`, "content-type": "application/json" },
    body: JSON.stringify(data),
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  });
  ensure(r.ok);
  return r;
}
async function getUser(c: AppConfig, sub: string) {
  ensure(/^[\w-]+$/.test(sub));
  const res = await admin(c, `users/${sub}`);
  ensure(res.status === 200);
  const u = z.record(z.unknown()).parse(await res.json());
  ensure(u.id === sub && typeof u.enabled === "boolean");
  return u;
}
async function setEnabled(c: AppConfig, sub: string, enabled: boolean) {
  const u = await getUser(c, sub);
  if (u.enabled !== enabled) {
    const {
      email,
      given_name,
      family_name,
      language,
      roles,
      groups,
      email_verified,
      user_expires,
      user_values,
    } = u;
    const response = await admin(c, `users/${sub}`, "PUT", {
      email,
      given_name,
      family_name,
      language,
      roles,
      groups,
      email_verified,
      user_expires,
      user_values,
      enabled,
    });
    await response.body?.cancel();
  }
  ensure((await getUser(c, sub)).enabled === enabled);
}
async function verifyNoSessions(c: AppConfig, sub: string) {
  for (const state of ["Auth", "Init", "LoggedOut", "Unknown"]) {
    const q = new URLSearchParams({ session_state: state });
    const seen = new Set<string>();
    for (;;) {
      const response = await admin(c, `sessions?${q}`);
      const page = await response.json();
      ensure(Array.isArray(page));
      for (const session of page)
        ensure(
          session &&
            typeof session.id === "string" &&
            session.user_id !== sub &&
            (session.user_id == null ? state !== "Auth" : typeof session.user_id === "string"),
        );
      const next = response.headers.get("x-continuation-token");
      if (response.status === 200) {
        ensure(!next);
        break;
      }
      ensure(response.status === 206);
      // The paginated endpoint terminates with an empty 206 and no cursor.
      if (!page.length) {
        ensure(!next);
        break;
      }
      ensure(next && !seen.has(next) && seen.size < 10000);
      seen.add(next);
      q.set("continuation_token", next);
    }
  }
}
export async function revokeIdp(c: AppConfig, b: Binding): Promise<IdpRevocationReceipt> {
  ensure(b.instanceId === c.instanceId && b.oidcIssuer === c.oidcIssuerUrl && c.verifierToken);
  const { oidcSubject: sub } = b;
  await setEnabled(c, sub, false);
  const deletion = await admin(c, `sessions/${sub}`, "DELETE");
  ensure(deletion.status === 200);
  await deletion.body?.cancel();
  return verifyIdp(c, b);
}
async function verifyIdp(c: AppConfig, b: Binding): Promise<IdpRevocationReceipt> {
  ensure(b.instanceId === c.instanceId && b.oidcIssuer === c.oidcIssuerUrl && c.verifierToken);
  const { oidcSubject: sub, ...query } = b;
  const start = Date.now();
  const res = await fetch(
    `${c.verifierUrl}/internal/v1/users/${encodeURIComponent(sub)}/token-counts?${new URLSearchParams(query)}`,
    {
      headers: { authorization: `Bearer ${c.verifierToken}` },
      redirect: "error",
      signal: AbortSignal.timeout(3000),
    },
  );
  ensure(res.status === 200);
  ensure(res.headers.get("content-type")?.split(";")[0] === "application/json");
  const raw = await readBounded(res, 4096);
  const v = z.record(z.unknown()).parse(JSON.parse(raw.toString("utf8")));
  ensure(
    Number.isSafeInteger(v.targetUserEpoch) && String(v.targetUserEpoch) === b.targetUserEpoch,
  );
  ensure(
    Object.entries(b).every(([k, value]) => k === "targetUserEpoch" || v[k] === value) &&
      v.userDisabledInIdp === true &&
      v.activeSessionsCount === 0 &&
      v.plainRefreshTokensCount === 0 &&
      v.deviceRefreshTokensCount === 0 &&
      v.totalActiveRefreshTokensCount === 0,
  );
  ensure(
    typeof v.verifiedAt === "string" &&
      z.string().datetime().safeParse(v.verifiedAt).success &&
      Date.parse(v.verifiedAt) >= start - 5000 &&
      Date.parse(v.verifiedAt) <= Date.now() + 5000,
  );
  // Read the entire management view only after the identity DB drained writers.
  await verifyNoSessions(c, sub);
  ensure((await getUser(c, sub)).enabled === false);
  return {
    ...b,
    revocationMethod: "admin_disable_and_revoke_all_user_sessions_and_tokens",
    userDisabledInIdp: true,
    activeSessionsCount: 0,
    activeRefreshTokensCount: 0,
    verifiedAt: v.verifiedAt,
  };
}

// Lag cursor advancement by 30 seconds so concurrent out-of-order BIGSERIAL
// transactions can never be skipped by a high-watermark cursor.
const CURSOR_SAFETY_LAG_MS = 30_000;

export class Revocations {
  private chat?: ChatRevocationHook<Tx>;
  private disconnect?: (instance: string, uid: string) => Promise<void>;
  private forge?: ForgeRevocationAdapter;
  private safeSeqCursor = 0n;
  private recentAcked = new Map<bigint, number>();

  constructor(
    private db: Tx,
    private c: AppConfig,
  ) {}
  registerChatRevocationHook(
    hook: ChatRevocationHook<Tx>,
    disconnect: (instance: string, uid: string) => Promise<void>,
  ) {
    this.chat = hook;
    this.disconnect = disconnect;
  }
  registerForgeRevocationAdapter(adapter: ForgeRevocationAdapter) {
    this.forge = adapter;
  }
  async start() {
    const { instanceId, nodeId } = this.c;
    this.safeSeqCursor = 0n;
    this.recentAcked.clear();
    await this.db.execute(
      sql`INSERT INTO api_gateway_nodes(instance_id,node_id) VALUES(${instanceId},${nodeId}) ON CONFLICT(instance_id,node_id) DO UPDATE SET deregistered_at=NULL,registered_at=clock_timestamp()`,
    );
    await this.scan();
  }
  async stop() {
    await this.db.execute(
      sql`UPDATE api_gateway_nodes SET deregistered_at=clock_timestamp() WHERE instance_id=${this.c.instanceId} AND node_id=${this.c.nodeId}`,
    );
  }
  private advanceCursor(now: number): void {
    const cutoff = now - CURSOR_SAFETY_LAG_MS;
    for (const [seq, seenAt] of this.recentAcked) {
      if (seenAt <= cutoff) {
        if (seq > this.safeSeqCursor) this.safeSeqCursor = seq;
        this.recentAcked.delete(seq);
      }
    }
  }
  async scan() {
    const { instanceId, nodeId } = this.c;
    for (;;) {
      const missing = await rows<{
        op_id: string;
        user_id: string;
        global_revocation_seq: string;
        created_at: Date | string;
      }>(
        this.db,
        sql`SELECT op.op_id, op.user_id, op.global_revocation_seq::text AS global_revocation_seq, op.created_at
 FROM revocation_operations op
 LEFT JOIN revocation_node_acks ack ON ack.op_id=op.op_id AND ack.node_id=${nodeId}
 WHERE op.instance_id=${instanceId}
   AND op.global_revocation_seq > ${this.safeSeqCursor.toString()}::bigint
   AND ack.op_id IS NULL
 ORDER BY op.global_revocation_seq ASC LIMIT 100`,
      );
      if (!missing.length) {
        this.advanceCursor(Date.now());
        return;
      }
      const now = Date.now();
      for (const op of missing) {
        // Evict both live Chat WebSockets and live MiniApp SSE streams before
        // recording this node's acknowledgement.
        closeUserStreams(op.user_id);
        await this.disconnect?.(instanceId, op.user_id);
        await this.db.execute(sql`INSERT INTO revocation_node_acks(op_id,instance_id,user_id,target_user_epoch,global_revocation_seq,node_id)
 SELECT op_id,instance_id,user_id,target_user_epoch,global_revocation_seq,${nodeId} FROM revocation_operations WHERE op_id=${op.op_id} ON CONFLICT DO NOTHING`);
        const seq = BigInt(op.global_revocation_seq);
        const createdMs = new Date(op.created_at).getTime();
        if (Number.isFinite(createdMs) && createdMs <= now - CURSOR_SAFETY_LAG_MS) {
          if (seq > this.safeSeqCursor) this.safeSeqCursor = seq;
        } else {
          this.recentAcked.set(seq, now);
        }
      }
    }
  }
  async deactivate(userId: string): Promise<DeactivateUserResult> {
    const { instanceId } = this.c;
    const op = await this.db.transaction(async (tx) => {
      const u = await first<{ status: string; authz_revocation_epoch: string }>(
        tx,
        sql`SELECT * FROM users WHERE id=${userId} AND instance_id=${instanceId} FOR UPDATE`,
      );
      if (!u) throw new AppException("RESOURCE_NOT_FOUND", "用户不存在");
      if (u.status === "disabled") {
        const existing = await first<Op>(
          tx,
          sql`SELECT ${fields} FROM revocation_operations WHERE instance_id=${instanceId} AND user_id=${userId} AND target_user_epoch=${u.authz_revocation_epoch}`,
        );
        if (existing) return existing;
      }
      await tx.execute(
        sql`UPDATE users SET status='disabled',authz_revocation_epoch=authz_revocation_epoch+1,last_deactivated_at=clock_timestamp() WHERE id=${userId}`,
      );
      await deleteSessionsByUser(tx, userId);
      const created = await first<Op>(
        tx,
        sql`INSERT INTO revocation_operations(instance_id,user_id,oidc_issuer,oidc_subject,target_user_epoch)
 SELECT instance_id,id,oidc_issuer,oidc_subject,authz_revocation_epoch FROM users WHERE id=${userId} RETURNING ${fields}`,
      );
      ensure(created);
      await this.chat?.onPrincipalRevoked(tx, {
        instanceId,
        userId,
        targetUserEpoch: created.targetUserEpoch,
        deviceId: null,
        reason: "user_deactivated",
      });
      return created;
    });

    // Immediately terminate local SSE streams even if scan() has not registered a node yet.
    closeUserStreams(userId);
    await this.scan().catch(() => undefined);

    // Run outbound IdP and Forge revocation/verification outside any PostgreSQL
    // transaction so row locks and table locks are never held across HTTP calls.
    const { opId, targetUserEpoch, globalRevocationSeq } = op;
    const snapshot = await first<Op>(
      this.db,
      sql`SELECT ${fields} FROM revocation_operations WHERE op_id=${opId}`,
    );
    ensure(snapshot);
    let { idpReceipt, forgeReceipt } = snapshot;
    const b = bound(snapshot);
    if (snapshot.status === "pending") {
      // A pending receipt is only a sample. Detect drift before another DELETE
      // can hide it. A failed sample forces a fresh revocation on the next retry.
      idpReceipt = await (idpReceipt ? verifyIdp : revokeIdp)(this.c, b).catch(() => null);
      if (this.forge) {
        try {
          const v = await this.forge.revokeAndVerifyZero(b);
          ensure(
            v.opId === opId &&
              v.instanceId === instanceId &&
              v.userId === userId &&
              v.targetUserEpoch === targetUserEpoch &&
              v.verifiedRemainingActiveCount === 0,
          );
          for (const count of [
            v.revokedAccessTokens,
            v.revokedOAuthGrants,
            v.revokedWebSessions,
            v.cancelledPendingBuilds,
            v.revokedShortGitCredentials,
          ])
            ensure(Number.isSafeInteger(count) && count >= 0);
          forgeReceipt = v;
        } catch {
          forgeReceipt = null;
        }
      } else forgeReceipt = null;
    }

    return this.db.transaction(async (tx) => {
      const current = await first<Op>(
        tx,
        sql`SELECT ${fields} FROM revocation_operations WHERE op_id=${opId} FOR UPDATE`,
      );
      ensure(current);
      await tx.execute(sql`LOCK TABLE api_gateway_nodes IN SHARE MODE`);
      const acks = await rows<{ node_id: string; acked: boolean }>(
        tx,
        sql`SELECT n.node_id,a.op_id IS NOT NULL acked FROM api_gateway_nodes n LEFT JOIN revocation_node_acks a ON a.op_id=${opId} AND n.node_id=a.node_id WHERE n.instance_id=${instanceId} AND n.deregistered_at IS NULL`,
      );
      const all = acks.length > 0 && acks.every((a) => a.acked);
      // Forge calls and node registration may have blocked after the first read.
      // Re-verify IdP zero-state AFTER acquiring the api_gateway_nodes SHARE
      // lock so residual tokens/sessions committed during node-lock wait can
      // never be missed and persisted as a completed revocation receipt.
      let effectiveIdp = current.status === "completed" ? current.idpReceipt : idpReceipt;
      const effectiveForge = current.status === "completed" ? current.forgeReceipt : forgeReceipt;
      if (current.status === "pending" && effectiveIdp) {
        effectiveIdp = await verifyIdp(this.c, b).catch(() => null);
      }
      const summary = {
        opId,
        instanceId,
        userId,
        targetUserEpoch,
        globalRevocationSeq,
        status: "disabled" as const,
        ackedNodeIds: acks.filter((a) => a.acked).map((a) => a.node_id),
      };
      if (current.status === "pending")
        await tx.execute(
          sql`UPDATE revocation_operations SET idp_receipt=${effectiveIdp ? JSON.stringify(effectiveIdp) : null}::jsonb,forge_receipt=${effectiveForge ? JSON.stringify(effectiveForge) : null}::jsonb,status=${all && effectiveIdp && effectiveForge ? "completed" : "pending"} WHERE op_id=${opId}`,
        );
      if (all && effectiveIdp && effectiveForge)
        return {
          ...summary,
          completed: true as const,
          coordinationState: "completed" as const,
          idpReceipt: effectiveIdp,
          forgeReceipt: effectiveForge,
        };
      return {
        ...summary,
        completed: false as const,
        coordinationState:
          all && effectiveIdp
            ? ("pending_forge_confirmation" as const)
            : ("pending_node_or_idp_ack" as const),
        idpReceipt: effectiveIdp,
        forgeReceipt: effectiveForge,
      };
    });
  }
  async reactivate(userId: string) {
    const u = await first<{ oidc_subject: string; status: string }>(
      this.db,
      sql`SELECT oidc_subject, status FROM users WHERE id=${userId} AND instance_id=${this.c.instanceId}`,
    );
    if (!u) throw new AppException("RESOURCE_NOT_FOUND", "用户不存在");
    if (u.status === "active") return;
    if (
      await first(
        this.db,
        sql`SELECT 1 FROM revocation_operations WHERE user_id=${userId} AND status='pending'`,
      )
    )
      throw new AppException("REVOCATION_INCOMPLETE", "撤权确认未完成");
    try {
      await setEnabled(this.c, u.oidc_subject, true);
    } catch {
      throw new AppException("REVOCATION_INCOMPLETE", "身份源未确认");
    }
    await this.db.transaction(async (tx) => {
      const locked = await first<{ status: string }>(
        tx,
        sql`SELECT status FROM users WHERE id=${userId} AND instance_id=${this.c.instanceId} FOR UPDATE`,
      );
      if (!locked) throw new AppException("RESOURCE_NOT_FOUND", "用户不存在");
      if (locked.status === "active") return;
      if (
        await first(
          tx,
          sql`SELECT 1 FROM revocation_operations WHERE user_id=${userId} AND status='pending'`,
        )
      )
        throw new AppException("REVOCATION_INCOMPLETE", "撤权确认未完成");
      await tx.execute(sql`UPDATE users SET status='active' WHERE id=${userId}`);
    });
  }
}
