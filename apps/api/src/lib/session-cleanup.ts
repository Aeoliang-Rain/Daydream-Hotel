import { sql } from "drizzle-orm";
import type { AppDatabase, Tx } from "../db/index.js";
import { rows } from "../db/index.js";

/**
 * Session removal and Forgejo window-ticket cleanup share one transaction.
 * The schema foreign keys also cascade, but deleting explicitly keeps the
 * cleanup correct for databases whose migration predates the cascade change.
 */
export async function deleteSessionByDigest(tx: Tx, tokenDigest: string): Promise<string | null> {
  await tx.execute(
    sql`DELETE FROM forge_window_tickets WHERE session_id IN (SELECT id FROM sessions WHERE token_digest = ${tokenDigest})`,
  );
  const removed = await rows<{ id: string }>(
    tx,
    sql`DELETE FROM sessions WHERE token_digest = ${tokenDigest} RETURNING id::text AS id`,
  );
  return removed[0]?.id ?? null;
}

export async function deleteSessionById(tx: Tx, sessionId: string): Promise<void> {
  await tx.execute(sql`DELETE FROM forge_window_tickets WHERE session_id = ${sessionId}`);
  await tx.execute(sql`DELETE FROM sessions WHERE id = ${sessionId}`);
}

export async function deleteSessionsByUser(tx: Tx, userId: string): Promise<void> {
  await tx.execute(
    sql`DELETE FROM forge_window_tickets WHERE session_id IN (SELECT id FROM sessions WHERE user_id = ${userId})`,
  );
  await tx.execute(sql`DELETE FROM sessions WHERE user_id = ${userId}`);
}

export interface ExpiredAuthCleanupCounts {
  oidcTransactions: number;
  consumedNativeProofs: number;
  expiredSessions: number;
  expiredWindowTickets: number;
}

/**
 * Bounded periodic sweep removing expired auth/session artifacts so
 * `oidc_transactions`, `consumed_native_oidc_proofs`, `sessions`, and
 * `forge_window_tickets` do not grow without bound.
 */
export async function cleanupExpiredAuthArtifacts(
  db: AppDatabase,
  instanceId: string,
  batchLimit = 500,
): Promise<ExpiredAuthCleanupCounts> {
  const limit = Math.min(2000, Math.max(1, batchLimit));
  const [oidcRows, proofRows, ticketRows, sessionRows] = await Promise.all([
    rows<{ state_digest: string }>(
      db,
      sql`WITH stale AS (
        SELECT state_digest FROM oidc_transactions
        WHERE instance_id = ${instanceId} AND expires_at <= clock_timestamp()
        ORDER BY expires_at ASC LIMIT ${limit}
      )
      DELETE FROM oidc_transactions
      WHERE state_digest IN (SELECT state_digest FROM stale)
      RETURNING state_digest`,
    ),
    rows<{ proof_digest: string }>(
      db,
      sql`WITH stale AS (
        SELECT proof_digest FROM consumed_native_oidc_proofs
        WHERE instance_id = ${instanceId} AND expires_at <= clock_timestamp()
        ORDER BY expires_at ASC LIMIT ${limit}
      )
      DELETE FROM consumed_native_oidc_proofs
      WHERE instance_id = ${instanceId} AND proof_digest IN (SELECT proof_digest FROM stale)
      RETURNING proof_digest`,
    ),
    rows<{ ticket_hash: string }>(
      db,
      sql`WITH stale AS (
        SELECT ticket_hash FROM forge_window_tickets
        WHERE instance_id = ${instanceId} AND expires_at <= clock_timestamp()
        LIMIT ${limit}
      )
      DELETE FROM forge_window_tickets
      WHERE ticket_hash IN (SELECT ticket_hash FROM stale)
      RETURNING ticket_hash`,
    ),
    db.transaction(async (tx) => {
      const stale = await rows<{ id: string }>(
        tx,
        sql`SELECT s.id::text AS id FROM sessions s
          JOIN users u ON u.id = s.user_id
          WHERE u.instance_id = ${instanceId}
            AND (s.expires_at <= clock_timestamp() OR s.absolute_expires_at <= clock_timestamp())
          LIMIT ${limit}`,
      );
      if (stale.length === 0) return [];
      const ids = stale.map((row) => row.id);
      const idList = sql.join(
        ids.map((id) => sql`${id}::uuid`),
        sql`,`,
      );
      await tx.execute(sql`DELETE FROM forge_window_tickets WHERE session_id IN (${idList})`);
      return rows<{ id: string }>(
        tx,
        sql`DELETE FROM sessions WHERE id IN (${idList}) RETURNING id::text AS id`,
      );
    }),
  ]);
  return {
    oidcTransactions: oidcRows.length,
    consumedNativeProofs: proofRows.length,
    expiredSessions: sessionRows.length,
    expiredWindowTickets: ticketRows.length,
  };
}
