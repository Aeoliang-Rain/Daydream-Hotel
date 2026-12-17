import { sql } from "drizzle-orm";
import type { Tx } from "../db/index.js";

/**
 * Session removal and Forgejo window-ticket cleanup share one transaction.
 * The schema foreign keys also cascade, but deleting explicitly keeps the
 * cleanup correct for databases whose migration predates the cascade change.
 */
export async function deleteSessionByDigest(tx: Tx, tokenDigest: string): Promise<void> {
  await tx.execute(
    sql`DELETE FROM forge_window_tickets WHERE session_id IN (SELECT id FROM sessions WHERE token_digest = ${tokenDigest})`,
  );
  await tx.execute(sql`DELETE FROM sessions WHERE token_digest = ${tokenDigest}`);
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
