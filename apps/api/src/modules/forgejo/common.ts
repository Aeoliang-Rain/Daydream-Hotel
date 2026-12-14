import type { SQL } from "drizzle-orm";
import type { AppDatabase } from "../../db/index.js";
import { AppException } from "../../lib/http.js";
export type Db = Pick<AppDatabase, "execute">;
export type Tx = Parameters<Parameters<AppDatabase["transaction"]>[0]>[0];
export async function rows<T>(db: Db, query: SQL): Promise<T[]> {
  const result = (await db.execute(query)) as { rows: T[] };
  return result.rows;
}
export async function one<T>(db: Db, q: SQL) {
  const res = await rows<T>(db, q);
  ensure(res.length === 1);
  return res[0]!;
}
export function ensure(ok: unknown): asserts ok {
  if (!ok) throw new AppException("FORBIDDEN_ROLE", "请求未获授权");
}
export class AuthorizationInvalidated extends AppException {
  constructor() {
    super("FORBIDDEN_ROLE", "授权已失效");
  }
}
export function requireCurrent(ok: unknown): asserts ok {
  if (!ok) throw new AuthorizationInvalidated();
}
export function decStr(value: unknown) {
  ensure(typeof value === "string" && /^[0-9]+$/.test(value) && value.length <= 20);
  const n = BigInt(value);
  ensure(n <= 9223372036854775807n);
  return n.toString();
}
export function noBrowser(req: Request) {
  for (const k of req.headers.keys()) ensure(!/^(?:cookie$|origin$|referer$|sec-fetch-)/i.test(k));
}
export async function bounded(res: Response, max: number) {
  ensure(res.ok && Number(res.headers.get("content-length")) <= max && res.body);
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let n = 0;
  try {
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      n += part.value.length;
      ensure(n <= max);
      chunks.push(part.value);
    }
    return Buffer.concat(chunks, n);
  } finally {
    await reader.cancel();
  }
}
export type Principal = {
  instanceId: string;
  userId: string;
  epoch: string;
  subject: string;
  actorId: string;
  login: string;
  sessionId: string;
};
export type Repository = {
  id: string;
  owner: string;
  name: string;
  ownerId: string;
  defaultBranch?: string;
};
export const packageOrg = "daydream-packages";
export function safePart(part: string) {
  ensure(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/.test(part) && !part.endsWith(".git"));
  return part;
}
export function repoPath(repo: Repository) {
  return `/repos/${safePart(repo.owner)}/${safePart(repo.name)}`;
}
