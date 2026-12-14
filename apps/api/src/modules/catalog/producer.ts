import { type JsonWebKey, createHash, createPublicKey, verify } from "node:crypto";
import { parseWireJson } from "@daydream/contracts";
import { z } from "zod";
import { bounded, decStr, ensure } from "../forgejo/common.js";

const decimal = z.string().transform(decStr);
const claimSchema = z.object({
  iss: z.string(),
  aud: z.string(),
  sub: z.string(),
  repository: z.string(),
  actor: z.string().min(1),
  event_name: z.literal("push"),
  ref: z.string().regex(/^refs\/tags\/v\d+\.\d+\.\d+(?:-[\w.-]+)?$/),
  sha: z.string().regex(/^([a-f0-9]{40}|[a-f0-9]{64})$/),
  workflow_ref: z.string(),
  run_number: decimal,
  run_id: decimal,
  run_attempt: decimal,
  exp: decimal,
  iat: decimal,
  nbf: decimal.optional(),
});
export type Claims = z.infer<typeof claimSchema>;
export const hash = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
export function rawJson(bytes: Uint8Array) {
  return parseWireJson(new TextDecoder("utf8", { fatal: true }).decode(bytes), true);
}
export async function actionsIdentity(origin: string, token: string, internalOrigin?: string) {
  ensure(
    new URL(origin).origin === origin && origin.startsWith("https://") && token.length < 16384,
  );
  const rawInternal = internalOrigin ?? origin;
  const internal = rawInternal.endsWith("/") ? rawInternal.slice(0, -1) : rawInternal;
  const internalUrl = new URL(internal);
  ensure(
    ["http:", "https:"].includes(internalUrl.protocol) &&
      internalUrl.origin === internal &&
      !internalUrl.username &&
      !internalUrl.password &&
      !internalUrl.search &&
      !internalUrl.hash,
  );
  const parts = token.split(".");
  ensure(parts.length === 3 && parts.every((s) => /^[\w-]+$/.test(s)));
  const [head, body, sig] = parts as [string, string, string];
  const { alg, kid } = z
    .object({ alg: z.enum(["RS256", "EdDSA", "ES256"]), kid: z.string().min(1) })
    .parse(rawJson(Buffer.from(head, "base64url")));
  const issuer = `${origin}/api/actions`;
  const read = async (url: string) =>
    rawJson(
      await bounded(
        await fetch(url, { redirect: "error", signal: AbortSignal.timeout(3000) }),
        65536,
      ),
    );
  const discovery = z
    .object({ issuer: z.literal(issuer), jwks_uri: z.string() })
    .parse(await read(`${internal}/api/actions/.well-known/openid-configuration`));
  const jwks = new URL(discovery.jwks_uri);
  ensure(
    discovery.jwks_uri.startsWith(`${issuer}/`) &&
      jwks.href === discovery.jwks_uri &&
      jwks.origin === origin &&
      !jwks.search &&
      !jwks.hash,
  );
  const jwksUrl = internal === origin ? discovery.jwks_uri : `${internal}${jwks.pathname}`;
  const keys = z
    .object({
      keys: z.array(
        z
          .object({ kid: z.string(), alg: z.string().optional(), use: z.string().optional() })
          .passthrough(),
      ),
    })
    .parse(await read(jwksUrl));
  const matching = keys.keys.filter(
    (k) => k.kid === kid && (!k.alg || k.alg === alg) && (!k.use || k.use === "sig"),
  );
  ensure(matching.length === 1);
  const key = createPublicKey({ key: matching[0] as JsonWebKey, format: "jwk" });
  ensure(key.asymmetricKeyType === { RS256: "rsa", EdDSA: "ed25519", ES256: "ec" }[alg]);
  ensure(
    verify(
      alg === "EdDSA" ? null : "sha256",
      Buffer.from(`${head}.${body}`),
      { key, dsaEncoding: "ieee-p1363" },
      Buffer.from(sig, "base64url"),
    ),
  );
  const c = claimSchema.parse(rawJson(Buffer.from(body, "base64url")));
  const now = BigInt(Math.floor(Date.now() / 1000));
  ensure(
    c.iss === issuer &&
      c.aud === "daydream-package-ingest" &&
      c.workflow_ref === `${c.repository}/.forgejo/workflows/release.yml@${c.ref}` &&
      c.sub === `repo:${c.repository}:ref:${c.ref}` &&
      BigInt(c.iat) <= now + 30n &&
      BigInt(c.exp) > now &&
      (!c.nbf || BigInt(c.nbf) <= now),
  );
  return c;
}
export const jobSchema = z.object({
  id: decimal,
  repo_id: decimal,
  attempt: decimal,
  task_id: decimal,
  status: z.string(),
});
export const taskSchema = z.object({ id: decimal, run_number: decimal, status: z.string() });
export const runSchema = z.object({
  id: decimal,
  index_in_repo: decimal,
  commit_sha: z.string(),
  workflow_id: z.string(),
  status: z.string(),
  repository: z.object({ id: decimal }),
  trigger_user: z.object({ id: decimal }),
});
type Job = z.infer<typeof jobSchema>;
type Task = z.infer<typeof taskSchema>;
type Run = z.infer<typeof runSchema>;
export function bindProducer(
  jwt: Pick<Claims, "run_id" | "run_attempt"> & { repository_id: string },
  run: Pick<Run, "id" | "index_in_repo">,
  jobs: Job[],
  tasks: Task[],
) {
  const candidates = jobs
    .filter(
      (j) =>
        j.status === "running" &&
        decStr(j.repo_id) === jwt.repository_id &&
        decStr(j.attempt) === decStr(jwt.run_attempt),
    )
    .flatMap((job) =>
      tasks
        .filter(
          (t) =>
            decStr(job.task_id) === decStr(t.id) &&
            decStr(t.run_number) === decStr(run.index_in_repo) &&
            decStr(run.id) === decStr(jwt.run_id),
        )
        .map((task) => ({ job, task })),
    );
  if (candidates.length !== 1) throw Error("AMBIGUOUS_OR_MISSING_PRODUCER_JOB");
  const { job, task } = candidates[0]!;
  const attempt = BigInt(decStr(job.attempt));
  ensure(attempt >= 1n && attempt <= BigInt(Number.MAX_SAFE_INTEGER));
  return {
    bound_run_id: decStr(run.id),
    bound_index_in_repo: decStr(run.index_in_repo),
    bound_job_id: decStr(job.id),
    bound_task_id: decStr(task.id),
    bound_attempt: Number(attempt),
  };
}
export function outcome(task: Task | undefined, run: Run) {
  if (!task || task.run_number !== run.index_in_repo) return "REJECTED_TASK_NOT_SUCCESS";
  if (["running", "waiting", "blocked"].includes(task.status)) return "WAIT";
  if (task.status !== "success") return "REJECTED_TASK_NOT_SUCCESS";
  if (["running", "waiting", "blocked"].includes(run.status)) return "WAIT";
  return run.status === "success" ? "CONSUMED_SIGNING" : "REJECTED";
}
export async function allPages<T extends { id: string }>(
  fetchPage: (page: number) => Promise<{ entries: T[]; total: string }>,
) {
  const ids = new Set<string>();
  const records: T[] = [];
  let count: bigint | undefined;
  for (let page = 1; page <= 10000; page++) {
    const { entries, total } = await fetchPage(page);
    count ??= BigInt(decStr(total));
    ensure(count === BigInt(decStr(total)));
    for (const row of entries) {
      ensure(!ids.has(row.id));
      ids.add(row.id);
      records.push(row);
    }
    if (BigInt(records.length) === count) return records;
    ensure(entries.length > 0 && BigInt(records.length) < count);
  }
  throw Error("INCOMPLETE_PAGINATION");
}
