import { randomBytes } from "node:crypto";
import { sql } from "drizzle-orm";
import type { AppDatabase } from "../../db/index.js";
import { readBounded } from "../../middlewares/boundary.js";
import { principal, secretDigest } from "./access.js";
import type { ForgeClient } from "./client.js";
import { type Principal, type Repository, ensure, noBrowser, one, packageOrg } from "./common.js";

export const ALLOWED_WRITE_PREFIXES = [
  "refs/heads/feat/",
  "refs/heads/main",
  "refs/tags/v",
] as const;
export const STRICT_SEMVER_RE =
  /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-(?:0|[1-9]\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*)?$/;
export function isStrictSemverTag(ref: string): boolean {
  return (
    ref.startsWith("refs/tags/v") &&
    ref.slice(11).length <= 64 &&
    STRICT_SEMVER_RE.test(ref.slice(11))
  );
}
export function checkRef(ref: string, prefix: string | null) {
  ensure(prefix !== null && (ALLOWED_WRITE_PREFIXES as readonly string[]).includes(prefix));
  ensure(
    /^refs\/(heads|tags)\/[-\w./]+$/.test(ref) &&
      !ref.includes("..") &&
      ref
        .split("/")
        .every((s) => s && !s.startsWith(".") && !s.endsWith(".lock") && !s.endsWith(".")),
  );
  if (prefix === "refs/heads/main") {
    ensure(ref === "refs/heads/main");
  } else if (prefix === "refs/heads/feat/") {
    ensure(ref.startsWith("refs/heads/feat/") && ref.length > prefix.length);
  } else {
    ensure(prefix === "refs/tags/v" && isStrictSemverTag(ref));
  }
}
export function parseReceiveCommands(data: Buffer, prefix: string | null) {
  const refs: string[] = [];
  const isZero = (oid: string) => /^0+$/.test(oid);
  let pos = 0;
  for (;;) {
    const hex = data.subarray(pos, pos + 4).toString("latin1");
    ensure(/^[a-f0-9]{4}$/i.test(hex));
    const n = Number.parseInt(hex, 16);
    if (!n) break;
    ensure(n >= 5 && pos + n <= data.length && pos + n <= 65536);
    const line = data
      .subarray(pos + 4, pos + n)
      .toString("latin1")
      .replace(/\n$/, "");
    pos += n;
    const [cmd, caps, ...extra] = line.split("\0");
    ensure(cmd && !extra.length && (!caps || (!refs.length && !caps.includes("push-options"))));
    const match = /^([a-f0-9]{40}|[a-f0-9]{64}) ([a-f0-9]{40}|[a-f0-9]{64}) ([^ ]+)$/.exec(cmd);
    ensure(match);
    ensure(match[1]!.length === match[2]!.length);
    const oldOid = match[1]!;
    const newOid = match[2]!;
    const ref = match[3]!;
    checkRef(ref, prefix);
    if (ref === "refs/heads/main") ensure(!isZero(newOid));
    if (ref.startsWith("refs/tags/v")) {
      ensure(isStrictSemverTag(ref) && isZero(oldOid) && !isZero(newOid));
    }
    refs.push(ref);
  }
  ensure(refs.length && new Set(refs).size === refs.length);
  return refs;
}
type Grant = {
  userId: string;
  repoId: string;
  epoch: string;
  sessionId: string;
  mode: string;
  prefix: string | null;
};
type Transfer = {
  principal: Principal;
  repository: Repository;
  service: "git-upload-pack" | "git-receive-pack";
  advertise: boolean;
  body?: Uint8Array;
  preReceiveTicket?: string;
  signal: AbortSignal;
};
export class SmartHttp {
  private pending = new Map<
    string,
    { credential: string; digest: Buffer; repoId: string; expires: number; refs: string[] }
  >();
  constructor(
    readonly db: AppDatabase,
    readonly client: ForgeClient,
    readonly transfer: (t: Transfer) => Promise<Response>,
  ) {}
  async authorize(id: string, digest: Buffer, write: boolean) {
    const instance = this.client.config.instanceId;
    const grant = await one<Grant>(
      this.db,
      sql`select user_id as "userId",session_id as "sessionId",immutable_repo_id::text as "repoId",bound_user_epoch::text epoch,mode,allowed_ref_prefix prefix from short_git_credentials where credential_id=${id} and instance_id=${instance} and secret_digest=${digest} and revoked_at is null and expires_at>clock_timestamp()`,
    );
    ensure(!write || grant.mode === "write");
    const user = await principal(this.db, instance, grant.userId, grant.sessionId);
    ensure(grant.epoch === user.epoch);
    const repo = await this.client.repository(grant.repoId);
    ensure(repo.owner.toLowerCase() !== packageOrg && (await this.client.can(user, repo, write)));
    return { user, repo, grant };
  }
  async preReceive(ticket: string, repoId: string, refs: string[]) {
    const saved = this.pending.get(ticket);
    this.pending.delete(ticket);
    ensure(
      saved &&
        saved.repoId === repoId &&
        saved.expires > Date.now() &&
        refs.length === saved.refs.length,
    );
    const { grant } = await this.authorize(saved.credential, saved.digest, true);
    ensure(grant.repoId === repoId);
    for (const ref of refs) {
      checkRef(ref, grant.prefix);
      ensure(saved.refs.includes(ref));
    }
    ensure(new Set(refs).size === refs.length);
  }
  async handle(req: Request) {
    noBrowser(req);
    const auth = req.headers.get("authorization")?.match(/^Basic ([A-Za-z0-9+/=]+)$/i);
    if (!auth)
      return new Response(null, {
        status: 401,
        headers: { "WWW-Authenticate": 'Basic realm="Git"' },
      });
    const [credential, secret, ...rest] = Buffer.from(auth[1]!, "base64").toString().split(":");
    ensure(
      credential &&
        secret &&
        !rest.length &&
        /^[0-9a-f-]{36}$/.test(credential) &&
        /^[\w-]{43}$/.test(secret),
    );
    const url = new URL(req.url);
    const advertise = req.method === "GET";
    const service = advertise ? url.searchParams.get("service") : url.pathname.split("/").pop();
    ensure(service === "git-receive-pack" || service === "git-upload-pack");
    const write = service === "git-receive-pack";
    const digest = secretDigest(secret);
    const { user, repo, grant } = await this.authorize(credential, digest, write);
    ensure(
      url.pathname === `/${repo.owner}/${repo.name}.git/${advertise ? "info/refs" : service}` &&
        url.search === (advertise ? `?service=${service}` : ""),
    );
    ensure(
      advertise ||
        (req.method === "POST" &&
          req.headers.get("content-type") === `application/x-${service}-request` &&
          !req.headers.has("content-encoding")),
    );
    const body = advertise ? undefined : await readBounded(req, 16777216);
    let ticket: string | undefined;
    if (write && body) {
      const refs = parseReceiveCommands(body, grant.prefix);
      ticket = randomBytes(32).toString("base64url");
      this.pending.set(ticket, {
        credential,
        digest,
        repoId: repo.id,
        expires: Date.now() + 30000,
        refs,
      });
    }
    try {
      if (body) {
        const checked = await this.authorize(credential, digest, write);
        ensure(checked.repo.id === repo.id && checked.repo.ownerId === repo.ownerId);
      }
      const res = await this.transfer({
        principal: user,
        repository: repo,
        service,
        advertise,
        body,
        preReceiveTicket: ticket,
        signal: req.signal,
      });
      ensure(res.ok && (!ticket || !this.pending.has(ticket)));
      return new Response(res.body, {
        headers: {
          "Content-Type": `application/x-${service}${advertise ? "-advertisement" : "-result"}`,
          "Cache-Control": "private, no-store",
        },
      });
    } finally {
      if (ticket) this.pending.delete(ticket);
    }
  }
}
