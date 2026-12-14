import type { CreateMiniAppRepoRequest, CreateMiniAppRepoResponse } from "@daydream/contracts";
import { sql } from "drizzle-orm";
import { z } from "zod";
import type { AppDatabase } from "../../db/index.js";
import { allPages, hash, jobSchema, rawJson, runSchema, taskSchema } from "../catalog/producer.js";
import {
  type Principal,
  type Repository,
  bounded,
  decStr,
  ensure,
  one,
  packageOrg,
  repoPath,
  requireCurrent,
  safePart,
} from "./common.js";

const id = z.string().transform(decStr);
const actor = z.object({ id, login: z.string().transform(safePart) });
const repoSchema = z.object({
  id,
  name: z.string().transform(safePart),
  owner: actor,
  default_branch: z.string(),
});
export type ForgeSettings = {
  instanceId: string;
  gitOrigin: string;
  internalOrigin?: string;
  readToken: string;
  adminToken: string;
  publisherToken: string;
  publisherId: string;
  builderDigest: string;
  workflowDigest: string;
};
type ReadSettings = Pick<
  ForgeSettings,
  "gitOrigin" | "internalOrigin" | "readToken" | "workflowDigest"
>;
export class ForgeReader<T extends ReadSettings = ReadSettings> {
  constructor(readonly config: T) {
    const url = new URL(config.gitOrigin);
    ensure(
      url.origin === config.gitOrigin && url.protocol === "https:" && config.readToken.length >= 32,
    );
    const internal = config.internalOrigin ?? config.gitOrigin;
    const parsed = new URL(internal);
    const normalized = internal.endsWith("/") ? internal.slice(0, -1) : internal;
    ensure(
      ["http:", "https:"].includes(parsed.protocol) &&
        parsed.origin === normalized &&
        !parsed.username &&
        !parsed.password &&
        !parsed.search &&
        !parsed.hash,
    );
  }
  get serviceOrigin() {
    const internal = this.config.internalOrigin ?? this.config.gitOrigin;
    return internal.endsWith("/") ? internal.slice(0, -1) : internal;
  }
  endpoint(path: string) {
    ensure(path.startsWith("/") && !path.includes(".."));
    return `${this.serviceOrigin}${path}`;
  }
  async request(path: string, token = this.config.readToken, body?: unknown) {
    ensure(path.startsWith("/") && !path.includes(".."));
    return fetch(this.endpoint(`/api/v1${path}`), {
      method: body ? "POST" : "GET",
      redirect: "error",
      headers: { Authorization: `token ${token}`, "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(5000),
    });
  }
  async json(path: string, token?: string, body?: unknown) {
    return rawJson(await bounded(await this.request(path, token, body), 4 * 1024 * 1024));
  }
  async live(path: string, limit = 4194304) {
    const response = await this.request(path);
    requireCurrent(response.status !== 404);
    return bounded(response, limit);
  }
  async repository(repoId: string): Promise<Repository> {
    const r = repoSchema.parse(rawJson(await this.live(`/repositories/${decStr(repoId)}`)));
    ensure(r.id === repoId);
    return { id: r.id, owner: r.owner.login, name: r.name, ownerId: r.owner.id };
  }
  async protectedTag(r: Repository, tag: string) {
    const path = repoPath(r);
    const rules = z
      .array(z.object({ name_pattern: z.string() }))
      .parse(await this.json(`${path}/tag_protections`));
    requireCurrent(rules.some((row) => row.name_pattern === tag || row.name_pattern === "v*"));
  }
  async source(r: Repository, ref: string, commit: string) {
    ensure(
      /^refs\/tags\/v\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/.test(ref) &&
        /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(commit),
    );
    const tag = ref.slice(10);
    const path = repoPath(r);
    await this.protectedTag(r, tag);
    const result = z
      .object({ commit: z.object({ sha: z.string() }) })
      .parse(rawJson(await this.live(`${path}/tags/${tag}`)));
    requireCurrent(result.commit.sha === commit);
    const raw = await this.live(`${path}/raw/.forgejo/workflows/release.yml?ref=${commit}`, 65536);
    requireCurrent(hash(raw) === this.config.workflowDigest);
  }
}
export class ForgeClient extends ForgeReader<ForgeSettings> {
  constructor(config: ForgeSettings) {
    super(config);
    const url = new URL(config.gitOrigin);
    ensure(
      url.origin === config.gitOrigin &&
        url.protocol === "https:" &&
        new Set([config.adminToken, config.publisherToken, config.readToken]).size === 3,
    );
    ensure(
      [config.adminToken, config.publisherToken, config.readToken].every((t) => t.length >= 32),
    );
  }
  async bootstrap(db: AppDatabase) {
    const { instanceId, publisherToken, publisherId } = this.config;
    await db.transaction(async (tx) => {
      const record = await one<{ org: string | null }>(
        tx,
        sql`select immutable_package_org_id::text as org from instances where instance_id=${instanceId} for update`,
      );
      const owner = actor.parse(await this.json("/user", publisherToken));
      ensure(owner.id === publisherId);
      const found = await this.request(`/orgs/${packageOrg}`, publisherToken);
      let expected = record.org;
      if (!expected) {
        ensure(
          found.status === 404 &&
            (await this.request(`/users/${packageOrg}`, publisherToken)).status === 404,
        );
        const created = z.object({ id }).parse(
          await this.json("/orgs", publisherToken, {
            username: packageOrg,
            visibility: "private",
          }),
        );
        expected = created.id;
        await tx.execute(
          sql`update instances set immutable_package_org_id=${expected},package_org_name=${packageOrg} where instance_id=${instanceId}`,
        );
      } else ensure(found.status === 200);
      const org = z
        .object({ id, username: z.literal(packageOrg) })
        .parse(await this.json(`/orgs/${packageOrg}`, publisherToken));
      const permissions = z
        .object({ is_owner: z.literal(true) })
        .parse(
          await this.json(`/users/${owner.login}/orgs/${packageOrg}/permissions`, publisherToken),
        );
      ensure(org.id === expected && permissions.is_owner);
      await tx.execute(
        sql`insert into catalog_instance_state(instance_id) values(${instanceId}) on conflict do nothing`,
      );
    });
  }
  async user(login: string) {
    return actor.parse(rawJson(await this.live(`/users/${safePart(login)}`)));
  }
  async can(p: Principal, r: Repository, write: boolean) {
    if (r.owner.toLowerCase() === packageOrg && write) return false;
    const user = await this.user(p.login);
    if (user.id !== p.actorId) return false;
    if (user.id === r.ownerId) return true;
    const res = await this.request(`${repoPath(r)}/collaborators/${user.login}/permission`);
    if (res.status === 404) return false;
    const grant = z
      .object({ user: actor, permission: z.string() })
      .parse(rawJson(await bounded(res, 65536)));
    return (
      grant.user.id === p.actorId &&
      (write ? ["admin", "owner", "write"] : ["admin", "owner", "write", "read"]).includes(
        grant.permission,
      )
    );
  }
  async create(p: Principal, input: CreateMiniAppRepoRequest): Promise<CreateMiniAppRepoResponse> {
    ensure((await this.user(p.login)).id === p.actorId && p.login.toLowerCase() !== packageOrg);
    const r = repoSchema.parse(
      await this.json(`/admin/users/${p.login}/repos`, this.config.adminToken, {
        name: input.slug,
        description: input.description,
        private: input.visibility !== "public",
        auto_init: true,
        default_branch: "main",
      }),
    );
    ensure(r.owner.id === p.actorId && r.name === input.slug && r.owner.login === p.login);
    return {
      immutableRepoId: r.id,
      owner: r.owner.login,
      repoName: r.name,
      cloneUrlHttps: `${this.config.gitOrigin}/${r.owner.login}/${r.name}.git`,
      defaultBranch: r.default_branch,
    };
  }
  async jobs() {
    return (
      z
        .array(jobSchema)
        .nullable()
        .parse(await this.json("/admin/actions/runners/jobs")) ?? []
    );
  }
  tasks(r: Repository) {
    return allPages(async (page) => {
      const p = z
        .object({ workflow_runs: z.array(taskSchema), total_count: id })
        .parse(await this.json(`${repoPath(r)}/actions/tasks?page=${page}&limit=50`));
      return { entries: p.workflow_runs, total: p.total_count };
    });
  }
  async run(r: Repository, runId: string) {
    const run = runSchema.parse(await this.json(`${repoPath(r)}/actions/runs/${decStr(runId)}`));
    ensure(run.repository.id === r.id && run.id === runId && run.workflow_id === "release.yml");
    return run;
  }
}
