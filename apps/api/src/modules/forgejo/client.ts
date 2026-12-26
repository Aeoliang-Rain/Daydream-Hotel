import { createHash, randomBytes } from "node:crypto";
import type {
  CreateMiniAppRepoRequest,
  CreateMiniAppRepoResponse,
  ErrorCode,
} from "@daydream/contracts";
import { sql } from "drizzle-orm";
import { z } from "zod";
import type { AppDatabase } from "../../db/index.js";
import { AppException } from "../../lib/http.js";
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
import { renderStarterRepositoryFiles } from "./starter.js";

const id = z.string().transform(decStr);
const actor = z.object({ id, login: z.string().transform(safePart) });
const repoSchema = z.object({
  id,
  name: z.string().transform(safePart),
  owner: actor,
  default_branch: z.string(),
});
const adminUserSchema = z.object({
  id,
  login: z.string().transform(safePart),
  login_name: z.string().nullable().optional(),
  source_id: z.union([z.string(), z.number(), z.null()]).optional(),
  is_admin: z.boolean().optional(),
});
const reservedLogins = new Set([
  "admin",
  "administrator",
  "root",
  "git",
  "gitea",
  "forgejo",
  "system",
  "support",
  "noreply",
  "actions",
  "runner",
  "mail",
  "webmaster",
  "guest",
  "users",
  "daydream",
  "daydream-hotel",
  packageOrg,
  "packages",
  "shell",
]);
const forgeUnavailable = () =>
  new AppException("FORGE_UNAVAILABLE" as ErrorCode, "代码托管服务暂不可用", undefined, 503);
const repoAlreadyExists = () =>
  new AppException("REPO_ALREADY_EXISTS" as ErrorCode, "同名仓库已存在", undefined, 409);
const discard = (response: Response) => {
  void response.body?.cancel().catch(() => {});
};
function generatedLogin(
  input: { instanceId: string; userId: string; username: string },
  attempt: number,
) {
  const cleaned = input.username
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "_")
    .replace(/_+/g, "_")
    .replace(/^[_-]+|[_-]+$/g, "");
  let base = cleaned.slice(0, 21);
  if (!base || !/^[a-z0-9]/.test(base) || reservedLogins.has(base)) {
    base = `u_${createHash("sha256")
      .update(`${input.instanceId}:${input.userId}`)
      .digest("hex")
      .slice(0, 18)}`;
  }
  if (attempt === 0) return base;
  const suffix = createHash("sha256")
    .update(`${input.instanceId}:${input.userId}:${attempt}`)
    .digest("hex")
    .slice(0, 8);
  return `${base.slice(0, 21)}_${suffix}`;
}
export type EnsurePrincipalUserInput = {
  instanceId: string;
  userId: string;
  username: string;
  displayName: string;
  oidcSubject: string;
  boundForgeIds: Set<string>;
  oidcSourceId?: number;
};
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
  oidcSourceId?: number;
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
  async request(
    path: string,
    token = this.config.readToken,
    body?: unknown,
    options?: { method?: "GET" | "POST" | "DELETE"; timeoutMs?: number },
  ) {
    ensure(path.startsWith("/") && !path.includes(".."));
    try {
      const method = options?.method ?? (body !== undefined ? "POST" : "GET");
      const timeoutMs = options?.timeoutMs ?? 5000;
      return await fetch(this.endpoint(`/api/v1${path}`), {
        method,
        redirect: "error",
        headers: { Authorization: `token ${token}`, "Content-Type": "application/json" },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      throw forgeUnavailable();
    }
  }
  async json(path: string, token?: string, body?: unknown) {
    const response = await this.request(path, token, body);
    if (response.status >= 500) {
      discard(response);
      throw forgeUnavailable();
    }
    return rawJson(await bounded(response, 4 * 1024 * 1024));
  }
  async live(path: string, limit = 4194304) {
    const response = await this.request(path);
    if (response.status >= 500) {
      discard(response);
      throw forgeUnavailable();
    }
    requireCurrent(response.status !== 404);
    return bounded(response, limit);
  }
  async repository(repoId: string): Promise<Repository> {
    const response = await this.request(`/repositories/${decStr(repoId)}`);
    if (response.status >= 500) {
      discard(response);
      throw forgeUnavailable();
    }
    requireCurrent(response.status !== 404);
    const r = repoSchema.parse(rawJson(await bounded(response, 4194304)));
    ensure(r.id === repoId);
    return {
      id: r.id,
      owner: r.owner.login,
      name: r.name,
      ownerId: r.owner.id,
      defaultBranch: r.default_branch,
    };
  }
  async canPublishData(r: Repository, login: string) {
    const rules = z
      .array(
        z.object({ name_pattern: z.string(), whitelist_usernames: z.array(z.string()).nullish() }),
      )
      .parse(await this.json(`${repoPath(r)}/tag_protections`));
    return rules.some(
      (rule) => rule.name_pattern === "v*" && rule.whitelist_usernames?.includes(login),
    );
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
  async can(
    p: Principal,
    r: Repository,
    write: boolean,
    resolvedUser?: { id: string; login: string },
  ) {
    if (r.owner.toLowerCase() === packageOrg && write) return false;
    const user = resolvedUser ?? (await this.user(p.login));
    if (user.id !== p.actorId) return false;
    if (user.id === r.ownerId) return true;
    const res = await this.request(`${repoPath(r)}/collaborators/${user.login}/permission`);
    if (res.status === 404) {
      discard(res);
      return false;
    }
    if (res.status >= 500) {
      discard(res);
      throw forgeUnavailable();
    }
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
  async create(
    p: Principal,
    input: CreateMiniAppRepoRequest,
    options?: {
      authorDisplayName?: string;
      receipt?: {
        lookup: () => Promise<{ id: string; initialized: boolean } | undefined>;
        store: (id: string) => Promise<void>;
        initialized: (id: string) => Promise<void>;
      };
    },
  ): Promise<CreateMiniAppRepoResponse> {
    ensure((await this.user(p.login)).id === p.actorId && p.login.toLowerCase() !== packageOrg);
    const saved = await options?.receipt?.lookup();
    const provision = async () => {
      if (saved) {
        const existing = await this.repository(saved.id);
        return {
          id: existing.id,
          owner: { login: existing.owner, id: existing.ownerId },
          name: existing.name,
          default_branch: existing.defaultBranch ?? "main",
        };
      }
      const response = await this.request(
        `/admin/users/${safePart(p.login)}/repos`,
        this.config.adminToken,
        {
          name: input.slug,
          description: input.description,
          private: input.visibility !== "public",
          auto_init: true,
          default_branch: "main",
        },
      );
      if (response.status === 409 || response.status === 422) {
        discard(response);
        throw repoAlreadyExists();
      }
      if (response.status >= 500) {
        discard(response);
        throw forgeUnavailable();
      }
      return repoSchema.parse(rawJson(await bounded(response, 4 * 1024 * 1024)));
    };
    const r = await provision();
    ensure(r.owner.id === p.actorId && r.name === input.slug && r.owner.login === p.login);
    try {
      if (!saved) await options?.receipt?.store(r.id);
      if (input.template !== "empty" && !saved?.initialized) {
        const starterFiles = renderStarterRepositoryFiles({
          slug: input.slug,
          description: input.description,
          authorDisplayName: options?.authorDisplayName,
          authorLogin: p.login,
        });
        const commitRes = await this.request(
          `/repos/${safePart(r.owner.login)}/${safePart(r.name)}/contents`,
          this.config.adminToken,
          {
            branch: r.default_branch,
            message: "chore: initialize miniapp starter template",
            files: starterFiles.map((file) => ({
              operation: "create",
              path: file.path,
              content: Buffer.from(file.content, "utf8").toString("base64"),
            })),
          },
          { method: "POST", timeoutMs: 15000 },
        );
        await commitRes.body?.cancel();
        if (commitRes.status !== 201 && commitRes.status !== 200) {
          // A lost response may hide a successful atomic commit. Never overwrite changed files.
          ensure(saved);
          for (const file of starterFiles) {
            const raw = await this.live(
              `/repos/${safePart(r.owner.login)}/${safePart(r.name)}/raw/${file.path}?ref=${encodeURIComponent(r.default_branch)}`,
              1048576,
            );
            ensure(Buffer.from(raw).equals(Buffer.from(file.content)));
          }
        }
        await options?.receipt?.initialized(r.id);
      }
      const protectionRes = await this.request(
        `/repos/${safePart(r.owner.login)}/${safePart(r.name)}/tag_protections`,
        this.config.adminToken,
        { name_pattern: "v*", whitelist_usernames: [p.login] },
        { method: "POST", timeoutMs: 10000 },
      );
      if (protectionRes.status !== 201) {
        await protectionRes.body?.cancel();
        await this.protectedTag(
          { id: r.id, owner: r.owner.login, name: r.name, ownerId: r.owner.id },
          "v1.0.0",
        );
      } else {
        await protectionRes.body?.cancel();
      }
    } catch {
      throw new AppException("REPO_SETUP_PENDING", "远端仓库已保留，初始化未完成");
    }
    return {
      immutableRepoId: r.id,
      owner: r.owner.login,
      repoName: r.name,
      cloneUrlHttps: `${this.config.gitOrigin}/${r.owner.login}/${r.name}.git`,
      defaultBranch: r.default_branch,
    };
  }
  private async claimPrincipalUser(
    input: EnsurePrincipalUserInput,
  ): Promise<{ id: string; login: string } | null> {
    const sourceId = input.oidcSourceId;
    if (
      !input.oidcSubject ||
      sourceId === undefined ||
      !Number.isSafeInteger(sourceId) ||
      sourceId <= 0
    )
      return null;
    const query = new URLSearchParams({
      source_id: String(sourceId),
      login_name: input.oidcSubject,
    });
    const response = await this.request(`/admin/users?${query.toString()}`, this.config.adminToken);
    if (response.status >= 500) {
      discard(response);
      throw forgeUnavailable();
    }
    if (!response.ok) {
      discard(response);
      return null;
    }
    const list = z.array(adminUserSchema).parse(rawJson(await bounded(response, 4 * 1024 * 1024)));
    const candidates = list.filter(
      (user) =>
        user.login_name === input.oidcSubject &&
        user.source_id !== undefined &&
        user.source_id !== null &&
        String(user.source_id) === String(sourceId) &&
        user.is_admin === false &&
        user.id !== this.config.publisherId &&
        user.login.toLowerCase() !== packageOrg &&
        !input.boundForgeIds.has(user.id),
    );
    if (candidates.length !== 1) return null;
    const candidate = candidates[0]!;
    return { id: candidate.id, login: candidate.login };
  }
  async ensurePrincipalUser(
    input: EnsurePrincipalUserInput,
  ): Promise<{ id: string; login: string }> {
    ensure(input.instanceId === this.config.instanceId);
    const claimed = await this.claimPrincipalUser(input);
    if (claimed) return claimed;
    for (let attempt = 0; attempt <= 5; attempt++) {
      const login = generatedLogin(input, attempt);
      const password = randomBytes(32).toString("base64url");
      const response = await this.request("/admin/users", this.config.adminToken, {
        username: login,
        email: `${login}@users.invalid`,
        password,
        full_name: input.displayName,
        must_change_password: false,
        send_notify: false,
      });
      if (response.status === 422) {
        discard(response);
        continue;
      }
      if (response.status >= 500) {
        discard(response);
        throw forgeUnavailable();
      }
      const created = adminUserSchema.parse(rawJson(await bounded(response, 4 * 1024 * 1024)));
      ensure(created.login === login);
      const readback = await this.request(`/users/${safePart(login)}`, this.config.adminToken);
      if (readback.status >= 500) {
        discard(readback);
        throw forgeUnavailable();
      }
      const verified = adminUserSchema.parse(rawJson(await bounded(readback, 4 * 1024 * 1024)));
      ensure(verified.id === created.id && verified.login === login && verified.is_admin === false);
      return { id: verified.id, login: verified.login };
    }
    throw forgeUnavailable();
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
