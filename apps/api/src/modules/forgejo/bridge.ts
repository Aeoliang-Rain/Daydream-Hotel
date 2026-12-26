import { spawn } from "node:child_process";
import { randomUUID, timingSafeEqual } from "node:crypto";
import {
  constants,
  access,
  chmod,
  link,
  readFile,
  realpath,
  unlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { serve } from "@hono/node-server";
import { Hono } from "hono";
import type pg from "pg";
import { z } from "zod";
import { createPgPool } from "../../db/pool.js";
import { readBounded } from "../../middlewares/boundary.js";
import { decStr, ensure, noBrowser, packageOrg, safePart } from "./common.js";

// Forgejo 15 DB session provider serializes map[any]any as a Go gob.
// Decode boundaries, never search for a byte pattern inside untrusted values.
// Unsupported encodings abort the inventory, including the zero-count check.
export function sessionUser(data: Buffer): string | null {
  let offset = 0;
  const take = (n: number) => {
    ensure(Number.isSafeInteger(n) && n >= 0 && offset + n <= data.length);
    const piece = data.subarray(offset, offset + n);
    offset += n;
    return piece;
  };
  const uint = () => {
    const first = take(1)[0]!;
    if (first < 128) return BigInt(first);
    const n = 256 - first;
    ensure(n <= 8);
    return BigInt(`0x${take(n).toString("hex")}`);
  };
  const count = () => {
    const n = uint();
    ensure(n <= 65536n);
    return Number(n);
  };
  const field = () => take(count()).toString("utf8");
  ensure(take(14).toString("hex") === "0d7f040102ff8000011001100000");
  const length = count();
  ensure(offset + length === data.length && uint() === 128n && uint() === 0n);
  let owner: string | null = null;
  for (let entries = count(); entries > 0; entries--) {
    ensure(field() === "string" && uint() === 12n);
    const length = count();
    const end = offset + length;
    ensure(uint() === 0n);
    const key = field();
    ensure(offset === end);
    const kind = field();
    if (!kind) {
      ensure(key !== "uid");
      continue;
    }
    const id = uint();
    const bodySize = count();
    if (key !== "uid") {
      take(bodySize);
      continue;
    }
    ensure(!owner && kind === "int64" && id === 4n);
    const stop = offset + bodySize;
    ensure(uint() === 0n);
    const encoded = uint();
    ensure(offset === stop && encoded > 0n && encoded % 2n === 0n);
    owner = decStr((encoded / 2n).toString());
  }
  ensure(offset === data.length);
  return owner;
}
export async function inventory(pool: pg.Pool, actor: string, revoke: boolean) {
  const db = await pool.connect();
  const params = [decStr(actor)];
  try {
    await db.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
    await db.query("SET LOCAL lock_timeout='1500ms'");
    await db.query("SET LOCAL statement_timeout='2000ms'");
    if (revoke) await db.query("LOCK TABLE session IN SHARE ROW EXCLUSIVE MODE");
    const user = await db.query('SELECT id FROM "user" WHERE id=$1 AND type=0', params);
    ensure(user.rowCount === 1);
    const keys: string[] = [];
    await db.query("DECLARE active_web NO SCROLL CURSOR FOR SELECT key,data FROM session");
    for (;;) {
      const page = await db.query("FETCH FORWARD 100 FROM active_web");
      for (const row of page.rows) if (sessionUser(row.data) === actor) keys.push(row.key);
      if (!page.rowCount) break;
    }
    const sizes = await db.query(
      `SELECT
   (SELECT count(*)::int FROM access_token WHERE uid=$1) pat,
   (SELECT count(*)::int FROM oauth2_grant WHERE user_id=$1) oauth,
   (SELECT count(*)::int FROM forgejo_auth_token WHERE uid=$1) remembered`,
      params,
    );
    const { pat, oauth, remembered } = sizes.rows[0];
    if (revoke) {
      await db.query("DELETE FROM session WHERE key=ANY($1::char(16)[])", [keys]);
      await db.query("DELETE FROM forgejo_auth_token WHERE uid=$1", params);
      await db.query(
        "DELETE FROM access_token_resource_repo WHERE token_id IN (SELECT id FROM access_token WHERE uid=$1)",
        params,
      );
      await db.query("DELETE FROM access_token WHERE uid=$1", params);
      await db.query(
        "DELETE FROM oauth2_authorization_code WHERE grant_id IN (SELECT id FROM oauth2_grant WHERE user_id=$1)",
        params,
      );
      await db.query("DELETE FROM oauth2_grant WHERE user_id=$1", params);
    }
    await db.query("COMMIT");
    return { web: keys.length + remembered, pat, oauth };
  } catch (err) {
    await db.query("ROLLBACK");
    throw err;
  } finally {
    db.release();
  }
}
type Config = {
  pool: pg.Pool;
  token: string;
  instanceId: string;
  root: string;
  hook: string;
  headersFile: string;
  checkUrl: string;
};
async function git(req: Request, config: Config, service: string) {
  ensure(service === "git-upload-pack" || service === "git-receive-pack");
  const advertise = req.method === "GET";
  ensure(advertise || req.method === "POST");
  const owner = safePart(req.headers.get("x-git-owner") ?? "");
  const name = safePart(req.headers.get("x-git-name") ?? "");
  const id = decStr(req.headers.get("x-git-repository"));
  const actor = decStr(req.headers.get("x-git-user"));
  ensure(owner.toLowerCase() !== packageOrg);
  const result = await config.pool.query(
    `SELECT p.name FROM repository r
 JOIN "user" u ON r.owner_id=u.id JOIN "user" p ON p.id=$2
 WHERE r.id=$1 AND u.name=$3 AND r.name=$4 AND p.is_active AND NOT p.prohibit_login`,
    [id, actor, owner, name],
  );
  ensure(result.rowCount === 1);
  const path = join(config.root, owner.toLowerCase(), `${name.toLowerCase()}.git`);
  ensure(path === (await realpath(path)));
  const ticket = req.headers.get("x-git-ticket") ?? "";
  if (!advertise && service === "git-receive-pack") {
    ensure(/^[a-zA-Z0-9_-]{43}$/.test(ticket));
    const hook = join(path, "hooks/pre-receive.d/daydream");
    const hooks = join(path, "hooks/pre-receive.d");
    ensure((await realpath(hooks)) === hooks);
    const expected = await readFile(config.hook);
    const temporary = join(hooks, `.${randomUUID()}`);
    // Publish atomically without ever replacing a local administrator's hook.
    await writeFile(temporary, expected, { mode: 0o600, flag: "wx" });
    try {
      await chmod(temporary, 0o700);
      await link(temporary, hook).catch((error: NodeJS.ErrnoException) => {
        if (error.code !== "EEXIST") throw error;
      });
    } finally {
      await unlink(temporary);
    }
    ensure(hook === (await realpath(hook)));
    for (const file of [
      hook,
      join(path, "hooks/pre-receive"),
      join(path, "hooks/pre-receive.d/gitea"),
    ])
      await access(file, constants.X_OK);
    ensure(expected.equals(await readFile(hook)));
  }
  const body = advertise ? undefined : await readBounded(req, 16777216);
  const proc = spawn(
    "git",
    [service.slice(4), "--stateless-rpc", ...(advertise ? ["--advertise-refs"] : []), path],
    {
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        GITEA_REPO_ID: id,
        GITEA_REPO_NAME: name,
        GITEA_REPO_OWNER_NAME: owner,
        GITEA_PUSHER_ID: actor,
        GITEA_PUSHER_NAME: safePart(result.rows[0].name),
        GITEA_PROTOCOL: "http",
        DAYDREAM_TICKET: ticket,
        DAYDREAM_AUTH_HEADERS: config.headersFile,
        DAYDREAM_CHECK_URL: config.checkUrl,
      },
      signal: AbortSignal.any([req.signal, AbortSignal.timeout(25000)]),
      stdio: ["pipe", "pipe", "ignore"],
    },
  );
  const output: Buffer[] = [];
  if (advertise) {
    const line = `# service=${service}\n`;
    output.push(Buffer.from(`${(line.length + 4).toString(16).padStart(4, "0") + line}0000`));
  }
  let size = 0;
  proc.stdout.on("data", (chunk: Buffer) => {
    size += chunk.length;
    if (size > 33554432) proc.kill();
    else output.push(chunk);
  });
  proc.stdin.on("error", () => proc.kill());
  const done = new Promise((resolve, reject) => {
    proc.once("error", reject);
    proc.once("close", resolve);
  });
  proc.stdin.end(body);
  ensure((await done) === 0 && size <= 33554432);
  return new Response(new Uint8Array(Buffer.concat(output)));
}
export function createBridge(config: Config) {
  const auth = Buffer.from(`Bearer ${config.token}`);
  ensure(config.token.length >= 32 && config.instanceId.length > 0);
  const app = new Hono();
  app.onError(() => new Response(null, { status: 403 }));
  app.use("*", async (c, next) => {
    noBrowser(c.req.raw);
    const provided = Buffer.from(c.req.header("authorization") ?? "");
    ensure(auth.length === provided.length && timingSafeEqual(auth, provided));
    await next();
  });
  app.all("/internal/v1/git/:service", (c) => git(c.req.raw, config, c.req.param("service")));
  app.post("/internal/v1/:action", async (c) => {
    const action = z.enum(["revoke", "inventory"]).parse(c.req.param("action"));
    const input = z
      .object({
        opId: z.string().min(1),
        userId: z.string().min(1),
        targetUserEpoch: z.string().regex(/^\d+$/),
        actorId: z.string().transform(decStr),
        instanceId: z.literal(config.instanceId),
      })
      .strict()
      .parse(JSON.parse((await readBounded(c.req.raw, 4096)).toString("utf8")));
    return c.json({
      ...input,
      counts: await inventory(config.pool, input.actorId, action === "revoke"),
    });
  });
  return app;
}
if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const required = (name: string) => z.string().min(1).parse(process.env[name]);
  const checkUrl = required("FORGE_CHECK_URL");
  ensure(new URL(checkUrl).pathname === "/internal/pre-receive");
  const app = createBridge({
    token: (await readFile(required("FORGE_BRIDGE_TOKEN_FILE"), "utf8")).trim(),
    pool: createPgPool(required("FORGE_DATABASE_URL"), { max: 4, label: "forge-bridge" }),
    instanceId: required("INSTANCE_ID"),
    root: await realpath(required("FORGE_REPOSITORY_ROOT")),
    hook: required("FORGE_PRE_RECEIVE"),
    headersFile: required("FORGE_HEADERS_FILE"),
    checkUrl,
  });
  serve({ fetch: app.fetch, hostname: required("FORGE_BRIDGE_HOST"), port: 8081 });
}
