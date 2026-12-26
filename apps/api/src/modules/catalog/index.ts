import { sql } from "drizzle-orm";
import type { Context } from "hono";
import { z } from "zod";
import { ok } from "../../lib/http.js";
import { createOpenApiRouter } from "../../lib/openapi.js";
import { createRawResponse } from "../../lib/response.js";
import { requireAdminUser, requireAuthUser } from "../../middlewares/auth-guard.js";
import type { ApiEnv } from "../../types.js";
import { noBrowser, one } from "../forgejo/common.js";
import type { Coordinator } from "./coordinator.js";
import { mirror, promote } from "./mirror.js";
import { type Source, Subscriptions } from "./sources.js";
const wire = (c: Context<ApiEnv>, b: Buffer) =>
  createRawResponse(c, new Uint8Array(b), {
    headers: { "Content-Type": "application/json", "Cache-Control": "private, no-store" },
  });
export function catalogRoutes(co: Coordinator, sources: Source[] = []) {
  const router = createOpenApiRouter();
  const { instanceId } = co.client.config;
  router.get("/catalog", async (c) => {
    requireAuthUser(c);
    const data = await one<{ raw: Buffer | null }>(
      co.db,
      sql`select tier1_envelope_utf8 raw from catalog_instance_state where instance_id=${instanceId}`,
    );
    return data.raw ? wire(c, data.raw) : c.body(null, 204);
  });
  router.get("/catalog/packages/:uuid/:digest", async (c) => {
    requireAuthUser(c);
    const { uuid, digest } = c.req.param();
    const result = await one<{ raw: Buffer }>(
      co.db,
      sql`select tier2_envelope_utf8 raw from catalog_packages where instance_id=${instanceId} and local_app_uuid=${z.string().uuid().parse(uuid)} and active and item->>'packageManifestDigest'=${digest}`,
    );
    return wire(c, result.raw);
  });
  router.get("/catalog/packages/:uuid/:digest/assets/:hash", async (c) => {
    requireAuthUser(c);
    const { uuid, digest, hash } = c.req.param();
    const row = await one<{ blob_id: string; user_id: string }>(
      co.db,
      sql`select coalesce(d.blob_id,s.blob_id) blob_id,coalesce(d.user_id,s.user_id) user_id from catalog_packages p left join provenance_drafts d on d.id=p.draft_id left join source_imports s on s.id=p.import_id where p.instance_id=${instanceId} and p.local_app_uuid=${z.string().uuid().parse(uuid)} and active and p.item->>'packageManifestDigest'=${digest} and coalesce(d.state,s.state)='PUBLISHED'`,
    );
    const assetBytes = await co.store.readAsset(instanceId, row.user_id, row.blob_id, hash);
    return createRawResponse(c, new Uint8Array(assetBytes), {
      headers: { "Content-Type": "application/octet-stream", "Cache-Control": "private, no-store" },
    });
  });
  router.post("/catalog/packages/quarantine-upload", async (c) => {
    const user = requireAdminUser(c);
    const res = await co.store.ingest(c.req.raw, instanceId, user.id, async (tx, id, digest) => {
      await tx.execute(
        sql`insert into package_quarantine(id,instance_id,uploader_id,sha256,blob_id) values(${id},${instanceId},${user.id},${digest},${id})`,
      );
      return { id, state: "QUARANTINED" };
    });
    return ok(c, res, 202);
  });
  const sub = new Subscriptions(co, sources);
  const tag = z.string().regex(/^v\d+\.\d+\.\d+(?:-[\w.-]+)?$/);
  router.post("/catalog/sources/:source/mirror", async (c) => {
    requireAdminUser(c);
    const body = z
      .object({ tag })
      .strict()
      .parse(await c.req.json());
    return ok(c, await mirror(sub, c.req.param("source"), body.tag), 201);
  });
  router.post("/catalog/sources/:source/promote", async (c) => {
    const user = requireAuthUser(c);
    const body = z
      .object({
        tag,
        sha: z.string().regex(/^[a-f0-9]{40}$/),
        repository: z.string().regex(/^[1-9]\d*$/),
      })
      .strict()
      .parse(await c.req.json());
    return ok(
      c,
      await promote(sub, c.req.param("source"), body.tag, body.sha, body.repository, user.id),
      201,
    );
  });
  router.post("/catalog/sources/:source/sync", async (c) => {
    const user = requireAdminUser(c);
    const body = z
      .object({
        upstreamId: z.string().min(1).max(128),
        upstreamSourceId: z.string().min(1).max(128).optional(),
      })
      .strict()
      .parse(await c.req.json());
    return ok(
      c,
      await sub.sync(c.req.param("source"), body.upstreamId, user.id, body.upstreamSourceId),
      202,
    );
  });
  router.post("/catalog/imports/:id/review", async (c) => {
    const user = requireAdminUser(c);
    const id = z.string().uuid().parse(c.req.param("id"));
    const body = z
      .object({ approve: z.boolean(), alias: z.string().optional() })
      .strict()
      .parse(await c.req.json());
    return ok(
      c,
      body.approve ? await sub.publish(id, user.id, body.alias) : await sub.reject(id, user.id),
    );
  });
  return router;
}
export async function internalBuildContext(co: Coordinator, req: Request) {
  const headers = { "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" };
  try {
    return Response.json(await co.buildContext(req), { status: 200, headers });
  } catch (e) {
    if (e instanceof Error && e.message === "AMBIGUOUS_OR_MISSING_PRODUCER_JOB")
      return Response.json({ ok: false, error: { code: e.message } }, { status: 409, headers });
    throw e;
  }
}
export async function internalDraft(co: Coordinator, req: Request) {
  noBrowser(req);
  try {
    return Response.json({ ok: true, data: await co.stage(req) }, { status: 202 });
  } catch (e) {
    if (e instanceof Error && e.message === "AMBIGUOUS_OR_MISSING_PRODUCER_JOB")
      return Response.json({ ok: false, error: { code: e.message } }, { status: 409 });
    throw e;
  }
}
