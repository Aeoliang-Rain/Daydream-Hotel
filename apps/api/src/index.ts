import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { access, mkdir, open, unlink } from "node:fs/promises";
import { Server } from "node:http";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { serve } from "@hono/node-server";
import { sql } from "drizzle-orm";
import { createApp } from "./app.js";
import { assertValidConfig, loadConfig } from "./config.js";
import { assertAdminReady, createDatabase, ensureBootstrapAdmin } from "./db/index.js";
import { cleanupExpiredAuthArtifacts } from "./lib/session-cleanup.js";
import { Revocations } from "./modules/oidc/revocation.js";

import { rows } from "./modules/chat/state.js";
import { attachChat } from "./modules/chat/ws.js";
import { StorageQuota } from "./modules/quota/index.js";
import { expireSnapshots } from "./modules/snapshots/index.js";
import { sourceFiles } from "./source.js";

import type { AppDatabase } from "./db/index.js";
import { type ForgeControl, connectForge } from "./modules/forgejo/control.js";
import { environmentBindings, loadForgeSettings } from "./modules/forgejo/environment.js";
import { verifyCandidate } from "./modules/miniapps/jobs.js";
import { sweepIncompleteSandboxClears } from "./modules/sandbox.js";
export async function bootstrap(forgeControl?: (db: AppDatabase) => ForgeControl) {
  const enabled = process.env.FORGE_ENABLED === "true";
  if (enabled && !forgeControl) loadForgeSettings();
  const config = loadConfig();
  assertValidConfig(config);
  if (config.isProduction) sourceFiles();
  const handle = createDatabase(config.databaseUrl);

  try {
    await handle.migrate(config);
    await ensureBootstrapAdmin(handle.db, config);
    await assertAdminReady(handle.db, config);

    try {
      if (!config.isProduction) await mkdir(config.uploadDir, { recursive: true });
      await access(config.uploadDir, constants.R_OK | constants.W_OK);
      const probe = join(config.uploadDir, `.probe-${randomUUID()}`);
      const f = await open(probe, "wx+");
      try {
        await f.writeFile("ok");
        const b = Buffer.alloc(2);
        await f.read(b, 0, 2, 0);
        if (b.toString() !== "ok") throw new Error();
      } finally {
        await f.close();
        await unlink(probe);
      }
    } catch {
      console.error("UPLOAD_DIR 不可读写，请核对挂载目录和 UID/GID 1000:1000");
      throw new Error();
    }
    void sweepIncompleteSandboxClears(handle.db, config.uploadDir, { batchLimit: 100 }).catch(() =>
      console.error("附件清理待重试"),
    );
    const installation =
      enabled && !forgeControl ? await environmentBindings(handle.db, config) : undefined;
    const control = forgeControl?.(handle.db) ?? installation?.control;
    const forge = control
      ? await connectForge(handle.db, {
          ...control,
          validateData: (app, job) => verifyCandidate(config, app, job),
        })
      : undefined;
    const revocations = installation?.bindings.revocations ?? new Revocations(handle.db, config);
    const scan = setInterval(
      () => void revocations.scan().catch(() => console.error("Revocation scan failed")),
      1000,
    );
    const quota =
      installation?.bindings.quota ??
      new StorageQuota(handle.db, config.uploadDir, config.instanceTimezone);
    const sockets: { disconnect?: (instance: string, user: string) => void } = {};
    config.chat = {
      instanceId: config.instanceId,
      quota,
      registerChatRevocationHook(hook) {
        revocations.registerChatRevocationHook(hook, async (instance, user) =>
          sockets.disconnect?.(instance, user),
        );
      },
      async canLaunch(tx, userId, localAppUuid) {
        if (!forge) return null;
        const result = await rows<{ slug: string }>(
          tx,
          sql`SELECT p.item->>'slug' AS slug FROM catalog_packages p
        JOIN users u ON u.instance_id=p.instance_id AND u.id=${userId} AND u.status='active'
        WHERE p.instance_id=${config.instanceId} AND p.local_app_uuid=${localAppUuid} AND p.active
        FOR SHARE OF p,u`,
        );
        return result[0]?.slug ?? null;
      },
    };
    let recovery: Promise<void> | undefined;
    function sweep() {
      recovery ??= expireSnapshots(handle.db, quota, config.instanceId)
        .then(() => quota.recover(config.instanceId))
        .then(() => cleanupExpiredAuthArtifacts(handle.db, config.instanceId).then(() => undefined))
        .catch(() => console.error("Storage cleanup pending"))
        .finally(() => {
          recovery = undefined;
        });
    }
    sweep();
    const storageTimer = setInterval(sweep, 60000);
    const app = createApp({
      db: handle.db,
      config,
      revocations,
      quota,
      forge,
      maintainers: installation?.bindings.maintainers,
    });

    await revocations.start();
    const server = serve(
      {
        fetch: app.fetch,
        hostname: config.apiHost,
        port: config.apiPort,
      },
      (info) => {
        console.log(`[Daydream Hotel API] Listening on http://localhost:${info.port}`);
      },
    );

    if (!(server instanceof Server)) throw new Error("HTTP/1.1 required");
    const stopChat = attachChat(server, app, handle.db, config, config.chat);
    sockets.disconnect = stopChat.disconnect;
    const shutdown = async () => {
      stopChat();
      clearInterval(scan);
      clearInterval(storageTimer);
      await recovery;
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await revocations.stop();
      forge?.stop();
      await handle.close();
      process.exit(0);
    };

    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  } catch (e) {
    await handle.close();
    throw e;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  bootstrap().catch(() => {
    console.error(
      "[Daydream Hotel API] Bootstrap failed. Check configuration, migration and administrator readiness.",
    );
    process.exit(1);
  });
