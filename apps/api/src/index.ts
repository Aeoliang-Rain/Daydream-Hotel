import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { access, mkdir, open, unlink } from "node:fs/promises";
import { join } from "node:path";
import { serve } from "@hono/node-server";
import { createApp } from "./app.js";
import { assertValidConfig, loadConfig } from "./config.js";
import { assertAdminReady, createDatabase, ensureBootstrapAdmin } from "./db/index.js";
import { seedDatabase } from "./db/seed.js";
import { sourceFiles } from "./source.js";

import { sweepIncompleteSandboxClears } from "./modules/sandbox.js";
async function bootstrap() {
  const config = loadConfig();
  assertValidConfig(config);
  if (config.isProduction) sourceFiles();
  const handle = createDatabase(config.databaseUrl);

  try {
    await handle.migrate();
    await ensureBootstrapAdmin(handle.db, config);
    await assertAdminReady(handle.db, config);

    if (process.env.SEED_ON_START === "true") {
      await seedDatabase(handle.db, config.bootstrapAdminPassword || "daydream-dev-password");
    }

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
    const app = createApp({ db: handle.db, config });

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

    const shutdown = async () => {
      server.close();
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

bootstrap().catch(() => {
  console.error(
    "[Daydream Hotel API] Bootstrap failed. Check configuration, migration and administrator readiness.",
  );
  process.exit(1);
});
