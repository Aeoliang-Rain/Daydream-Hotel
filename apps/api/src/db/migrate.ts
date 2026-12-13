import { assertValidConfig, loadConfig } from "../config.js";
import { assertAdminReady, createDatabase, ensureBootstrapAdmin } from "./index.js";

async function run() {
  const config = loadConfig();
  assertValidConfig(config);
  const handle = createDatabase(config.databaseUrl);
  try {
    console.log("[db:migrate] Running PostgreSQL migrations...");
    await handle.migrate();
    await ensureBootstrapAdmin(handle.db, config);
    await assertAdminReady(handle.db, config);
    console.log("[db:migrate] Migrations applied successfully.");
  } finally {
    await handle.close();
  }
}

run().catch(() => {
  console.error("[db:migrate] Migration failed. Check database connectivity and migration state.");
  process.exit(1);
});
