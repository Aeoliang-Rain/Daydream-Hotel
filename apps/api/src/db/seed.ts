import { assertValidConfig, loadConfig } from "../config.js";
import { createDatabase, ensureBootstrapAdmin } from "./index.js";
async function seed() {
  if (process.env.NODE_ENV === "production") throw Error("Production seed disabled");
  const config = loadConfig();
  assertValidConfig(config);
  const handle = createDatabase(config.databaseUrl);
  try {
    await handle.migrate(config);
    await ensureBootstrapAdmin(handle.db, config);
  } finally {
    await handle.close();
  }
}
seed().catch(() => {
  console.error("OIDC seed failed");
  process.exitCode = 1;
});
