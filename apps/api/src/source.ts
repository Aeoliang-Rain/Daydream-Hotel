import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type { createOpenApiRouter } from "./lib/openapi.js";

export function sourceFiles() {
  const meta = JSON.parse(readFileSync(new URL("./source.json", import.meta.url), "utf8"));
  if (
    !/^[a-f0-9]{64}$/.test(meta.rootTreeOid) ||
    meta.license !== "AGPL-3.0-only" ||
    meta.url !== "/api/v1/meta/source/archive"
  )
    throw Error("Invalid source metadata");
  const archive = readFileSync(
    new URL(`../../../corresponding-source/${meta.rootTreeOid}.tar`, import.meta.url),
  );
  if (createHash("sha256").update(archive).digest("hex") !== meta.sha256)
    throw Error("Source archive mismatch");
  return { meta, archive };
}

export function registerSource(app: ReturnType<typeof createOpenApiRouter>) {
  app.get("/api/v1/meta/source", (c) => c.json(sourceFiles().meta));
  app.get("/api/v1/meta/source/archive", (c) => {
    const { meta, archive } = sourceFiles();
    c.header("Content-Type", "application/x-tar");
    c.header("Content-Disposition", `attachment; filename="source-${meta.rootTreeOid}.tar"`);
    return c.body(archive);
  });
}
