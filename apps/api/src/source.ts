import { createHash } from "node:crypto";
import { createReadStream, readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { createOpenApiRouter } from "./lib/openapi.js";
import { createRawResponse } from "./lib/response.js";
import { downloadStream } from "./modules/files/index.js";

export interface SourceMetadata {
  rootTreeOid: string;
  license: string;
  url: string;
  sha256: string;
  version?: string;
  [key: string]: unknown;
}

export interface VerifiedSourceBundle {
  meta: SourceMetadata;
  archivePath: string;
  archiveSize: number;
  etag: string;
}

let cachedSource: VerifiedSourceBundle | null = null;

export function clearSourceCache(): void {
  cachedSource = null;
}

export function verifySourceBundle(
  metaPath: string,
  resolveArchivePath: (rootTreeOid: string) => string,
): VerifiedSourceBundle {
  const meta = JSON.parse(readFileSync(metaPath, "utf8")) as SourceMetadata;
  if (
    !/^[a-f0-9]{64}$/.test(meta.rootTreeOid) ||
    !/^[a-f0-9]{64}$/.test(meta.sha256) ||
    meta.license !== "AGPL-3.0-only" ||
    meta.url !== "/api/v1/meta/source/archive"
  )
    throw Error("Invalid source metadata");
  const archivePath = resolveArchivePath(meta.rootTreeOid);
  const archive = readFileSync(archivePath);
  if (createHash("sha256").update(archive).digest("hex") !== meta.sha256)
    throw Error("Source archive mismatch");
  const st = statSync(archivePath);
  return {
    meta,
    archivePath,
    archiveSize: st.size,
    etag: `"${meta.sha256}"`,
  };
}

export function loadSourceFiles(): VerifiedSourceBundle {
  if (cachedSource) return cachedSource;
  cachedSource = verifySourceBundle(
    fileURLToPath(new URL("./source.json", import.meta.url)),
    (oid) => fileURLToPath(new URL(`../../../corresponding-source/${oid}.tar`, import.meta.url)),
  );
  return cachedSource;
}

/**
 * Validates the corresponding-source metadata and archive once and caches the
 * verified descriptor so subsequent requests never block the event loop with
 * synchronous full-archive reads or SHA-256 hashing.
 */
export function sourceFiles() {
  return loadSourceFiles();
}

export function registerSource(
  app: ReturnType<typeof createOpenApiRouter>,
  loader: () => VerifiedSourceBundle = loadSourceFiles,
) {
  app.get("/api/v1/meta/source", (c) => {
    const { meta, etag } = loader();
    c.header("Cache-Control", "public, max-age=300");
    c.header("ETag", etag);
    if (c.req.header("if-none-match") === etag) return c.body(null, 304);
    return c.json(meta);
  });
  app.get("/api/v1/meta/source/archive", (c) => {
    const { meta, archivePath, archiveSize, etag } = loader();
    if (c.req.header("if-none-match") === etag) {
      return createRawResponse(c, null, {
        status: 304,
        headers: {
          "Cache-Control": "public, max-age=300",
          ETag: etag,
        },
      });
    }
    const stream = downloadStream(createReadStream(archivePath), c.req.raw.signal);
    return createRawResponse(c, stream, {
      status: 200,
      headers: {
        "Content-Type": "application/x-tar",
        "Content-Length": String(archiveSize),
        "Content-Disposition": `attachment; filename="source-${meta.rootTreeOid}.tar"`,
        "Cache-Control": "public, max-age=300",
        ETag: etag,
      },
    });
  });
}
