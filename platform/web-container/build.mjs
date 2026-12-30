// Make an origin-specific Firefox package. Never request access to all hosts.
import { createHash } from "node:crypto";
import { copyFile, mkdir, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export async function assemble(origin, directory) {
  const entry = new URL(origin);
  if (
    entry.protocol !== "https:" ||
    origin !== entry.origin ||
    !/^[a-z0-9.-]+$/.test(entry.hostname) ||
    entry.hostname.endsWith(".")
  )
    throw Error("Expected a canonical HTTPS hotel origin");
  const key = createHash("sha256").update(origin).digest("hex").slice(0, 20);
  const root = "https://" + entry.hostname + "/";
  const manifest = {
    manifest_version: 2,
    name: "白日梦酒店独立认证 · " + entry.host,
    version: "1.0.0",
    description: "仅为指定酒店建立独立认证和授权容器。身份凭据不会转交给业务页面。",
    browser_specific_settings: {
      gecko: {
        id: "hotel-" + key + "@daydream.local",
        strict_min_version: "140.0",
        data_collection_permissions: { required: ["authenticationInfo"] },
      },
    },
    permissions: [
      root + "*",
      "cookies",
      "contextualIdentities",
      "webRequest",
      "webRequestBlocking",
      "storage",
    ],
    background: { scripts: ["hotel.js", "background.js"], persistent: true },
    content_scripts: [
      {
        matches: ["traveler", "studio", "admin"].map((p) => root + p + "/*"),
        js: ["hotel.js", "content.js"],
        run_at: "document_start",
        all_frames: false,
      },
    ],
    content_security_policy: "default-src 'none'; script-src 'self'; object-src 'none'",
  };
  await mkdir(directory, { recursive: true });
  await writeFile(join(directory, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
  await writeFile(
    join(directory, "hotel.js"),
    "const HOTEL_ORIGIN = " + JSON.stringify(origin) + ";\n",
  );
  for (const name of ["content.js", "background.js"])
    await copyFile(new URL(name, import.meta.url), join(directory, name));
  return manifest;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  if (process.argv.length !== 4)
    throw Error("Usage: node build.mjs https://hotel.example.test <output directory>");
  await assemble(process.argv[2], process.argv[3]);
}
