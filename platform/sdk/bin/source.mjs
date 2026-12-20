// A source submission is a build input. It is deliberately not loadable
// by the dream runtime and contains no Cargo hooks or host file paths.
import { createHash, randomUUID } from "node:crypto";
import { existsSync, realpathSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const lock = "6ad99102fd83b0c1cf69821b35e4a3f232d018f82de55213662971301712e00c";
const sha = (data) => createHash("sha256").update(data).digest("hex");
function requireInput(ok, why) {
  if (!ok) throw Error(why);
}
function dependencies(text) {
  const rows = [];
  const local = [];
  for (const entry of text.replaceAll("\r\n", "\n").split("[[package]]").slice(1)) {
    const get = (k) => entry.match(new RegExp(`^${k} = "([^"]+)"$`, "m"))?.[1];
    const name = get("name");
    const version = get("version");
    const checksum = get("checksum");
    if (!get("source")) {
      local.push([name, version]);
      continue;
    }
    requireInput(
      get("source") === "registry+https://github.com/rust-lang/crates.io-index" &&
        name &&
        version &&
        checksum,
      "RUST_LOCK_MISMATCH",
    );
    rows.push([name, version, checksum].join(" "));
  }
  requireInput(
    sha(rows.sort().join("\n")) === lock &&
      local.length === 2 &&
      local.some(([name, version]) => name === "daydream-guest" && version === "0.5.0"),
    "RUST_LOCK_MISMATCH",
  );
}
export function rustInput(root, entry, read) {
  const role = entry.split("/")[0];
  requireInput(
    (role === "local" || role === "cloud") && /^(local|cloud)\/[\w-]+\.wasm$/.test(entry),
    "RUST_ENTRY",
  );
  const text = (file) => new TextDecoder("utf-8", { fatal: true }).decode(read(`${role}/${file}`));
  dependencies(text("Cargo.lock"));
  const lib = text("src/lib.rs");
  const bindings = existsSync(join(root, role, "src/bindings.rs"))
    ? text("src/bindings.rs")
    : undefined;
  const bytes = Buffer.from(
    JSON.stringify({
      format: "daydream.rust/1",
      toolchain: "1.100.1",
      sdk: "0.5.0",
      lock,
      lib,
      bindings,
    }),
  );
  requireInput(bytes.length <= 192 * 1024, "RUST_SOURCE_LIMIT");
  return bytes;
}
function write(dir, file, data) {
  const tmp = join(dir, `${randomUUID()}.new`);
  writeFileSync(tmp, data, { flag: "wx", mode: 0o600 });
  renameSync(tmp, join(dir, file));
}
export async function sourceProject(project, compiler, compileProject) {
  const root = realpathSync(project);
  const { pkg, report } = await compileProject(root, compiler, (_id, entry, read) =>
    rustInput(root, entry, read),
  );
  const rust = Object.entries(pkg.layers).filter(([, v]) => v.kind === "rust");
  requireInput(rust.length > 0, "RUST_SOURCE_REQUIRED");
  const bytes = Buffer.from(JSON.stringify(pkg));
  requireInput(bytes.length <= 768 * 1024, "PACKAGE_TOO_LARGE");
  const result = {
    ...report,
    format: "daydream.source/1",
    sourceSha256: sha(bytes),
    rustLock: lock,
    rustLayers: rust.map(([id]) => id),
  };
  write(root, "dream.source.lock.json", JSON.stringify(result));
  write(root, "dream.json", bytes);
  return result;
}
