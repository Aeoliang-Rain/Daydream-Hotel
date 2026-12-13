import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";

const git = (...args) =>
  execFileSync("git", args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).trimEnd();
assert.equal(git("rev-parse", "--show-object-format"), "sha256");
const rootTreeOid = git("write-tree");
assert(/^[a-f0-9]{64}$/.test(rootTreeOid));
const hash = (b) => createHash("sha256").update(b).digest("hex");
for (const record of git("ls-tree", "-rz", rootTreeOid).split("\0").filter(Boolean)) {
  const match = /^100(?:644|755) blob ([a-f0-9]{64})\t([a-zA-Z0-9_./-]+)$/.exec(record);
  assert(match);
  const [, oid, path] = match;
  assert(
    !/(?:^|\/)(?:\.env(?!\.example$)|\.git\/|node_modules\/|data\/|dist(?:-release)?\/)|\.(?:key|pem|pfx)$/i.test(
      path,
    ),
  );
  const body = readFileSync(path);
  assert.equal(
    hash(Buffer.concat([Buffer.from(`blob ${body.length}\0`), body])),
    oid,
    "Stage the exact source before building",
  );
}
const archive = execFileSync(
  "git",
  ["archive", "--format=tar", "--mtime=2000-01-01T00:00:00Z", rootTreeOid],
  { maxBuffer: 64 * 1024 * 1024 },
);
mkdirSync("corresponding-source", { recursive: true });
writeFileSync(`corresponding-source/${rootTreeOid}.tar`, archive);
const { version, license } = JSON.parse(readFileSync("package.json"));
writeFileSync(
  "apps/api/dist/source.json",
  JSON.stringify({
    license,
    version,
    rootTreeOid,
    sha256: hash(archive),
    url: "/api/v1/meta/source/archive",
  }),
);
console.log("Corresponding source", version, rootTreeOid, hash(archive));
