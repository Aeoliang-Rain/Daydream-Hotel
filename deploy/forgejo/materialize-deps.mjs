import assert from "node:assert/strict";
import { createHash, timingSafeEqual } from "node:crypto";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { gunzipSync } from "node:zlib";
import { parseLockedGraph } from "../../scripts/box-policy.mjs";

const MAX_TAR_UNCOMPRESSED = 16 * 1024 * 1024;
const MAX_TOTAL_UNCOMPRESSED = 64 * 1024 * 1024;
const MAX_TOTAL_FILES = 4096;
const PKG_ID_RE =
  /^((?:@[a-z0-9-]+\/)?[a-z0-9][a-z0-9._-]*)@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/;
const PAX_KEYS = new Set([
  "path",
  "size",
  "mtime",
  "atime",
  "ctime",
  "uid",
  "gid",
  "uname",
  "gname",
]);
const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const decodeUtf8 = (bytes) => new TextDecoder("utf-8", { fatal: true }).decode(bytes);

function verifyIntegrity(bytes, integrity) {
  assert(typeof integrity === "string");
  const match = /^(sha256|sha384|sha512)-([A-Za-z0-9+/=]+)$/.exec(integrity);
  assert(match);
  const [, algorithm, expectedBase64] = match;
  const actual = createHash(algorithm).update(bytes).digest();
  const expected = Buffer.from(expectedBase64, "base64");
  assert(
    expected.toString("base64") === expectedBase64 &&
      actual.length === expected.length &&
      timingSafeEqual(actual, expected),
  );
}

function parseOctal(bytes) {
  let digits = "";
  let complete = false;
  for (const byte of bytes) {
    if (byte >= 48 && byte <= 55) {
      assert(!complete);
      digits += String.fromCharCode(byte);
    } else {
      assert(byte === 0 || byte === 32);
      if (digits.length > 0) complete = true;
    }
  }
  assert(digits.length > 0 && digits.length <= 16);
  const value = Number.parseInt(digits, 8);
  assert(Number.isSafeInteger(value) && value >= 0);
  return value;
}

function isZeroBlock(block) {
  return block.every((byte) => byte === 0);
}

function decodeCString(bytes) {
  const end = bytes.indexOf(0);
  if (end !== -1) assert(bytes.subarray(end).every((byte) => byte === 0));
  return decodeUtf8(end === -1 ? bytes : bytes.subarray(0, end));
}

function parsePax(data) {
  const values = {};
  let offset = 0;
  while (offset < data.length) {
    const space = data.indexOf(0x20, offset);
    assert(space > offset);
    const lengthText = data.subarray(offset, space).toString("ascii");
    assert(/^[1-9]\d*$/.test(lengthText));
    const length = Number(lengthText);
    assert(Number.isSafeInteger(length) && length > space - offset + 1);
    const end = offset + length;
    assert(end <= data.length && data[end - 1] === 0x0a);
    const record = data.subarray(space + 1, end - 1);
    const separator = record.indexOf(0x3d);
    assert(separator > 0);
    const key = record.subarray(0, separator).toString("ascii");
    assert(PAX_KEYS.has(key) && !Object.hasOwn(values, key));
    values[key] = decodeUtf8(record.subarray(separator + 1));
    offset = end;
  }
  assert.equal(offset, data.length);
  return values;
}

function headerPath(header) {
  const name = decodeCString(header.subarray(0, 100));
  const magic = header.subarray(257, 262).toString("ascii");
  const version = header.subarray(263, 265).toString("ascii");
  if (magic === "ustar" && version === "00") {
    const prefix = decodeCString(header.subarray(345, 500));
    if (prefix.length > 0) return `${prefix}/${name}`;
  }
  return name;
}

function validateSegment(segment) {
  assert(segment.length > 0 && segment !== "." && segment !== "..");
  assert(
    segment !== "node_modules" &&
      segment !== ".git" &&
      segment !== ".env" &&
      segment !== ".npmrc",
  );
  assert(!segment.startsWith(".wh."));
}

function validateTopName(top) {
  assert(/^[A-Za-z0-9@][A-Za-z0-9@._+_-]*$/.test(top) && top.length <= 256);
  validateSegment(top);
}

function normalizeEntryPath(raw, type) {
  assert(typeof raw === "string" && raw.length > 0);
  assert(!raw.startsWith("/") && !raw.includes("\\") && !raw.includes("\0"));
  assert(!raw.includes(".."));
  let path = raw.startsWith("./") ? raw.slice(2) : raw;
  if (type === "5" && path.endsWith("/")) path = path.slice(0, -1);
  assert(path.length > 0);
  const parts = path.split("/");
  assert(parts.every((part) => part.length > 0 && part !== "." && part !== ".."));
  return parts;
}

export function extractVerifiedTarball(tgzBytes, integrity) {
  assert(tgzBytes instanceof Uint8Array);
  verifyIntegrity(tgzBytes, integrity);
  const archive = gunzipSync(tgzBytes, { maxOutputLength: MAX_TAR_UNCOMPRESSED });
  assert(archive.length % 512 === 0);
  const files = new Map();
  let offset = 0;
  let topPrefix = null;
  let pendingPax = null;
  let pendingLongname = null;
  let ended = false;
  while (offset < archive.length) {
    assert(offset + 512 <= archive.length);
    const header = archive.subarray(offset, offset + 512);
    offset += 512;
    if (isZeroBlock(header)) {
      assert(pendingPax === null && pendingLongname === null);
      for (let index = offset; index < archive.length; index++) {
        assert.equal(archive[index], 0);
      }
      ended = true;
      break;
    }
    let checksum = 0;
    for (let index = 0; index < 512; index++) {
      checksum += index >= 148 && index < 156 ? 32 : header[index];
    }
    assert.equal(checksum, parseOctal(header.subarray(148, 156)));
    const headerSize = parseOctal(header.subarray(124, 136));
    const type = String.fromCharCode(header[156]);
    if (type === "x") {
      assert(pendingPax === null);
      const nextOffset = offset + Math.ceil(headerSize / 512) * 512;
      assert(offset + headerSize <= archive.length && nextOffset <= archive.length);
      const values = parsePax(archive.subarray(offset, offset + headerSize));
      let paxSize = null;
      if (Object.hasOwn(values, "size")) {
        assert(/^(?:0|[1-9]\d*)$/.test(values.size));
        paxSize = Number(values.size);
        assert(Number.isSafeInteger(paxSize) && paxSize <= MAX_TAR_UNCOMPRESSED);
        assert(paxSize <= archive.length - nextOffset);
      }
      pendingPax = { values, size: paxSize };
      offset = nextOffset;
      continue;
    }
    if (type === "L") {
      assert(pendingLongname === null);
      const nextOffset = offset + Math.ceil(headerSize / 512) * 512;
      assert(offset + headerSize <= archive.length && nextOffset <= archive.length);
      pendingLongname = decodeCString(archive.subarray(offset, offset + headerSize));
      offset = nextOffset;
      continue;
    }
    assert(type === "0" || type === "\0" || type === "5");
    const paxValues = pendingPax?.values ?? null;
    const paxSize = pendingPax?.size ?? null;
    const longname = pendingLongname;
    pendingPax = null;
    pendingLongname = null;
    const size = paxSize ?? headerSize;
    assert(Number.isSafeInteger(size) && size <= MAX_TAR_UNCOMPRESSED);
    const nextOffset = offset + Math.ceil(size / 512) * 512;
    assert(offset + size <= archive.length && nextOffset <= archive.length);
    const data = archive.subarray(offset, offset + size);
    offset = nextOffset;
    let rawPath = longname;
    if (paxValues && Object.hasOwn(paxValues, "path")) rawPath = paxValues.path;
    else if (rawPath === null) rawPath = headerPath(header);
    const parts = normalizeEntryPath(rawPath, type);
    const top = parts[0];
    const rest = parts.slice(1);
    if (topPrefix === null) {
      validateTopName(top);
      topPrefix = top;
    } else {
      assert.equal(top, topPrefix);
    }
    if (rest.length === 0) {
      assert.equal(type, "5");
      validateTopName(top);
      continue;
    }
    for (const segment of rest) validateSegment(segment);
    const rel = rest.join("/");
    assert(rel.length <= 256);
    if (type === "5") continue;
    assert(!files.has(rel));
    files.set(rel, Buffer.from(data));
  }
  assert(ended);
  return files;
}

function encodeKey(key) {
  const encoded = key.replaceAll("/", "+");
  assert(/^[A-Za-z0-9@.+_()-]+$/.test(encoded) && !encoded.includes(".."));
  return encoded;
}

function snapshotBase(snapKey) {
  return snapKey.includes("(") ? snapKey.slice(0, snapKey.indexOf("(")) : snapKey;
}

function packageName(base) {
  const match = PKG_ID_RE.exec(base);
  assert(match);
  return match[1];
}

export function materializeDeps(sourceDir, tarballDir, destDir) {
  const pkg = JSON.parse(readFileSync(join(sourceDir, "package.json"), "utf8"));
  const lockPath = join(sourceDir, "pnpm-lock.yaml");
  const lock = existsSync(lockPath) ? readFileSync(lockPath, "utf8") : undefined;
  const { directDeps, packages, snapshots, rootEdges } = parseLockedGraph(pkg, lock);
  if (directDeps.length === 0) return null;
  const index = JSON.parse(readFileSync(join(tarballDir, "index.json"), "utf8"));
  assert(isRecord(index) && isRecord(index.packages));
  const extracted = new Map();
  let totalBytes = 0;
  let totalFiles = 0;
  for (const pkgId of Object.keys(packages).sort()) {
    const pkgEntry = packages[pkgId];
    const record = index.packages[pkgId];
    assert(isRecord(record));
    const file = record.file;
    assert(
      typeof file === "string" &&
        file.length > 0 &&
        file !== "." &&
        file !== ".." &&
        !file.includes("/") &&
        !file.includes("\\") &&
        !file.includes("\0"),
    );
    if (Object.hasOwn(record, "integrity"))
      assert.equal(record.integrity, pkgEntry.resolution.integrity);
    const tarballPath = join(tarballDir, file);
    const stat = lstatSync(tarballPath);
    assert(stat.isFile() && !stat.isSymbolicLink() && stat.nlink === 1);
    const files = extractVerifiedTarball(readFileSync(tarballPath), pkgEntry.resolution.integrity);
    for (const data of files.values()) {
      totalBytes += data.length;
      totalFiles += 1;
      assert(totalBytes <= MAX_TOTAL_UNCOMPRESSED && totalFiles <= MAX_TOTAL_FILES);
    }
    extracted.set(pkgId, files);
  }
  const pnpmDir = join(destDir, ".pnpm");
  let writtenBytes = 0;
  let writtenFiles = 0;
  for (const snapKey of Object.keys(snapshots)) {
    const base = snapshotBase(snapKey);
    const pkgName = packageName(base);
    const files = extracted.get(base);
    assert(files);
    const targetDir = join(pnpmDir, encodeKey(snapKey), "node_modules", pkgName);
    mkdirSync(targetDir, { recursive: true });
    for (const [rel, data] of files) {
      writtenBytes += data.length;
      writtenFiles += 1;
      assert(writtenBytes <= MAX_TOTAL_UNCOMPRESSED && writtenFiles <= MAX_TOTAL_FILES);
      const output = join(targetDir, ...rel.split("/"));
      mkdirSync(dirname(output), { recursive: true });
      writeFileSync(output, data, { mode: 0o644 });
      chmodSync(output, 0o644);
    }
  }
  const pnpmRoot = realpathSync(pnpmDir);
  function linkPackage(linkPath, targetDir) {
    const resolved = realpathSync(targetDir);
    assert(resolved.startsWith(pnpmRoot + sep));
    mkdirSync(dirname(linkPath), { recursive: true });
    let linkTarget = relative(dirname(linkPath), targetDir);
    if (process.platform === "win32") {
      linkTarget = resolve(targetDir);
    }
    symlinkSync(linkTarget, linkPath, process.platform === "win32" ? "junction" : "dir");
  }
  for (const [directName, targetSnapKey] of Object.entries(rootEdges)) {
    const linkPath = join(destDir, "node_modules", directName);
    const targetDir = join(pnpmDir, encodeKey(targetSnapKey), "node_modules", directName);
    linkPackage(linkPath, targetDir);
  }
  for (const [snapKey, snapEntry] of Object.entries(snapshots)) {
    const selfPkgName = packageName(snapshotBase(snapKey));
    const snapNodeModules = join(pnpmDir, encodeKey(snapKey), "node_modules");
    const deps = {
      ...(snapEntry.optionalDependencies ?? {}),
      ...(snapEntry.dependencies ?? {}),
    };
    for (const [depName, depVer] of Object.entries(deps)) {
      const depSnapKey = `${depName}@${depVer}`;
      const required = Object.hasOwn(snapEntry.dependencies ?? {}, depName);
      if (!Object.hasOwn(snapshots, depSnapKey)) {
        assert(!required);
        continue;
      }
      if (depName === selfPkgName) continue;
      const linkPath = join(snapNodeModules, depName);
      const targetDir = join(pnpmDir, encodeKey(depSnapKey), "node_modules", depName);
      linkPackage(linkPath, targetDir);
    }
  }
  return { depsRoot: join(destDir, "node_modules"), depsStoreRoot: pnpmDir };
}
