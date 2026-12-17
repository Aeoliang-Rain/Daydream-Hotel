import assert from "node:assert/strict";
import { createHash, timingSafeEqual } from "node:crypto";
import { lookup } from "node:dns/promises";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { request } from "node:https";
import { BlockList, isIP } from "node:net";
import { join } from "node:path";
import { parseLockedGraph } from "../../scripts/box-policy.mjs";

const MAX_TARBALL_BYTES = 8 * 1024 * 1024;
const MAX_TOTAL_BYTES = 32 * 1024 * 1024;
const MAX_PACKUMENT_BYTES = 262144;
const DEADLINE_MS = 30000;
const MAX_REDIRECTS = 4;
const REDIRECT_STATUSES = [301, 302, 303, 307, 308];
const PKG_ID_RE =
  /^((?:@[a-z0-9-]+\/)?[a-z0-9][a-z0-9._-]*)@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/;

const reserved = new BlockList();
for (const [network, bits] of [
  ["0.0.0.0", 8],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["100.64.0.0", 10],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 3],
  ["168.63.129.16", 32],
]) {
  reserved.addSubnet(network, bits);
}
const v6 = new BlockList();
for (const [network, bits] of [
  ["::", 3],
  ["4000::", 2],
  ["8000::", 2],
  ["c000::", 3],
  ["e000::", 4],
  ["f000::", 5],
  ["f800::", 6],
  ["fe00::", 7],
  ["2001::", 23],
  ["2001:db8::", 32],
  ["2002::", 16],
  ["fd00:ec2::254", 128],
]) {
  v6.addSubnet(network, bits, "ipv6");
}
const privateSpace = new BlockList();
for (const [network, bits] of [
  ["10.0.0.0", 8],
  ["172.16.0.0", 12],
  ["192.168.0.0", 16],
]) {
  privateSpace.addSubnet(network, bits);
}
privateSpace.addSubnet("fc00::", 7, "ipv6");

export function checkRegistryDestination(url, address, policy) {
  const family = isIP(address);
  assert(
    url.protocol === "https:" &&
      !url.username &&
      !url.password &&
      !url.hash &&
      [policy.origin, ...(policy.redirects ?? [])].includes(url.origin) &&
      (family === 4 || family === 6),
  );
  const kind = family === 4 ? "ipv4" : "ipv6";
  assert(!reserved.check(address, kind));
  assert(family !== 6 || !v6.check(address, "ipv6"));
  if (privateSpace.check(address, kind))
    assert(policy.privateAddresses?.[url.origin]?.includes(address));
}

export function verifyIntegrity(bytes, integrity) {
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

function parseHttpsOrigin(value) {
  assert(typeof value === "string" && value.length > 0 && value === value.trim());
  assert(!value.includes("..") && !value.includes("\\") && !/\s/.test(value));
  const url = new URL(value);
  assert(
    url.protocol === "https:" &&
      url.origin === value &&
      !url.username &&
      !url.password &&
      !url.search &&
      !url.hash,
  );
  return url.origin;
}

export function parseNpmFetchConfig(env = process.env) {
  const raw = env.EXTERNAL_NPM_REGISTRY_ORIGIN;
  if (raw === undefined || raw === null || raw === "") return null;
  assert(typeof raw === "string" && raw === raw.trim());
  assert(raw.length > 0 && !raw.includes("\\") && !/\s/.test(raw));
  const baseUrl = raw.replace(/\/+$/, "");
  assert(baseUrl.length > 0 && baseUrl.startsWith("https://") && !baseUrl.includes(".."));
  const url = new URL(baseUrl);
  assert(
    url.protocol === "https:" &&
      !url.username &&
      !url.password &&
      !url.search &&
      !url.hash &&
      url.hostname.length > 0,
  );
  const redirects = [];
  const rawRedirects = env.EXTERNAL_NPM_ALLOWED_REDIRECT_ORIGINS;
  if (rawRedirects !== undefined && rawRedirects !== null && rawRedirects !== "") {
    assert(typeof rawRedirects === "string");
    for (const part of rawRedirects.split(",")) {
      const origin = part.trim();
      assert(origin.length > 0);
      redirects.push(parseHttpsOrigin(origin));
    }
  }
  const privateAddresses = {};
  const rawPrivate = env.EXTERNAL_NPM_PRIVATE_ADDRESSES;
  if (rawPrivate !== undefined && rawPrivate !== null && rawPrivate !== "") {
    assert(typeof rawPrivate === "string");
    const parsed = JSON.parse(rawPrivate);
    assert(
      parsed !== null &&
        typeof parsed === "object" &&
        !Array.isArray(parsed) &&
        (Object.getPrototypeOf(parsed) === Object.prototype ||
          Object.getPrototypeOf(parsed) === null),
    );
    for (const [origin, addresses] of Object.entries(parsed)) {
      assert(parseHttpsOrigin(origin) === origin);
      assert(
        Array.isArray(addresses) &&
          addresses.every((address) => typeof address === "string" && isIP(address) !== 0),
      );
      privateAddresses[origin] = [...addresses];
    }
  }
  return { baseUrl, origin: url.origin, redirects, privateAddresses };
}

function headerValue(headers, name) {
  if (!headers) return undefined;
  if (typeof headers.get === "function") return headers.get(name) ?? undefined;
  const key = Object.keys(headers).find((candidate) => candidate.toLowerCase() === name);
  return key === undefined ? undefined : headers[key];
}

function hasContentEncoding(headers) {
  const value = headerValue(headers, "content-encoding");
  return value !== undefined && value !== null && value !== "";
}

function responseBody(body) {
  if (Buffer.isBuffer(body)) return body;
  if (body === undefined || body === null) return Buffer.alloc(0);
  assert(body instanceof Uint8Array || typeof body === "string");
  return Buffer.from(body);
}

export async function fetchLockedTarballs(sourceDir, destDir, env = process.env, options = {}) {
  const pkg = JSON.parse(readFileSync(join(sourceDir, "package.json"), "utf8"));
  const lockPath = join(sourceDir, "pnpm-lock.yaml");
  const lock = existsSync(lockPath) ? readFileSync(lockPath, "utf8") : undefined;
  const { directDeps, packages } = parseLockedGraph(pkg, lock);
  if (directDeps.length === 0) return null;
  const policy = parseNpmFetchConfig(env);
  if (!policy) {
    const error = new Error("EXTERNAL_NPM_FETCH_DISABLED");
    error.code = "EXTERNAL_NPM_FETCH_DISABLED";
    throw error;
  }
  const customTransport = options.transport;
  assert(customTransport === undefined || typeof customTransport === "function");
  const deadline = AbortSignal.timeout(DEADLINE_MS);
  let remainingBytes = MAX_TOTAL_BYTES;

  async function requestOnce(url, maxBytes) {
    deadline.throwIfAborted();
    const host = url.hostname.replace(/^\[|\]$/g, "");
    const records = await new Promise((resolve, reject) => {
      const onAbort = () => reject(deadline.reason);
      deadline.addEventListener("abort", onAbort, { once: true });
      lookup(host, { all: true }).then(
        (addresses) => {
          deadline.removeEventListener("abort", onAbort);
          resolve(addresses);
        },
        (error) => {
          deadline.removeEventListener("abort", onAbort);
          reject(error);
        },
      );
    });
    assert(Array.isArray(records) && records.length > 0);
    for (const record of records) checkRegistryDestination(url, record.address, policy);
    const peer = records[0];
    return new Promise((resolve, reject) => {
      const req = request(
        url,
        {
          signal: deadline,
          agent: false,
          family: peer.family,
          lookup: (_name, _options, callback) => callback(null, peer.address, peer.family),
          headers: { Accept: "application/octet-stream" },
        },
        (res) => {
          (async () => {
            try {
              const status = res.statusCode ?? 0;
              const headers = res.headers;
              assert(!hasContentEncoding(headers));
              if (REDIRECT_STATUSES.includes(status)) {
                resolve({ status, headers, body: Buffer.alloc(0) });
                return;
              }
              const limit = Math.min(maxBytes, remainingBytes);
              assert(Number(res.headers["content-length"] ?? 0) <= limit);
              const chunks = [];
              let length = 0;
              for await (const chunk of res) {
                length += chunk.length;
                assert(length <= limit);
                chunks.push(chunk);
              }
              assert(res.complete);
              resolve({ status, headers, body: Buffer.concat(chunks, length) });
            } finally {
              res.destroy();
            }
          })().catch(reject);
        },
      );
      req.on("error", reject);
      req.on("socket", (socket) =>
        socket.once("secureConnect", () => {
          try {
            assert.equal(socket.remoteAddress, peer.address);
            checkRegistryDestination(url, socket.remoteAddress, policy);
            req.end();
          } catch {
            req.destroy(Error("UNTRUSTED_PEER"));
          }
        }),
      );
    });
  }

  const transport = customTransport ?? requestOnce;
  async function fetchResponse(initialUrl, maxBytes) {
    let url = initialUrl;
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      deadline.throwIfAborted();
      assert(
        url.protocol === "https:" &&
          !url.username &&
          !url.password &&
          !url.hash &&
          [policy.origin, ...(policy.redirects ?? [])].includes(url.origin),
      );
      const response = await transport(url, maxBytes);
      assert(response && typeof response === "object");
      const headers = response.headers ?? {};
      assert(!hasContentEncoding(headers));
      assert(typeof response.status === "number");
      if (REDIRECT_STATUSES.includes(response.status)) {
        const location = headerValue(headers, "location");
        assert(typeof location === "string" && location.length > 0);
        url = new URL(location, url);
        continue;
      }
      const body = responseBody(response.body);
      assert(body.length <= maxBytes && body.length <= remainingBytes);
      remainingBytes -= body.length;
      return { status: response.status, headers, body };
    }
    throw Error("REDIRECT_LIMIT");
  }

  mkdirSync(destDir, { recursive: true });
  const index = { packages: {} };
  let totalBytes = 0;
  for (const pkgId of Object.keys(packages).sort()) {
    const pkgEntry = packages[pkgId];
    const match = PKG_ID_RE.exec(pkgId);
    assert(match);
    const name = match[1];
    const version = match[2];
    const unscoped = name.includes("/") ? name.split("/")[1] : name;
    const primaryUrl = new URL(`${policy.baseUrl}/${name}/-/${unscoped}-${version}.tgz`);
    let response = await fetchResponse(primaryUrl, MAX_TARBALL_BYTES);
    if (response.status === 404) {
      const packumentName = name.startsWith("@") ? name.replace("/", "%2f") : name;
      const packumentUrl = new URL(`${policy.baseUrl}/${packumentName}/${version}`);
      const packumentResponse = await fetchResponse(packumentUrl, MAX_PACKUMENT_BYTES);
      assert.equal(packumentResponse.status, 200);
      const packument = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(packumentResponse.body),
      );
      const tarball = packument?.dist?.tarball;
      assert(typeof tarball === "string" && tarball.length > 0);
      const tarballUrl = new URL(tarball);
      assert(
        tarballUrl.protocol === "https:" &&
          !tarballUrl.username &&
          !tarballUrl.password &&
          !tarballUrl.hash &&
          [policy.origin, ...(policy.redirects ?? [])].includes(tarballUrl.origin),
      );
      response = await fetchResponse(tarballUrl, MAX_TARBALL_BYTES);
    }
    assert.equal(response.status, 200);
    const bytes = response.body;
    verifyIntegrity(bytes, pkgEntry.resolution.integrity);
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    const file = `${sha256}.tgz`;
    const filePath = join(destDir, file);
    if (!existsSync(filePath)) {
      writeFileSync(filePath, bytes, { mode: 0o444 });
      chmodSync(filePath, 0o444);
    }
    index.packages[pkgId] = {
      file,
      integrity: pkgEntry.resolution.integrity,
      size: bytes.length,
    };
    totalBytes += bytes.length;
  }
  const indexPath = join(destDir, "index.json");
  if (existsSync(indexPath)) chmodSync(indexPath, 0o644);
  writeFileSync(indexPath, `${JSON.stringify(index, null, 2)}\n`, { mode: 0o444 });
  chmodSync(indexPath, 0o444);
  return { dir: destDir, count: Object.keys(packages).length, totalBytes };
}
