import { lookup } from "node:dns/promises";
import { request } from "node:https";
import { BlockList, isIP } from "node:net";
import { ensure } from "../forgejo/common.js";

export type Destination = {
  origin: string;
  redirects?: string[];
  privateAddresses?: Record<string, string[]>;
  token?: string;
};
const reserved = new BlockList();
const v6 = new BlockList();
const privateSpace = new BlockList();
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
] as const)
  reserved.addSubnet(network, bits);
for (const [network, bits] of [
  ["10.0.0.0", 8],
  ["172.16.0.0", 12],
  ["192.168.0.0", 16],
] as const)
  privateSpace.addSubnet(network, bits);
privateSpace.addSubnet("fc00::", 7, "ipv6");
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
] as const)
  v6.addSubnet(network, bits, "ipv6");
export function checkDestination(url: URL, address: string, policy: Destination) {
  const family = isIP(address);
  ensure(
    url.protocol === "https:" &&
      !url.username &&
      !url.password &&
      !url.hash &&
      [policy.origin, ...(policy.redirects ?? [])].includes(url.origin) &&
      family,
  );
  const kind = family === 4 ? "ipv4" : "ipv6";
  ensure(!reserved.check(address, kind) && (family !== 6 || !v6.check(address, "ipv6")));
  if (privateSpace.check(address, kind))
    ensure(policy.privateAddresses?.[url.origin]?.includes(address));
}
export class Downloader {
  private readonly deadline = AbortSignal.timeout(30000);
  private remaining = 32 * 1024 * 1024;
  constructor(readonly policy: Destination) {}
  async read(path: string, max: number, body?: Buffer) {
    let url = new URL(path, this.policy.origin);
    ensure(url.origin === this.policy.origin);
    let credentials = true;
    for (let hop = 0; hop <= 4; hop++) {
      const origin = url.origin;
      ensure(
        url.protocol === "https:" &&
          !url.username &&
          !url.password &&
          !url.hash &&
          [this.policy.origin, ...(this.policy.redirects ?? [])].includes(origin),
      );
      const host = url.hostname.replace(/^\[|\]$/g, "");
      const signal = this.deadline;
      signal.throwIfAborted();
      const records = await Promise.race([
        lookup(host, { all: true }),
        new Promise<never>((_, reject) =>
          signal.addEventListener("abort", () => reject(signal.reason), { once: true }),
        ),
      ]);
      ensure(records.length);
      for (const record of records) checkDestination(url, record.address, this.policy);
      const peer = records[0]!;
      const result = await new Promise<{ location: string } | { data: Buffer }>(
        (resolve, reject) => {
          // Pin the TCP peer while leaving certificate validation and SNI bound to the original host.
          const req = request(
            url,
            {
              signal,
              agent: false,
              family: peer.family,
              lookup: (_name, _options, cb) => cb(null, peer.address, peer.family),
              method: body ? "POST" : "GET",
              headers: {
                ...(body
                  ? {
                      "Content-Type": "application/x-git-upload-pack-request",
                      "Content-Length": body.length,
                    }
                  : {}),
                ...(credentials && this.policy.token
                  ? { Authorization: `Bearer ${this.policy.token}` }
                  : {}),
              },
            },
            (res) => {
              (async () => {
                try {
                  if ([301, 302, 303, 307, 308].includes(res.statusCode ?? 0)) {
                    ensure(res.headers.location && !body);
                    resolve({ location: res.headers.location });
                    return;
                  }
                  ensure(
                    res.statusCode === 200 &&
                      !res.headers["content-encoding"] &&
                      Number(res.headers["content-length"] ?? 0) <= Math.min(max, this.remaining),
                  );
                  const chunks: Buffer[] = [];
                  let n = 0;
                  for await (const chunk of res) {
                    n += chunk.length;
                    this.remaining -= chunk.length;
                    ensure(n <= max && this.remaining >= 0);
                    chunks.push(chunk);
                  }
                  ensure(res.complete);
                  resolve({ data: Buffer.concat(chunks, n) });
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
                ensure(socket.remoteAddress === peer.address);
                checkDestination(url, socket.remoteAddress, this.policy);
                req.end(body);
              } catch {
                req.destroy(Error("UNTRUSTED_PEER"));
              }
            }),
          );
        },
      );
      if ("data" in result) return result.data;
      url = new URL(result.location, url);
      if (url.origin !== origin) credentials = false;
    }
    throw Error("REDIRECT_LIMIT");
  }
}
