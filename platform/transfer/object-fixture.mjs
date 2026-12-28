import { createHash } from "node:crypto";
import {
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
// Disposable loopback object fixture for the cross-backend integration test.
// It emulates storage semantics, and does not claim to validate IAM or SigV4.
import { createServer } from "node:http";
import { join } from "node:path";

const [dir, instance, access] = process.argv.slice(2);
if (!process.send || !dir || !/^[a-z0-9-]{36}$/.test(instance) || !access)
  throw Error("IPC required");
const root = "/ddh-qa/";
const prefix = `isolated/${instance}/`;
const checkPrefix = `${prefix}checks/`;
const accept = new RegExp(`^${prefix}([0-9a-f]{2})/([0-9a-f]{64})$`);
const http = createServer(async (req, res) => {
  res.on("finish", () =>
    console.log(req.method, u.pathname.replace(/[0-9a-f-]{24,}/g, "asset"), res.statusCode),
  );
  function fail(code) {
    res.writeHead(code);
    res.end();
  }
  const u = new URL(req.url, "http://localhost");
  if (!req.headers.authorization?.includes(`Credential=${access}/`)) return fail(403);
  if (
    u.pathname.replace(/\/?$/, "/") === root &&
    u.searchParams.has("list-type") &&
    req.method === "GET"
  ) {
    const keys = [];
    for (const shard of readdirSync(dir).filter((v) => /^[0-9a-f]{2}$/.test(v))) {
      for (const f of readdirSync(join(dir, shard))) keys.push(`${prefix + shard}/${f}`);
    }
    const rows = keys.map(
      (k) =>
        `<Contents><Key>${k}</Key><LastModified>2025-01-01T00:00:00Z</LastModified><ETag>ddh-test</ETag><Size>1024</Size><StorageClass>STANDARD</StorageClass></Contents>`,
    );
    res.writeHead(200, { "Content-Type": "application/xml" });
    res.end(
      `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>ddh-qa</Name><Prefix>${prefix}</Prefix><KeyCount>${keys.length}</KeyCount><IsTruncated>false</IsTruncated>${rows.join("")}</ListBucketResult>`,
    );
    return;
  }
  // The SDK also sends a single removal in a DeleteObjects envelope.
  const envelope =
    req.method === "POST" &&
    u.pathname.replace(/\/?$/, "/") === root &&
    u.searchParams.has("delete");
  let object;
  if (envelope) {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks).toString("utf8");
    if (body.length > 2048) return fail(400);
    const keys = [...body.matchAll(/<Key>([^<]+)<\/Key>/g)];
    if (keys.length !== 1) return fail(400);
    object = keys[0][1];
  } else {
    if (!u.pathname.startsWith(root)) return fail(403);
    object = decodeURIComponent(u.pathname.slice(root.length));
  }
  if (!lstatSync(dir).isDirectory()) return fail(403);
  const parts = accept.exec(object);
  let path;
  if (parts?.[2].startsWith(parts[1])) {
    const shard = join(dir, parts[1]);
    const existing = lstatSync(shard, { throwIfNoEntry: false });
    if (existing && !existing.isDirectory()) return fail(403);
    if (!existing && req.method === "PUT") mkdirSync(shard);
    path = join(shard, parts[2]);
  } else if (
    object.startsWith(checkPrefix) &&
    /^[a-z0-9-]{36}$/.test(object.slice(checkPrefix.length))
  ) {
    path = join(dir, `probe-${object.slice(checkPrefix.length)}`);
  } else return fail(403);
  const file = lstatSync(path, { throwIfNoEntry: false });
  if (file && !file.isFile()) return fail(403);
  if (envelope || req.method === "DELETE") {
    if (file) unlinkSync(path);
    if (envelope) {
      res.writeHead(200, { "Content-Type": "application/xml" });
      res.end(
        `<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Deleted><Key>${object}</Key></Deleted></DeleteResult>`,
      );
    } else {
      res.writeHead(204);
      res.end();
    }
    return;
  }
  if (req.method === "PUT") {
    if (req.headers["if-none-match"] !== "*" || file) return fail(412);
    const chunks = [];
    let n = 0;
    for await (const c of req) {
      n += c.byteLength;
      if (n > 524288) return fail(413);
      chunks.push(c);
    }
    const data = Buffer.concat(chunks);
    writeFileSync(path, data, { mode: 0o600, flag: "wx" });
    res.writeHead(200, { ETag: createHash("sha256").update(data).digest("hex") });
    res.end();
  } else if ((req.method === "GET" || req.method === "HEAD") && file) {
    const body = readFileSync(path);
    res.writeHead(200, {
      "Content-Length": body.length,
      ETag: createHash("sha256").update(body).digest("hex"),
      "Last-Modified": "Wed, 01 Jan 2025 00:00:00 GMT",
    });
    res.end(req.method === "HEAD" ? undefined : body);
  } else fail(404);
});
http.listen(0, "127.0.0.1", () => process.send(http.address().port));
process.on("disconnect", () => {
  http.closeAllConnections();
  http.close();
});
