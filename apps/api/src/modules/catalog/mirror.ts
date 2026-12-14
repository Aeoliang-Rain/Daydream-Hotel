import { createHash } from "node:crypto";
import { sql } from "drizzle-orm";
import { principal } from "../forgejo/access.js";
import { bounded, ensure, one, repoPath } from "../forgejo/common.js";
import { Downloader } from "./download.js";
import { hash } from "./producer.js";
import type { Subscriptions } from "./sources.js";

function packet(line: string) {
  return Buffer.from((Buffer.byteLength(line) + 4).toString(16).padStart(4, "0") + line);
}
function lines(bytes: Buffer) {
  const result: string[] = [];
  for (let i = 0; i < bytes.length; ) {
    const header = bytes.toString("ascii", i, i + 4);
    ensure(/^[0-9a-f]{4}$/.test(header));
    const size = Number.parseInt(header, 16);
    if (size === 0) {
      i += 4;
      continue;
    }
    ensure(size > 4 && size + i <= bytes.length);
    result.push(
      bytes
        .toString("latin1", i + 4, i + size)
        .split("\0")[0]!
        .trim(),
    );
    i += size;
  }
  return result;
}
// A pull writes only an immutable snapshot. It cannot enqueue Actions jobs.
export async function mirror(sub: Subscriptions, id: string, tag: string) {
  const source = sub.source(id);
  const path = source.repository;
  ensure(path && /^\/[\w-]+\/[\w-]+\.git$/.test(path));
  const read = new Downloader(source);
  const refs = lines(await read.read(`${path}/info/refs?service=git-upload-pack`, 1048576));
  const ref = `refs/tags/${tag}`;
  const matches = refs.filter((line) => line.endsWith(` ${ref}^{}`));
  if (!matches.length) matches.push(...refs.filter((line) => line.endsWith(` ${ref}`)));
  ensure(matches.length === 1);
  const sha = matches[0]!.split(" ")[0]!;
  ensure(/^[0-9a-f]{40}$/.test(sha));
  const body = Buffer.concat([
    packet(`want ${sha} ofs-delta\n`),
    Buffer.from("0000"),
    packet("done\n"),
  ]);
  const raw = await read.read(`${path}/git-upload-pack`, 16777216, body);
  ensure(raw.subarray(0, 12).toString() === "0008NAK\nPACK");
  const pack = raw.subarray(8);
  ensure(createHash("sha1").update(pack.subarray(0, -20)).digest().equals(pack.subarray(-20)));
  await sub.co.db.execute(
    sql`insert into source_mirrors(instance_id,source_id,tag,commit_sha,pack) values(${sub.instance},${id},${tag},${sha},${pack}) on conflict do nothing`,
  );
  return { tag, sha };
}
export async function promote(
  sub: Subscriptions,
  id: string,
  tag: string,
  sha: string,
  repoId: string,
  user: string,
) {
  const { instance, co } = sub;
  const source = sub.source(id);
  const { client } = co;
  const repository = await client.repository(repoId);
  const path = repoPath(repository);
  const { pack } = await one<{ pack: Buffer }>(
    co.db,
    sql`select pack from source_mirrors where instance_id=${instance} and source_id=${id} and tag=${tag} and commit_sha=${sha}`,
  );
  const template = await new Downloader(source).read(
    `/api/v1/repos${source.repository?.slice(0, -4)}/raw/.forgejo/workflows/release.yml?ref=${sha}`,
    65536,
  );
  ensure(hash(template) === client.config.workflowDigest);
  const before = await principal(co.db, instance, user);
  ensure(await client.can(before, repository, true));
  return co.db.transaction(async (tx) => {
    await one(
      tx,
      sql`select immutable_repo_id from forge_repositories where instance_id=${instance} and immutable_repo_id=${repoId} for share`,
    );
    await client.protectedTag(repository, tag);
    const live = await principal(tx, instance, user, "", true);
    ensure(
      before.epoch === live.epoch &&
        before.actorId === live.actorId &&
        (await client.can(live, repository, true)),
    );
    const target = `refs/tags/${tag}`;
    const input = Buffer.concat([
      packet(`${"0".repeat(40)} ${sha} ${target}\0report-status ofs-delta\n`),
      Buffer.from("0000"),
      pack,
    ]);
    const response = await fetch(
      `${client.config.gitOrigin + path.slice(6)}.git/git-receive-pack`,
      {
        method: "POST",
        signal: AbortSignal.timeout(30000),
        redirect: "error",
        headers: {
          "Content-Type": "application/x-git-receive-pack-request",
          Authorization: `Basic ${Buffer.from(`x-access-token:${client.config.adminToken}`).toString("base64")}`,
        },
        body: new Uint8Array(input),
      },
    );
    const report = lines(await bounded(response, 65536));
    ensure(report.length === 2 && report[0] === "unpack ok" && report[1] === `ok ${target}`);
    return { sha, ref: target };
  });
}
