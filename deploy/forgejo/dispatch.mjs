import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { setTimeout as pause } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import { ForgeReader } from "../../apps/api/dist/modules/forgejo/client.js";

const expected = "f64f0e4926383c9777a4b65251ac03401ba03ba74a7c4fdb20531360bc3be52d";
const sha = (b) => createHash("sha256").update(b).digest("hex");
export async function admit(db, client) {
  assert.equal(client.config.workflowDigest, expected);
  const { rows } = await db.query(`SELECT j.id,j.run_id,j.repo_id,j.attempt,j.commit_sha,j.job_id,
   sha256(j.workflow_payload) payload,r.workflow_id,r.workflow_directory,r.event,r.trigger_event,r.ref,r.trigger_user_id
   FROM action_run_job j JOIN action_run r ON j.run_id=r.id AND j.repo_id=r.repo_id AND j.commit_sha=r.commit_sha
   WHERE j.runs_on::jsonb='["daydream-held"]'::jsonb AND NOT r.is_fork_pull_request
   AND r.pull_request_id=0 AND coalesce(r.workflow_source_commit,'')=''
   AND (SELECT count(*) FROM action_run_job x WHERE x.run_id=r.id)=1
   AND r.event='push' AND r.workflow_id='release.yml' AND r.ref LIKE 'refs/tags/v%' ORDER BY j.id`);
  for (const row of rows) {
    if (
      row.event !== "push" ||
      row.trigger_event !== "push" ||
      row.workflow_id !== "release.yml" ||
      row.workflow_directory !== ".forgejo/workflows" ||
      row.job_id !== "package" ||
      !/^refs\/tags\/v\d+\.\d+\.\d+(?:-[\w.-]+)?$/.test(row.ref)
    )
      continue;
    try {
      const repo = await client.repository(row.repo_id);
      await client.source(repo, row.ref, row.commit_sha);
      const result = await db.query(
        `INSERT INTO release_dispatch(job_id,run_id,commit_sha,workflow_digest,payload_digest,attempt)
       VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(job_id) DO UPDATE SET attempt=excluded.attempt
       WHERE release_dispatch.commit_sha=excluded.commit_sha AND release_dispatch.payload_digest=excluded.payload_digest
       AND release_dispatch.run_id=excluded.run_id`,
        [row.id, row.run_id, row.commit_sha, expected, row.payload, row.attempt],
      );
      assert.equal(result.rowCount, 1);
      await db.query(
        `WITH opened AS (UPDATE action_run_job SET runs_on='["daydream-release"]' WHERE id=$1 AND attempt=$2 AND runs_on::jsonb='["daydream-held"]'::jsonb returning repo_id,owner_id)
       UPDATE action_tasks_version v SET version=version+1 FROM opened o WHERE v.repo_id in (0,o.repo_id) AND v.owner_id in (0,o.owner_id)`,
        [row.id, row.attempt],
      );
    } catch {
      console.error("Release held", row.id);
    }
  }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const require = createRequire(new URL("../../apps/api/package.json", import.meta.url));
  const { Pool } = require("pg");
  const db = new Pool({ connectionString: process.env.FORGE_DATABASE_URL, max: 2 });
  assert.equal(sha(readFileSync(new URL("release.yml", import.meta.url))), expected);
  const config = JSON.parse(readFileSync(process.env.DISPATCH_CONFIG, "utf8"));
  assert(config.gitOrigin && config.readToken?.length >= 32 && process.env.FORGE_DATABASE_URL);
  const internalOrigin = process.env.GIT_INTERNAL_ORIGIN || config.internalOrigin;
  const client = new ForgeReader({
    ...config,
    ...(internalOrigin ? { internalOrigin } : {}),
    workflowDigest: expected,
  });
  await db.query(readFileSync(new URL("dispatch.sql", import.meta.url), "utf8"));
  for (;;) {
    await admit(db, client);
    writeFileSync("/tmp/ready", String(Date.now()));
    await pause(1000);
  }
}
