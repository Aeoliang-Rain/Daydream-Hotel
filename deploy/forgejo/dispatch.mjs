import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { setTimeout as pause } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import { ForgeReader } from "../../apps/api/dist/modules/forgejo/client.js";

const expected = "f64f0e4926383c9777a4b65251ac03401ba03ba74a7c4fdb20531360bc3be52d";
const sha = (b) => createHash("sha256").update(b).digest("hex");
const MAX_WORKFLOW_PAYLOAD_BYTES = 16384;
const ALLOWED_TOP_KEYS = new Set(["name", "on", "permissions", "jobs"]);
const ALLOWED_JOB_KEYS = new Set([
  "name",
  "runs-on",
  "enable-openid-connect",
  "permissions",
  "steps",
]);
const ALLOWED_STEP_KEYS = new Set(["name", "env", "run"]);

function parseYamlScalar(raw) {
  const s = raw.trim();
  if (s === "") return "";
  if (s === "true") return true;
  if (s === "false") return false;
  if (s === "null" || s === "~") return null;
  if (/^[&*!]|^<<$/.test(s)) throw Error("Disallowed YAML directive");
  if (s.startsWith('"')) {
    if (!s.endsWith('"') || s.length < 2) throw Error("Unterminated double-quoted scalar");
    return JSON.parse(s);
  }
  if (s.startsWith("'")) {
    if (!s.endsWith("'") || s.length < 2) throw Error("Unterminated single-quoted scalar");
    return s.slice(1, -1).replaceAll("''", "'");
  }
  if (s.startsWith("[") && s.endsWith("]")) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    const items = [];
    let cur = "";
    let quote = null;
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i];
      if (quote) {
        cur += ch;
        if (ch === "\\" && quote === '"' && i + 1 < inner.length) {
          cur += inner[++i];
        } else if (ch === quote) {
          quote = null;
        }
      } else if (ch === '"' || ch === "'") {
        quote = ch;
        cur += ch;
      } else if (ch === ",") {
        items.push(parseYamlScalar(cur));
        cur = "";
      } else if (ch === "{" || ch === "}" || ch === "[" || ch === "]") {
        throw Error("Nested flow collection rejected");
      } else {
        cur += ch;
      }
    }
    if (quote) throw Error("Unterminated flow string");
    items.push(parseYamlScalar(cur));
    return items;
  }
  if (s.startsWith("{") || s.startsWith("[")) throw Error("Disallowed YAML flow construct");
  return s;
}

function splitKeyValue(text) {
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < text.length) i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === ":" && (i + 1 === text.length || text[i + 1] === " ")) {
      const rawKey = text.slice(0, i).trim();
      const key =
        (rawKey.startsWith('"') && rawKey.endsWith('"')) ||
        (rawKey.startsWith("'") && rawKey.endsWith("'"))
          ? parseYamlScalar(rawKey)
          : rawKey;
      if (typeof key !== "string" || !key || key === "<<" || key === "__proto__")
        throw Error("Invalid YAML mapping key");
      return [key, text.slice(i + 1).trim()];
    }
  }
  return null;
}

function parseStrictYaml(text) {
  if (text.includes("\0")) throw Error("NUL byte in workflow payload");
  const rawLines = text.replaceAll("\r\n", "\n").split("\n");
  const lines = [];
  let sawContent = false;
  let docEnded = false;
  for (const line of rawLines) {
    if (/^\t/.test(line) || /^ +\t/.test(line)) throw Error("Tab indentation rejected");
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (trimmed === "---") {
      if (sawContent) throw Error("Multi-document YAML rejected");
      continue;
    }
    if (trimmed === "...") {
      docEnded = true;
      continue;
    }
    if (docEnded) throw Error("Trailing content after YAML document end");
    sawContent = true;
    const indent = line.length - line.trimStart().length;
    lines.push({ indent, text: trimmed });
  }
  if (!lines.length) throw Error("Empty workflow payload");

  let pos = 0;

  function parseBlock(minIndent) {
    if (pos >= lines.length || lines[pos].indent < minIndent) return null;
    const baseIndent = lines[pos].indent;
    if (lines[pos].text === "-" || lines[pos].text.startsWith("- ")) {
      return parseSequence(baseIndent);
    }
    return parseMapping(baseIndent);
  }

  function parseSequence(baseIndent) {
    const arr = [];
    while (pos < lines.length && lines[pos].indent === baseIndent) {
      const { text: lineText } = lines[pos];
      if (lineText !== "-" && !lineText.startsWith("- ")) break;
      const rest = lineText.slice(1).trim();
      pos++;
      if (!rest) {
        arr.push(parseBlock(baseIndent + 1));
        continue;
      }
      const kv = splitKeyValue(rest);
      if (kv) {
        const obj = Object.create(null);
        const [k, v] = kv;
        obj[k] = parseValue(v, baseIndent + 2);
        while (pos < lines.length && lines[pos].indent > baseIndent) {
          const itemIndent = lines[pos].indent;
          const nextKv = splitKeyValue(lines[pos].text);
          if (!nextKv) throw Error("Invalid mapping inside sequence item");
          const [nk, nv] = nextKv;
          if (Object.hasOwn(obj, nk)) throw Error(`Duplicate YAML key: ${nk}`);
          pos++;
          obj[nk] = parseValue(nv, itemIndent + 1);
        }
        arr.push(obj);
      } else {
        arr.push(parseYamlScalar(rest));
      }
    }
    return arr;
  }

  function parseMapping(baseIndent) {
    const obj = Object.create(null);
    while (pos < lines.length && lines[pos].indent === baseIndent) {
      const kv = splitKeyValue(lines[pos].text);
      if (!kv) throw Error("Expected YAML mapping entry");
      const [k, v] = kv;
      if (Object.hasOwn(obj, k)) throw Error(`Duplicate YAML key: ${k}`);
      pos++;
      obj[k] = parseValue(v, baseIndent + 1);
    }
    return obj;
  }

  function parseValue(rawVal, childMinIndent) {
    if (rawVal === "") {
      if (pos < lines.length && lines[pos].indent >= childMinIndent) {
        return parseBlock(childMinIndent);
      }
      return null;
    }
    if (/^[|>][+-]?$/.test(rawVal)) {
      const blockLines = [];
      let blockIndent = null;
      while (pos < lines.length && lines[pos].indent >= childMinIndent) {
        if (blockIndent === null) blockIndent = lines[pos].indent;
        if (lines[pos].indent < blockIndent) break;
        blockLines.push(lines[pos].text);
        pos++;
      }
      return blockLines.join("\n");
    }
    return parseYamlScalar(rawVal);
  }

  const parsed = parseBlock(0);
  if (pos !== lines.length) throw Error("Unparsed trailing YAML lines");
  return parsed;
}

export function verifyWorkflowPayload(rawPayload) {
  const bytes =
    typeof rawPayload === "string"
      ? Buffer.from(rawPayload, "utf8")
      : Buffer.isBuffer(rawPayload)
        ? rawPayload
        : rawPayload instanceof Uint8Array
          ? Buffer.from(rawPayload)
          : null;
  assert(bytes && bytes.length > 0 && bytes.length <= MAX_WORKFLOW_PAYLOAD_BYTES);
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  const doc = parseStrictYaml(text);
  assert(doc && typeof doc === "object" && !Array.isArray(doc));
  for (const key of Object.keys(doc)) {
    assert(ALLOWED_TOP_KEYS.has(key), `Unexpected workflow key: ${key}`);
  }
  if (doc.permissions !== undefined) {
    assert(
      doc.permissions && typeof doc.permissions === "object" && !Array.isArray(doc.permissions),
    );
    assert.deepEqual(Object.keys(doc.permissions), ["contents"]);
    assert.equal(doc.permissions.contents, "read");
  }
  assert(doc.jobs && typeof doc.jobs === "object" && !Array.isArray(doc.jobs));
  assert.deepEqual(Object.keys(doc.jobs), ["package"]);
  const job = doc.jobs.package;
  assert(job && typeof job === "object" && !Array.isArray(job));
  for (const key of Object.keys(job)) {
    assert(ALLOWED_JOB_KEYS.has(key), `Unexpected job key: ${key}`);
  }
  const runsOn = job["runs-on"];
  const labels = typeof runsOn === "string" ? [runsOn] : Array.isArray(runsOn) ? runsOn : null;
  assert(
    labels &&
      labels.length === 1 &&
      typeof labels[0] === "string" &&
      labels[0].trim().toLowerCase() === "daydream-release",
    "Unexpected runs-on label",
  );
  if (job["enable-openid-connect"] !== undefined) {
    assert.equal(job["enable-openid-connect"], true);
  }
  if (job.permissions !== undefined) {
    assert(
      job.permissions && typeof job.permissions === "object" && !Array.isArray(job.permissions),
    );
    assert.deepEqual(Object.keys(job.permissions), ["contents"]);
    assert.equal(job.permissions.contents, "read");
  }
  assert(Array.isArray(job.steps) && job.steps.length === 1, "Expected single release step");
  const [step] = job.steps;
  assert(step && typeof step === "object" && !Array.isArray(step));
  for (const key of Object.keys(step)) {
    assert(ALLOWED_STEP_KEYS.has(key), `Unexpected step key: ${key}`);
  }
  if (step.name !== undefined) {
    assert.equal(step.name, "Build and submit");
  }
  assert(typeof step.run === "string");
  assert.equal(step.run.replace(/\n$/, ""), "/opt/daydream/submit");
  assert(step.env && typeof step.env === "object" && !Array.isArray(step.env));
  assert.deepEqual(Object.keys(step.env), ["SOURCE_TOKEN"]);
  assert.equal(step.env.SOURCE_TOKEN, "${{ secrets.GITHUB_TOKEN }}");
  return doc;
}

const MAX_TRACKED_HELD_JOBS = 4096;
const TRANSIENT_BACKOFF_BASE_MS = 2000;
const TRANSIENT_BACKOFF_MAX_MS = 60_000;
const TRANSIENT_ERROR_CODES = new Set([
  "FORGE_UNAVAILABLE",
  "ECONNRESET",
  "ECONNREFUSED",
  "ETIMEDOUT",
  "EPIPE",
  "08000",
  "08001",
  "08003",
  "08006",
  "40001",
  "40P01",
  "53300",
  "57014",
  "57P01",
  "57P02",
  "57P03",
]);
const dispatchTrackers = new WeakMap();

function trackerFor(db) {
  let tracker = dispatchTrackers.get(db);
  if (!tracker) {
    tracker = new Map();
    dispatchTrackers.set(db, tracker);
  }
  return tracker;
}

function recordTrackedJob(tracker, jobId, entry) {
  if (tracker.has(jobId)) tracker.delete(jobId);
  tracker.set(jobId, entry);
  while (tracker.size > MAX_TRACKED_HELD_JOBS) {
    const oldest = tracker.keys().next().value;
    if (oldest === undefined) break;
    tracker.delete(oldest);
  }
}

export async function admit(db, client, options = {}) {
  assert.equal(client.config.workflowDigest, expected);
  const nowFn = options.now ?? Date.now;
  const tracker = trackerFor(db);
  const { rows } = await db.query(`SELECT j.id,j.run_id,j.repo_id,j.attempt,j.commit_sha,j.job_id,
   j.workflow_payload,sha256(j.workflow_payload) payload,r.workflow_id,r.workflow_directory,r.event,r.trigger_event,r.ref,r.trigger_user_id
   FROM action_run_job j JOIN action_run r ON j.run_id=r.id AND j.repo_id=r.repo_id AND j.commit_sha=r.commit_sha
   WHERE j.runs_on::jsonb='["daydream-held"]'::jsonb AND NOT r.is_fork_pull_request
   AND r.pull_request_id=0 AND coalesce(r.workflow_source_commit,'')=''
   AND (SELECT count(*) FROM action_run_job x WHERE x.run_id=r.id)=1
   AND r.event='push' AND r.workflow_id='release.yml' AND r.ref LIKE 'refs/tags/v%' ORDER BY j.id`);
  const activeIds = new Set(rows.map((row) => String(row.id)));
  for (const key of tracker.keys()) {
    if (!activeIds.has(key)) tracker.delete(key);
  }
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
    const jobKey = String(row.id);
    const rawPayload =
      typeof row.workflow_payload === "string"
        ? Buffer.from(row.workflow_payload, "utf8")
        : Buffer.from(row.workflow_payload);
    const payloadHex = Buffer.isBuffer(row.payload) ? row.payload.toString("hex") : sha(rawPayload);
    const fingerprint = `${row.run_id}:${row.attempt}:${row.commit_sha}:${row.ref}:${payloadHex}`;
    const existing = tracker.get(jobKey);
    const now = nowFn();
    if (existing && existing.fingerprint === fingerprint) {
      if (existing.permanent || now < existing.nextRetryAt) continue;
    }
    try {
      verifyWorkflowPayload(row.workflow_payload);
      if (Buffer.isBuffer(row.payload)) {
        assert.equal(sha(rawPayload), payloadHex);
      }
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
      tracker.delete(jobKey);
    } catch (error) {
      const transient = TRANSIENT_ERROR_CODES.has(error?.code);
      const failures = existing && existing.fingerprint === fingerprint ? existing.failures + 1 : 1;
      const delayMs = transient
        ? Math.min(TRANSIENT_BACKOFF_MAX_MS, TRANSIENT_BACKOFF_BASE_MS * 2 ** (failures - 1))
        : 0;
      recordTrackedJob(tracker, jobKey, {
        fingerprint,
        permanent: !transient,
        failures,
        nextRetryAt: transient ? nowFn() + delayMs : Number.POSITIVE_INFINITY,
      });
      console.error("Release held", row.id);
    }
  }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const require = createRequire(new URL("../../apps/api/package.json", import.meta.url));
  const { Pool } = require("pg");
  const db = new Pool({
    connectionString: process.env.FORGE_DATABASE_URL,
    max: 2,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 5000,
    statement_timeout: 10_000,
  });
  db.on("error", (err) => {
    console.error("Dispatcher database pool error:", err?.code ?? "unknown");
  });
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
    try {
      await admit(db, client);
      writeFileSync("/tmp/ready", String(Date.now()));
    } catch (err) {
      console.error("Dispatcher cycle failed:", err?.code ?? "unknown");
    }
    await pause(1000);
  }
}
