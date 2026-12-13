import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { appendFileSync, readFileSync, readdirSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";
export const oid = (s) => typeof s === "string" && /^[0-9a-f]{64}$/.test(s) && !/^0+$/.test(s);
export const repository = (s) =>
  typeof s === "string" &&
  /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\/(?!\.{1,2}$)[a-zA-Z0-9_.-]{1,100}$/.test(s);
const zero = "0".repeat(64);
export const rev = (...args) =>
  execFileSync("git", args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, GIT_NO_REPLACE_OBJECTS: "1" },
  }).trim();
const parents = (id) => rev("show", "-s", "--format=%P", id);
export function refs(pr, newRepoId) {
  assert(Number.isSafeInteger(newRepoId) && newRepoId > 0);
  assert(pr.base.repo.id === newRepoId && pr.head.repo.id === newRepoId);
  assert(pr.base.ref === "main" && pr.head.ref === "core");
}
function checkEnv(owner, allowToken) {
  for (const prop of Object.keys(owner)) {
    if (prop.toLowerCase() !== "env") continue;
    assert.equal(prop, "env");
    const env = owner.env;
    assert(env && typeof env === "object" && !Array.isArray(env));
    const proto = Object.getPrototypeOf(env);
    assert(proto === Object.prototype || proto === null);
    const keys = Object.keys(env);
    assert(keys.length > 0);
    for (const key of keys) {
      if (/^github_/i.test(key)) assert(allowToken && key === "GITHUB_TOKEN");
    }
  }
}
export function checkWorkflow(data) {
  assert.deepEqual(data.permissions, { contents: "read" });
  checkEnv(data, false);
  assert.deepEqual(Object.keys(data.on).sort(), ["pull_request", "push"]);
  assert.deepEqual(data.on.push.branches, ["main", "core"]);
  assert.deepEqual(data.on.pull_request.branches, ["main"]);
  assert.deepEqual(Object.keys(data.jobs).sort(), ["deleted", "full"]);
  const setup = "actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38";
  assert.equal(data.jobs.full.steps.filter((step) => step.uses === setup).length, 1);
  for (const [key, job] of Object.entries(data.jobs)) {
    assert(
      !Object.hasOwn(job, "permissions") &&
        !Object.hasOwn(job, "uses") &&
        !Object.hasOwn(job, "strategy"),
    );
    assert(!Object.hasOwn(job, "name") || job.name === key);
    checkEnv(job, false);
    for (const step of job.steps) {
      checkEnv(step, true);
      for (const name of Object.keys(step)) {
        if (name.toLowerCase() !== "uses") continue;
        assert.equal(name, "uses");
        const action = step.uses;
        assert(
          typeof action === "string" &&
            /^[\w.-]+\/[\w.-]+(?:\/[\w.-]+)*@[a-f0-9]{40}$/.test(action),
        );
        if (action.toLowerCase().startsWith("actions/setup-node@")) assert.equal(action, setup);
      }
    }
    assert(!job["continue-on-error"] && job.steps.every((step) => !step["continue-on-error"]));
  }
}
export async function workflows() {
  const { parse } = await import("yaml");
  const dir = ".github/workflows";
  assert.deepEqual(readdirSync(dir), ["ci.yml"]);
  const text = readFileSync(`${dir}/ci.yml`, "utf8");
  assert(
    !/:\s*["']?write(?:-all)?\b|pull_request_target|workflow_run|issue_comment|pull_request_review/i.test(
      text,
    ),
  );
  checkWorkflow(parse(text, { maxAliasCount: 0 }));
}
async function query(path) {
  const response = await fetch(`https://api.github.com/repos/${path}`, {
    redirect: "error",
    signal: AbortSignal.timeout(5000),
    headers: { Accept: "application/vnd.github+json" },
  });
  assert(response.ok);
  return response.json();
}
async function merged(repo, id, after, get, pause) {
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const list = await get(`${repo}/commits/${after}/pulls`);
      for (const { number } of list) {
        assert(Number.isSafeInteger(number) && number > 0);
        const p = await get(`${repo}/pulls/${number}`);
        if (
          p.number !== number ||
          p.state !== "closed" ||
          p.merged !== true ||
          p.merge_commit_sha !== after
        )
          continue;
        refs(p, id);
        return;
      }
    } catch {
      /* indexing or read failure, bounded below */
    }
    if (attempt < 2) await pause(1500 * (attempt + 1));
  }
  throw Error("No matching merged pull request");
}
export async function gate(e, pr, get = query, pause = delay) {
  const {
    GITHUB_REPOSITORY: repo,
    GITHUB_REF: ref,
    GITHUB_EVENT_NAME: event,
    EXPECTED_REPO_ID: expected,
    BEFORE: before,
    AFTER: after,
    TARGET_SHA: head,
  } = e;
  const id = Number(expected);
  assert(
    repository(repo) &&
      Number.isSafeInteger(id) &&
      id > 0 &&
      String(id) === expected &&
      e.GITHUB_REPOSITORY_ID === expected,
  );
  const push = event === "push";
  if (push) {
    assert(ref === "refs/heads/core" || ref === "refs/heads/main");
    assert(["true", "false"].includes(e.EVENT_CREATED));
    if (e.EVENT_DELETED === "true") {
      assert(e.EVENT_CREATED === "false" && oid(before) && head === zero && after === zero);
      return "deleted";
    }
    assert(e.EVENT_DELETED === "false" && head === after);
  } else assert(event === "pull_request");
  assert(oid(head) && head === e.GITHUB_SHA && rev("rev-parse", "HEAD") === head);
  assert(
    rev("rev-parse", "--show-object-format") === "sha256" &&
      rev("rev-parse", "--is-shallow-repository") === "false",
  );
  rev("fsck", "--full", "--strict");
  const main = rev("rev-parse", "refs/remotes/origin/main");
  assert(oid(main));
  const files = rev("ls-tree", "-rz", head).split("\0").filter(Boolean);
  assert(files.length);
  for (const f of files)
    assert(
      /^100(?:644|755) blob [0-9a-f]{64}\t[a-zA-Z0-9_./-]+$/.test(f) && !f.includes("\tminiapps/"),
    );
  const diff = (b, s) => assert(rev("diff", "--no-ext-diff", "--name-only", b, s, "--"));
  if (!push) {
    refs(pr, id);
    assert(
      Number.isSafeInteger(pr.number) &&
        pr.number > 0 &&
        ref === `refs/pull/${pr.number}/merge` &&
        pr.state === "open" &&
        e.SAME_REPO === "true",
    );
    assert(e.PR_BASE === main && pr.base.sha === main && oid(pr.head.sha));
    assert(
      rev("rev-parse", "refs/remotes/origin/pr-merge") === head &&
        parents(head) === `${main} ${pr.head.sha}`,
    );
    diff(rev("merge-base", main, pr.head.sha), pr.head.sha);
    diff(main, head);
    return "merge";
  }
  if (e.EVENT_CREATED === "true") {
    assert(before === zero && head === e.BOOTSTRAP_ROOT_SHA && main === head);
    assert(!parents(head) && rev("rev-list", "--count", head) === "1");
    return "bootstrap-root";
  }
  assert(oid(before) && before !== head);
  if (ref === "refs/heads/core") {
    if (head === main) return "aligned";
    diff(rev("merge-base", main, head), head);
    return "core";
  }
  assert(parents(after) === before);
  await merged(repo, id, after, get, pause);
  return "main";
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (process.argv[2] !== "--event-only") await workflows();
    if (process.argv[2] !== "--workflows") {
      const e = process.env;
      const result = await gate(e, JSON.parse(readFileSync(e.GITHUB_EVENT_PATH)).pull_request);
      const receipt = JSON.stringify({
        result,
        job: "full",
        head: rev("rev-parse", "HEAD"),
        workflow: e.GITHUB_WORKFLOW_REF,
        sha: e.GITHUB_WORKFLOW_SHA,
        event: e.GITHUB_EVENT_NAME,
        ref: e.GITHUB_REF,
        run_id: e.GITHUB_RUN_ID,
        run_attempt: e.GITHUB_RUN_ATTEMPT,
      });
      console.log(receipt);
      if (e.GITHUB_STEP_SUMMARY) appendFileSync(e.GITHUB_STEP_SUMMARY, `${receipt}\n`);
    }
  } catch {
    console.error("Branch or workflow evidence invalid. Suspend integration.");
    process.exitCode = 1;
  }
}
