import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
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
  assert(pr.base.ref === "main" && pr.head.ref === "dev");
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
const actions = new Set([
  "actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38",
  "actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09",
  "actions/setup-java@cf277c60eb25467037889841efdb72551f06f6c3",
  "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
  "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093",
]);
// Pin the ordered, parsed step definitions. Substring tests alone accept
// comments, early exits, altered shells and commands hidden behind conditions.
// Recompute SHA-256(JSON.stringify(job.steps)) only after reviewing the diff.
const stepDigests = {
  dev: "4cdd6e804170813fad2a89b09cd198786bf2a3254b54e3e1475481dd5d83e324",
  deleted_dev: "b6a4e5e0e271229b181c2669da4493c20ce5c8bff8b8c478b0d68a3b73b1573f",
  deleted: "ad0f72f507275fb0ecdfb732758ad544864546ba3ab1c5879e7cd1b57119d43c",
  full: "808bfb1fdf36fa5afdb9189fe473fc4bb01630a2ae9332cf4ad9f2aa17548956",
  windows: "bf322cc1735f6ed4c2779411d01868f951be3565515fd1841ca69b41f62a076a",
  android: "efeb021c2d1023fecf12d1ac782ec022e7ab3162f077ae08aa1a5f26d75f71d6",
  sign: "f63269974d0ca452a03913eb3bedda4b49a2b2f10fdad8f45fa9266ee0714d3f",
};
export function checkWorkflow(data, file = "ci.yml") {
  checkEnv(data, false);
  const setup = "actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38";
  const release = file === "desktop-release.yml";
  assert(["ci.yml", "desktop-ci.yml", "desktop-release.yml", "dev.yml"].includes(file));
  const serialized = JSON.stringify(data);
  assert(!/pull_request_target|workflow_run\"\s*:|write-all|["']write["']/i.test(serialized));
  assert(!Object.hasOwn(data, "defaults"));
  for (const [name, job] of Object.entries(data.jobs)) {
    assert(Object.hasOwn(stepDigests, name));
    assert(!Object.hasOwn(job, "needs") && !Object.hasOwn(job, "continue-on-error"));
    if (name === "windows" || name === "android") {
      assert.deepEqual(job.defaults, { run: { shell: "bash" } });
      assert(!Object.hasOwn(job, "if"));
    } else assert(!Object.hasOwn(job, "defaults"));
    if (name === "full")
      assert.equal(job.if, "github.event_name != 'push' || github.event.deleted != true");
    if (name === "dev") assert.equal(job.if, "github.event.deleted != true");
    if (name === "deleted" || name === "deleted_dev")
      assert.equal(job.if, "github.event_name == 'push' && github.event.deleted == true");
    assert(!("uses" in job || "permissions" in job || "strategy" in job || "container" in job));
    for (const [i, step] of job.steps.entries()) {
      assert(!Object.hasOwn(step, "continue-on-error"));
      if (name === "full" && i === 7)
        assert.equal(step.if, "always() && env.LOCK_SHA_READY == '1'");
      else if (name === "android" && i === 6) {
        assert.equal(
          step.if,
          "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/dev'",
        );
        assert.equal(step.with.path, "${{ runner.temp }}/ddh-emulator/*");
        assert.equal(step.with.name, "platform-emulator-${{ github.run_attempt }}");
      } else assert(!Object.hasOwn(step, "if"), `${name} step ${i} must be unconditional`);
      if ("uses" in step) assert(actions.has(step.uses));
    }
    assert.equal(
      createHash("sha256").update(JSON.stringify(job.steps)).digest("hex"),
      stepDigests[name],
      `Review changes to mandatory steps for ${name}`,
    );
  }
  if (release) {
    assert.deepEqual(data.permissions, {
      contents: "read",
      actions: "read",
      "pull-requests": "read",
    });
    assert.deepEqual(data.on, { push: { tags: ["v*"] } });
    assert.deepEqual(Object.keys(data.jobs), ["sign"]);
    const job = data.jobs.sign;
    assert.equal(job.environment, "release-signing");
    assert.equal(
      job.if,
      "startsWith(github.ref, 'refs/tags/v') && github.ref_protected && !github.event.deleted",
    );
    assert.equal(job["runs-on"], "windows-2025");
    assert.equal(job.steps.length, 3);
    assert.equal(job.steps[0].id, "verify");
    assert.equal(job.steps[1].env.VERIFIED_COMMIT, "${{ steps.verify.outputs.verified }}");
    assert(job.steps[2].uses.startsWith("actions/upload-artifact@"));
    assert(
      !/actions\\?\/checkout|git (checkout|clone|fetch)|Invoke-Expression|\bcheckout@/i.test(
        serialized,
      ),
    );
    assert(!/secrets/i.test(JSON.stringify(job.steps[0])));
    for (const guard of [
      "GITHUB_WORKFLOW_SHA",
      "workflowRunId",
      "GITHUB_REF_PROTECTED",
      "merge_commit_sha",
      "Get-FileHash",
      "$a.files.$name",
      "$item.digest",
      "release-signing",
    ])
      assert(job.steps[0].run.includes(guard));
    assert(
      !/(WINDOWS_PFX|WINDOWS_PASSWORD|Set-AuthenticodeSignature)/i.test(serialized) &&
        job.steps[1].run.includes("Windows package changed") &&
        job.steps[1].run.includes("verify --print-certs") &&
        job.steps[1].run.includes("apksigner"),
    );
    return;
  }
  assert(!/\bsecrets\b|release-signing|\benvironment"\s*:/i.test(serialized));
  assert.deepEqual(data.permissions, { contents: "read" });
  if (file === "dev.yml") {
    assert.deepEqual(data.on, { push: { branches: ["dev"] } });
    assert.deepEqual(Object.keys(data.jobs).sort(), ["deleted_dev", "dev"]);
    assert.equal(data.env.TARGET_SHA, "${{ github.event.after }}");
    for (const job of Object.values(data.jobs)) {
      assert.equal(job["runs-on"], "ubuntu-24.04");
      assert(!Object.hasOwn(job, "name"));
      checkEnv(job, false);
      for (const step of job.steps) checkEnv(step, true);
    }
    return;
  }
  assert.equal(data.env.REQUESTED_SHA, "${{ inputs.expected_sha }}");
  // Match the whole trigger. Branch checks alone allow path filters or
  // missing PR activities to suppress a required run before any job starts.
  assert.deepEqual(data.on, {
    push: { branches: ["main"] },
    workflow_dispatch: {
      inputs: {
        expected_sha: { description: "Exact dev commit (SHA-256)", required: true, type: "string" },
      },
    },
    pull_request: {
      branches: ["main"],
      types: ["ready_for_review", "reopened"],
    },
  });
  const desktop = file === "desktop-ci.yml";
  assert.deepEqual(
    Object.keys(data.jobs).sort(),
    desktop ? ["android", "windows"] : ["deleted", "full"],
  );
  if (desktop) {
    for (const [name, runner] of [
      ["windows", "windows-2025"],
      ["android", "ubuntu-24.04"],
    ]) {
      const job = data.jobs[name];
      assert.equal(job["runs-on"], runner);
      assert(!job.if && job.steps.every((step, i) => !step.if || (name === "android" && i === 6)));
      const text = job.steps.map((s) => s.run ?? "").join("\n");
      for (const check of [
        "node scripts/test-sdk.mjs",
        "cargo check --locked --offline",
        "cargo test --locked --offline",
        name === "windows" ? "cargo build" : "cargo rustc",
        "GITHUB_WORKFLOW_SHA",
        "git init --object-format=sha256",
        name === "windows" ? "msi,nsis" : "assembleRelease",
      ])
        assert(text.includes(check));
    }
  }
  for (const [key, job] of Object.entries(data.jobs)) {
    assert(
      !Object.hasOwn(job, "permissions") &&
        !Object.hasOwn(job, "uses") &&
        !Object.hasOwn(job, "strategy"),
    );
    if (key === "full")
      assert.equal(
        job.name,
        "${{ github.event_name == 'workflow_dispatch' && 'milestone' || github.event_name == 'push' && 'release-backend' || 'full' }}",
      );
    else assert(!Object.hasOwn(job, "name") || job.name === key);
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
  const files = ["ci.yml", "desktop-ci.yml", "desktop-release.yml", "dev.yml"];
  assert.deepEqual(readdirSync(dir).sort(), files);
  for (const file of files) {
    const text = readFileSync(`${dir}/${file}`, "utf8");
    checkWorkflow(parse(text, { maxAliasCount: 0 }), file);
  }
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
    assert(ref === "refs/heads/dev" || ref === "refs/heads/main");
    assert(["true", "false"].includes(e.EVENT_CREATED));
    if (e.EVENT_DELETED === "true") {
      assert(e.EVENT_CREATED === "false" && oid(before) && head === zero && after === zero);
      return "deleted";
    }
    assert(e.EVENT_DELETED === "false" && head === after);
  } else if (event === "workflow_dispatch") {
    assert(ref === "refs/heads/dev" && head === e.REQUESTED_SHA && e.GITHUB_WORKFLOW_SHA === head);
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
  if (event === "workflow_dispatch") {
    assert(rev("rev-parse", "refs/remotes/origin/dev") === head);
    return "milestone";
  }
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
    assert(before === zero);
    if (ref === "refs/heads/main") {
      assert(head === e.BOOTSTRAP_ROOT_SHA && main === head);
      assert(!parents(head) && rev("rev-list", "--count", head) === "1");
      return "bootstrap-root";
    }
    if (head === main) return "aligned";
    assert(rev("merge-base", main, head) === main);
    diff(main, head);
    return "dev";
  }
  assert(oid(before) && before !== head);
  if (ref === "refs/heads/dev") {
    if (head === main) return "aligned";
    diff(rev("merge-base", main, head), head);
    return "dev";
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
        job: e.GITHUB_JOB === "dev" ? "dev" : "full",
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
