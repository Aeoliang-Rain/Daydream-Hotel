// Run from a reviewed checkout. The transport is supplied by the administrator.
// Each collection read returns { items, page, next, total } with explicit terminal next=null.
// receipt() reads the structured output of the ci.yml verification step for that run attempt.
import assert from "node:assert/strict";
import { oid, refs, repository } from "./check-isolation-gate.mjs";
const positive = (n) => Number.isSafeInteger(n) && n > 0;
async function pages(io, path) {
  const result = [];
  let count;
  for (let page = 1; page <= 1000; page++) {
    const data = await io.get(`${path}?per_page=100&page=${page}`);
    count ??= data.total;
    assert(
      positive(count) &&
        count === data.total &&
        data.page === page &&
        Array.isArray(data.items) &&
        data.items.length > 0,
    );
    result.push(...data.items);
    if (data.next === null) {
      assert.equal(result.length, count);
      const ids = new Set(result.map((v) => v.id));
      assert(ids.size === count && [...ids].every(positive));
      return result;
    }
    assert(data.next === page + 1 && result.length < count);
  }
  throw Error("Incomplete collection");
}
export async function verifyMerge(lock, io) {
  const {
    repo,
    newRepoId,
    number,
    admin,
    base,
    head,
    merge,
    workflowId,
    runs,
    devWorkflowId,
    desktopWorkflowId,
    desktopRuns,
  } = lock;
  assert(
    repository(repo) &&
      [number, admin, workflowId].every(positive) &&
      [head, base, merge].every(oid) &&
      new Set([base, head, merge]).size === 3,
  );
  const current = async () => {
    const p = await io.get(`pulls/${number}`);
    refs(p, newRepoId);
    assert(
      p.number === number &&
        p.state === "open" &&
        p.merged === false &&
        p.head.sha === head &&
        p.base.sha === base,
    );
    for (const [ref, sha] of [
      ["heads/main", base],
      ["heads/dev", head],
      [`pull/${number}/merge`, merge],
    ])
      assert.equal((await io.get(`git/ref/${ref}`)).object.sha, sha);
    assert.deepEqual(
      (await io.get(`commits/${merge}`)).parents.map((p) => p.sha),
      [base, head],
    );
  };
  await current();
  let found = false;
  for (const user of await pages(io, "collaborators")) {
    const rights = ["push", "maintain", "admin"].map((k) => user.permissions[k]);
    assert(user.type === "User" && user.login && rights.every((v) => typeof v === "boolean"));
    if (user.id === admin) {
      assert(rights[2]);
      found = true;
    } else assert(!rights.some(Boolean));
  }
  assert(
    found &&
      positive(desktopWorkflowId) &&
      positive(devWorkflowId) &&
      new Set([devWorkflowId, workflowId, desktopWorkflowId]).size === 3,
  );
  assert(
    runs.length === 2 &&
      desktopRuns.length === 1 &&
      new Set([...runs, ...desktopRuns].map((r) => r.id)).size === 3,
  );
  for (const [run, wid, path, required, candidateRun] of [
    [runs[0], devWorkflowId, ".github/workflows/dev.yml", ["dev"], false],
    [runs[1], workflowId, ".github/workflows/ci.yml", ["full"], true],
    [
      desktopRuns[0],
      desktopWorkflowId,
      ".github/workflows/desktop-ci.yml",
      ["windows", "android"],
      true,
    ],
  ]) {
    const definition = await io.get(`contents/${path}?ref=${head}`);
    const candidate = await io.get(`contents/${path}?ref=${merge}`);
    assert(
      definition.type === "file" &&
        candidate.type === "file" &&
        oid(definition.sha) &&
        definition.sha === candidate.sha,
      "Workflow changed in merge tree",
    );
    const { id, attempt, workflowSha } = run;
    const event = candidateRun ? "pull_request" : "push";
    const ref = candidateRun ? `refs/pull/${number}/merge` : "refs/heads/dev";
    const target = candidateRun ? merge : head;
    assert.equal(workflowSha, target);
    assert(positive(id) && positive(attempt) && oid(workflowSha));
    const r = await io.get(`actions/runs/${id}`);
    assert(
      r.id === id &&
        r.run_attempt === attempt &&
        r.repository.id === newRepoId &&
        r.head_repository.id === newRepoId &&
        r.event === event &&
        r.head_branch === "dev" &&
        r.workflow_id === wid &&
        r.path === path &&
        r.status === "completed" &&
        r.conclusion === "success",
    );
    // Pull request runs can report the branch head in run metadata.
    assert(r.head_sha === head || (candidateRun && r.head_sha === merge));
    if (candidateRun)
      assert(
        r.pull_requests.some(
          (p) => p.number === number && p.head.sha === head && p.base.sha === base,
        ),
      );
    const jobs = await pages(io, `actions/runs/${id}/attempts/${attempt}/jobs`);
    for (const name of required) {
      const candidates = jobs.filter((j) => j.name === name);
      assert.equal(candidates.length, 1);
      const [job] = candidates;
      assert(job.status === "completed" && job.conclusion === "success" && job.run_id === id);
      const proof = await io.receipt(job.id, id, attempt);
      assert(
        proof.run_id === String(id) &&
          proof.run_attempt === String(attempt) &&
          proof.job === name &&
          proof.head === target &&
          proof.event === event &&
          proof.ref === ref &&
          proof.workflow === `${repo}/${path}@${ref}` &&
          proof.sha === workflowSha,
      );
    }
  }
  await current();
  return { sha: head, merge_method: "squash" };
}
export async function mergeOnce(lock, io) {
  const body = await verifyMerge(lock, io);
  const path = `pulls/${lock.number}`;
  try {
    const result = await io.put(`${path}/merge`, body);
    assert(result.merged === true && oid(result.sha));
    return result.sha;
  } catch {
    const pr = await io.get(path);
    const main = await io.get("git/ref/heads/main");
    refs(pr, lock.newRepoId);
    assert(
      pr.number === lock.number &&
        pr.head.sha === lock.head &&
        pr.state === "closed" &&
        pr.merged === true &&
        oid(pr.merge_commit_sha) &&
        pr.merge_commit_sha === main.object.sha,
      "Unconfirmed merge. Reconcile manually.",
    );
    return pr.merge_commit_sha;
  }
}
