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
  const { repo, newRepoId, number, admin, base, head, merge, workflowId, runs } = lock;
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
      ["heads/core", head],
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
  assert(found && runs.length === 2 && runs[0].id !== runs[1].id);
  for (const [i, { id, attempt, workflowSha }] of runs.entries()) {
    const event = i ? "pull_request" : "push";
    const ref = i ? `refs/pull/${number}/merge` : "refs/heads/core";
    const target = i ? merge : head;
    const path = ".github/workflows/ci.yml";
    assert(positive(id) && positive(attempt) && oid(workflowSha));
    const r = await io.get(`actions/runs/${id}`);
    assert(
      r.id === id &&
        r.run_attempt === attempt &&
        r.repository.id === newRepoId &&
        r.head_repository.id === newRepoId &&
        r.event === event &&
        r.head_branch === "core" &&
        r.workflow_id === workflowId &&
        r.path === path &&
        r.status === "completed" &&
        r.conclusion === "success",
    );
    // Pull request runs can report the branch head in run metadata.
    assert(r.head_sha === head || (i === 1 && r.head_sha === merge));
    if (i)
      assert(
        r.pull_requests.some(
          (p) => p.number === number && p.head.sha === head && p.base.sha === base,
        ),
      );
    const jobs = (await pages(io, `actions/runs/${id}/attempts/${attempt}/jobs`)).filter(
      (j) => j.name === "full",
    );
    assert(
      jobs.length === 1 &&
        jobs[0].status === "completed" &&
        jobs[0].conclusion === "success" &&
        jobs[0].run_id === id,
    );
    const proof = await io.receipt(jobs[0].id, id, attempt);
    assert(
      proof.run_id === String(id) &&
        proof.run_attempt === String(attempt) &&
        proof.job === "full" &&
        proof.head === target &&
        proof.event === event &&
        proof.ref === ref &&
        proof.workflow === `${repo}/${path}@${ref}` &&
        proof.sha === workflowSha,
    );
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
