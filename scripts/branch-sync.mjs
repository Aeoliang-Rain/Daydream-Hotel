import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

import { oid, repository } from "./check-isolation-gate.mjs";
export function sync(branch, run, evidence, repo = process.env.GITHUB_REPOSITORY) {
  assert(branch === "core" && repository(repo));
  const git = (...args) => run("git", ...args);
  const [owner, project] = repo.split("/");
  assert(
    [
      `https://github.com/${repo}`,
      `https://github.com/${repo}.git`,
      `git@github.com:${repo}.git`,
    ].includes(git("remote", "get-url", "--all", "origin")),
  );
  assert.equal(
    git("remote", "get-url", "--push", "--all", "origin"),
    git("remote", "get-url", "--all", "origin"),
  );
  const ref = `refs/heads/${branch}`;
  const tip = (name) => {
    const result = git("ls-remote", "--heads", "origin", name);
    if (!result) return "";
    const [id, path] = result.split("\t");
    assert(path === name && oid(id));
    return id;
  };
  const fetchTip = (name) => {
    const tracking = `refs/remotes/origin/${name}`;
    git("fetch", "--no-tags", "origin", `+refs/heads/${name}:${tracking}`);
    const sha = git("rev-parse", tracking);
    assert(oid(sha));
    return sha;
  };
  const main = fetchTip("main");
  const remote = tip(ref);
  if (remote) assert.equal(fetchTip(branch), remote);
  if (remote && git("rev-list", "-1", remote, "--not", main)) {
    const pr = evidence
      ? JSON.parse(readFileSync(evidence))
      : JSON.parse(
          run(
            "gh",
            "pr",
            "list",
            "--repo",
            repo,
            "--head",
            branch,
            "--base",
            "main",
            "--state",
            "merged",
            "--json",
            "state,mergedAt,headRefName,headRepositoryOwner,headRepository,headRefOid,baseRefName",
            "--limit",
            "1",
          ),
        )[0];
    assert(
      pr.state === "MERGED" &&
        Number.isFinite(Date.parse(pr.mergedAt)) &&
        pr.baseRefName === "main" &&
        pr.headRepositoryOwner.login === owner &&
        pr.headRepository.name === project &&
        pr.headRefName === branch &&
        pr.headRefOid === remote,
    );
  }
  assert(!git("status", "--porcelain"));
  const local = git("for-each-ref", "--format=%(objectname)", ref);
  for (const id of [local, git("rev-parse", "HEAD")])
    if (id)
      assert(oid(id) && !git("rev-list", "-1", id, "--not", main, ...(remote ? [remote] : [])));
  assert(tip("refs/heads/main") === main && tip(ref) === remote);
  git("push", `--force-with-lease=${ref}:${remote}`, "origin", `${main}:${ref}`);
  git("switch", "-C", branch, main);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [branch, flag, file] = process.argv.slice(2);
    assert(!flag || (flag === "--merged-pr-json" && file));
    sync(
      branch,
      (bin, ...args) => execFileSync(bin, args, { encoding: "utf8", stdio: "pipe" }).trim(),
      file,
    );
  } catch {
    console.error("Branch alignment refused");
    process.exitCode = 1;
  }
}
