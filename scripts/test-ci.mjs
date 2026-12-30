import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";

export function testDesktopSteps(check) {
  for (const file of ["desktop-ci.yml", "desktop-release.yml"]) {
    const text = readFileSync(`.github/workflows/${file}`, "utf8");
    const verify = (doc) => check(parse(doc), file);
    verify(text);
    const replacements =
      file === "desktop-ci.yml"
        ? [
            ["contents: read", "contents: write"],
            ["windows:", "full:"],
            ["android:", "extra:"],
            ["github.ref == 'refs/heads/dev'", "github.ref == 'refs/heads/main'"],
            ["ddh-emulator/*", "platform-artifacts/*"],
            ["pnpm test:sdk", "echo skipped"],
            ["pnpm install --frozen-lockfile", "echo secrets.PASSWORD"],
            ["bash platform/native.sh android", "echo success"],
            ["bash platform/native.sh windows", "echo success"],
            ["platform/test-installers.ps1", "unreviewed.ps1"],
            ["windows-2025", "self-hosted"],
          ]
        : [
            ["release-signing", "unprotected"],
            ["github.ref_protected", "true"],
            ['tags: ["v*"]', "branches: [main]"],
            ["GITHUB_WORKFLOW_SHA", "other"],
            ["workflowRunId", "other"],
            ["merge_commit_sha", "unreviewed"],
            ["$a.files.$name", "other"],
            ["Windows package changed", "git checkout"],
            ["verify --print-certs", "echo skipped"],
            ["ANDROID_KEYSTORE", "WINDOWS_PFX"],
          ];
    replacements.push(["ea165f8d65b6e75b540449e92b4886f43607fa02", "v4"]);
    for (const [from, to] of replacements) {
      const altered = text.replaceAll(from, to);
      assert.notEqual(altered, text);
      assert.throws(() => verify(altered), from);
    }
  }
}
export function testSteps(text, env, pr) {
  const workflow = parse(text);
  assert.equal(
    workflow.env.TARGET_SHA,
    "${{ github.event_name == 'push' && github.event.after || github.sha }}",
  );
  const jobs = workflow.jobs;
  const checkout = jobs.full.steps[0].run;
  const bash = process.platform === "win32" ? "C:/Program Files/Git/bin/bash.exe" : "bash";
  const temp = "runner";
  mkdirSync(temp);
  const token = randomUUID().replaceAll("-", "");
  const canaries = [token, `x-access-token:${token}`].flatMap((v) => [
    v,
    Buffer.from(v).toString("base64"),
    Buffer.from(v).toString("base64url"),
    Buffer.from(v).toString("hex"),
  ]);
  function run(input, vars = {}, status = 0) {
    const result = spawnSync(bash, ["--noprofile", "--norc", "-se"], {
      input,
      encoding: "utf8",
      windowsHide: true,
      env: {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        TEMP: process.env.TEMP,
        TMP: process.env.TMP,
        HOME: process.cwd(),
        GIT_ALLOW_PROTOCOL: "file",
        ...env,
        RUNNER_TEMP: temp,
        GITHUB_ENV: "runner/env",
        GITHUB_TOKEN: token,
        GH_TOKEN: token,
        GIT_CONFIG_COUNT: "0",
        GITHUB_EVENT_PATH: join(process.cwd(), "event.json"),
        GATE_PATH: fileURLToPath(new URL("./check-isolation-gate.mjs", import.meta.url)),
        GITHUB_WORKFLOW_REF: `${env.GITHUB_REPOSITORY}/.github/workflows/ci.yml@${env.GITHUB_REF}`,
        GITHUB_WORKFLOW_SHA: env.GITHUB_SHA,
        GITHUB_RUN_ID: "32",
        GITHUB_RUN_ATTEMPT: "1",
        ...vars,
      },
    });
    const output = result.stdout + result.stderr;
    for (const s of canaries) assert(!output.includes(s));
    assert.equal(result.status, status, output);
    for (const file of readdirSync(temp)) {
      assert(!file.startsWith("auth."));
      for (const s of canaries) assert(!readFileSync(join(temp, file)).includes(s));
    }
    return output;
  }
  // Interpose at every external command boundary, including forked subshells.
  const git = (...args) => execFileSync("git", args, { stdio: "pipe" });
  writeFileSync("event.json", JSON.stringify({ pull_request: pr }));
  git("update-ref", "refs/heads/main", pr.base.sha);
  git("update-ref", "refs/pull/7/merge", env.GITHUB_SHA);
  git("init", "--object-format=sha256", "-q", "runner-checkout");
  const probe = String.raw`
 observe(){ printf '%s\n' "$@" >> runner/argv; }
 for tool in chmod rm mktemp base64 date; do
   eval "$tool(){ observe $tool \"\$@\"; command $tool \"\$@\"; }"
 done
 git(){
  observe git "$@"
  if [[ "$1" == fetch ]]; then
    test "$(stat -c %a "$GIT_CONFIG_GLOBAL")" = 600
    test -s "$GIT_CONFIG_GLOBAL"
    grep -q 'extraheader = AUTHORIZATION: basic ' "$GIT_CONFIG_GLOBAL"
    [[ -z "\${GITHUB_TOKEN-}\${GH_TOKEN-}" ]]
    observe git -C runner-checkout fetch --no-tags .. +refs/pull/7/merge:refs/remotes/origin/pr-merge +refs/heads/main:refs/remotes/origin/main
    GIT_CONFIG_GLOBAL="$PWD/$GIT_CONFIG_GLOBAL" command git -C runner-checkout fetch --no-tags .. +refs/pull/7/merge:refs/remotes/origin/pr-merge +refs/heads/main:refs/remotes/origin/main
    echo fetched
    [[ "\${INTERRUPT-}" != yes ]] || return 1
  fi
  if [[ "$1" == checkout || "$1" == rev-parse ]]; then
    [[ -z "\${!GIT_CONFIG_@}\${GITHUB_TOKEN-}\${GH_TOKEN-}" && ! -e "$config" ]]
    env | grep -E '^(GH_TOKEN|GITHUB_TOKEN|GIT_CONFIG_)=' && exit 2
    if [[ "$1" == checkout ]]; then
      command git -C runner-checkout checkout --detach "$TARGET_SHA"
      node -e 'process.stdout.write(JSON.stringify([process.argv,process.env]))' > runner/candidate
      echo clean-checkout
    else
      command git -C runner-checkout rev-parse "$2"
    fi
  fi
  return 0
 }
 `.replaceAll("\\$" + "{", "$" + "{");
  for (const failure of [false, true]) {
    const out = run(probe + checkout, { INTERRUPT: failure ? "yes" : "no" }, Number(failure));
    assert(out.includes("fetched") && out.includes("clean-checkout") !== failure);
    assert(
      readFileSync("runner/argv", "utf8").includes(
        "+refs/pull/7/merge:refs/remotes/origin/pr-merge",
      ),
    );
  }
  const proof = run(`${probe + checkout}\ncd runner-checkout\nnode "$GATE_PATH" --event-only`);
  assert(proof.includes('"result":"merge"') && proof.includes(env.GITHUB_SHA));
  run(
    `${probe + checkout}\ncd runner-checkout\nPR_BASE=wrong node "$GATE_PATH" --event-only`,
    {},
    1,
  );
  assert.notEqual(pr.head.sha, env.GITHUB_SHA);
  const syncProof = run(`${probe + checkout}\ncd runner-checkout\nnode "$GATE_PATH" --event-only`, {
    AFTER: pr.head.sha,
    BEFORE: pr.base.sha,
    TARGET_SHA: env.GITHUB_SHA,
  });
  assert(syncProof.includes('"result":"merge"') && syncProof.includes(env.GITHUB_SHA));
  run(
    `${probe + checkout}\ncd runner-checkout\nnode "$GATE_PATH" --event-only`,
    { AFTER: pr.head.sha, BEFORE: pr.base.sha, TARGET_SHA: pr.head.sha },
    1,
  );
  const del = {
    EVENT_CREATED: "false",
    EVENT_DELETED: "true",
    GITHUB_REF: "refs/heads/dev",
    AFTER: "0".repeat(64),
    TARGET_SHA: "0".repeat(64),
    BEFORE: env.TARGET_SHA,
  };
  run(jobs.deleted.steps[0].run, del);
  run(jobs.deleted.steps[0].run, { ...del, BEFORE: del.AFTER }, 1);
  assert.equal(jobs.deleted["runs-on"], "ubuntu-24.04");
  assert.equal(jobs.full["runs-on"], "ubuntu-24.04");
  const lockStep = jobs.full.steps.find((s) => s.run?.includes('> "$RUNNER_TEMP/lock.sha"'));
  const lockLines = lockStep.run
    .split("\n")
    .filter((s) => s.includes("sha256sum") || s.includes("LOCK_SHA_READY=1"));
  assert.equal(lockLines.length, 2);
  const finishStep = jobs.full.steps.at(-1);
  assert.equal(finishStep.if, "always() && env.LOCK_SHA_READY == '1'");
  const finish = finishStep.run.split("\n")[0];
  writeFileSync("pnpm-lock.yaml", "v9");
  run(`${lockLines.join("\n")}\n${finish}`);
  assert(readFileSync("runner/env", "utf8").includes("LOCK_SHA_READY=1"));
  writeFileSync("pnpm-lock.yaml", "different");
  run(finish, {}, 1);
  console.log("Fetch success/failure, argv, cleanup, deletion and lock mutation verified");
}
