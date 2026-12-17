import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "yaml";
import { inspectPackage, safeBox } from "./box-policy.mjs";
import { sync } from "./branch-sync.mjs";
import { checkWorkflow, gate, oid, repository, workflows } from "./check-isolation-gate.mjs";
import { testDesktopSteps, testSteps } from "./test-ci.mjs";
import { mergeOnce, verifyMerge } from "./verify-merge.mjs";
const cwd = process.cwd();
const temp = mkdtempSync(join(tmpdir(), "branch-tests-"));
const git = (...args) => execFileSync("git", args, { encoding: "utf8", stdio: "pipe" }).trim();
const repo = "example-org/daydream-hotel";
try {
  testDesktopSteps(checkWorkflow);
  const mobile = parse(readFileSync(".github/workflows/desktop-ci.yml", "utf8")).jobs.android;
  const emulator = mobile.steps.find((s) => s.with?.name?.startsWith("platform-emulator-"));
  assert.equal(
    emulator?.if,
    "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/dev'",
  );
  const nativePack = readFileSync("platform/native.sh", "utf8");
  assert.ok(
    nativePack.includes(
      'if [[ "$target" == android && "${GITHUB_EVENT_NAME:-}" == workflow_dispatch && "${GITHUB_REF:-}" == refs/heads/dev ]]; then',
    ),
    "Emulator packages must be produced on the same dev dispatch that uploads them",
  );
  await workflows();
  let mutations = 0;
  for (const file of ["ci.yml", "desktop-ci.yml", "desktop-release.yml", "dev.yml"]) {
    const original = parse(readFileSync(`.github/workflows/${file}`, "utf8"));
    checkWorkflow(original, file);
    if (file === "dev.yml") {
      for (const mutate of [
        (d) => {
          d.on.push.branches.push("main");
        },
        (d) => {
          d.on.pull_request = {};
        },
        (d) => {
          d.jobs.dev.name = "full";
        },
        (d) => {
          d.jobs.dev.steps.push({ run: "echo bypass" });
        },
      ]) {
        const copy = structuredClone(original);
        mutate(copy);
        assert.throws(() => checkWorkflow(copy, file));
      }
    } else if (file !== "desktop-release.yml") {
      const rejectTrigger = (event, patch) => {
        const copy = structuredClone(original);
        Object.assign(copy.on[event], patch);
        assert.throws(
          () => checkWorkflow(copy, file),
          `${file} ${event} accepted ${JSON.stringify(patch)}`,
        );
        mutations++;
      };
      for (const event of ["push", "pull_request"]) {
        for (const patch of [
          { paths: ["docs/**"] },
          { paths: ["**", "!apps/**"] },
          { "paths-ignore": ["**"] },
          { "branches-ignore": ["main"] },
          { branches: [] },
          { branches: ["dev"] },
          { branches: [...original.on[event].branches, "!main"] },
        ])
          rejectTrigger(event, patch);
      }
      rejectTrigger("push", { branches: ["main", "dev"] });
      rejectTrigger("pull_request", { types: ["ready_for_review", "reopened", "synchronize"] });
      rejectTrigger("workflow_dispatch", { inputs: {} });
      if (file === "ci.yml") {
        const shadow = structuredClone(original);
        shadow.jobs.full.name = "full";
        assert.throws(() => checkWorkflow(shadow, file));
      }
      rejectTrigger("push", { "branches-ignore": ["dev"] });
      rejectTrigger("push", { tags: ["v*"] });
      const activities = original.on.pull_request.types;
      for (const activity of activities) {
        rejectTrigger("pull_request", { types: [activity] });
        rejectTrigger("pull_request", { types: activities.filter((type) => type !== activity) });
      }
      for (const types of [[], null, "opened", ["opened", "reopened", "opened", "edited"]])
        rejectTrigger("pull_request", { types });
    }
    for (const [name, job] of Object.entries(original.jobs)) {
      const reject = (change) => {
        const copy = structuredClone(original);
        change(copy.jobs[name]);
        assert.throws(() => checkWorkflow(copy, file), `${file} ${name} mutation ${mutations}`);
        mutations++;
      };
      for (const value of [false, "false", "always()", "cancelled()"])
        reject((j) => {
          j.if = value;
        });
      reject((j) => {
        j["continue-on-error"] = true;
      });
      for (const [i, step] of job.steps.entries()) {
        reject((j) => j.steps.splice(i, 1));
        for (const value of [false, "false", "failure()", "${{ false }}"])
          reject((j) => {
            j.steps[i].if = value;
          });
        reject((j) => {
          j.steps[i]["continue-on-error"] = true;
        });
        if (i)
          reject((j) => {
            [j.steps[i - 1], j.steps[i]] = [j.steps[i], j.steps[i - 1]];
          });
        if (step.run) {
          reject((j) => {
            j.steps[i].run = `exit 0\n${step.run}`;
          });
          for (const line of step.run.split("\n").filter((line) => line.trim()))
            reject((j) => {
              j.steps[i].run = step.run.replace(line, `# ${line}`);
            });
        }
      }
    }
  }
  console.log("Mandatory workflow mutations rejected", mutations);
  const yaml = readFileSync(".github/workflows/ci.yml", "utf8");
  for (const bad of [
    "push:|pull_request_target:",
    "contents: read|contents: write",
    "deleted:|extra:",
  ]) {
    const [a, b] = bad.split("|");
    assert.throws(() => checkWorkflow(parse(yaml.replace(a, b))));
  }
  for (const ref of ["v6", "a".repeat(39), "b".repeat(41), "g".repeat(40), "f".repeat(64)]) {
    const candidate = parse(yaml);
    candidate.jobs.deleted.steps.push({ uses: `example/tool@${ref}` });
    assert.throws(() => checkWorkflow(candidate));
  }
  assert.throws(() =>
    checkWorkflow(parse(yaml.replace("249970729cb0ef3589644e2896645e5dc5ba9c38", "f".repeat(40)))),
  );
  checkWorkflow(parse(yaml));
  for (const mutate of [
    (d) => {
      d.env.GITHUB_EVENT_CREATED = "false";
    },
    (d) => {
      d.env.GITHUB_TOKEN = "token";
    },
    (d) => {
      d.env = {};
    },
    (d) => {
      d.env = [];
    },
    (d) => {
      d.env = null;
    },
    (d) => {
      d.ENV = { FOO: "bar" };
    },
    (d) => {
      d.jobs.full.env.GITHUB_TOKEN = "token";
    },
    (d) => {
      d.jobs.deleted.env = { github_flag: "1" };
    },
    (d) => {
      d.jobs.full.env = {};
    },
    (d) => {
      d.jobs.full.steps[0].env.GITHUB_CUSTOM = "1";
    },
    (d) => {
      d.jobs.full.steps[0].env.github_token = "token";
    },
    (d) => {
      d.jobs.deleted.steps[0].env = { Github_Token: "token" };
    },
    (d) => {
      d.jobs.deleted.steps[0].env = {};
    },
    (d) => {
      d.jobs.deleted.steps[0].env = "invalid";
    },
    (d) => {
      d.jobs.deleted.steps[0].ENV = { GITHUB_CUSTOM: "1" };
    },
  ]) {
    const candidate = parse(yaml);
    mutate(candidate);
    assert.throws(() => checkWorkflow(candidate));
  }
  const rules = JSON.parse(readFileSync("deploy/github/main-branch-ruleset.json"));
  assert.deepEqual(rules.conditions, { ref_name: { include: ["refs/heads/main"], exclude: [] } });
  assert.deepEqual(rules.bypass_actors, []);
  assert(rules.enforcement === "active" && rules.target === "branch");
  assert.deepEqual(
    rules.rules.map((r) => r.type),
    ["deletion", "non_fast_forward", "pull_request", "required_status_checks"],
  );
  assert.deepEqual(rules.rules[2].parameters, {
    allowed_merge_methods: ["squash"],
    required_approving_review_count: 0,
    require_code_owner_review: false,
    require_last_push_approval: false,
    dismiss_stale_reviews_on_push: true,
    required_review_thread_resolution: true,
  });
  assert.deepEqual(rules.rules[3].parameters, {
    strict_required_status_checks_policy: true,
    do_not_enforce_on_create: false,
    required_status_checks: [{ context: "full", integration_id: 15368 }],
  });
  process.chdir(temp);
  git("init", "-q", "--object-format=sha256", "--initial-branch=main");
  function snapshot(label, parents = []) {
    writeFileSync("code", label);
    git("add", "code");
    const who = "Test <test@example.invalid> 1711111111 +0000";
    const input = [
      `tree ${git("write-tree")}`,
      ...parents.map((x) => `parent ${x}`),
      `author ${who}`,
      `committer ${who}`,
      "",
      label,
      "",
    ].join("\n");
    return execFileSync("git", ["hash-object", "-w", "-t", "commit", "--stdin"], {
      input,
      encoding: "utf8",
    }).trim();
  }
  const base = snapshot("base");
  const head = snapshot("change", [base]);
  const change = snapshot("main", [base]);
  const merge = snapshot("change", [base, head]);
  const empty = snapshot("base", [base]);
  const noDiff = snapshot("base", [base, empty]);
  const wrong = snapshot("base", [base, head]);
  const zero = "0".repeat(64);
  assert(oid(base) && !oid(zero) && !oid("1".repeat(63)) && !oid("1".repeat(65)));
  const tracking = "refs/remotes/origin/";
  git("update-ref", `${tracking}main`, base);
  const point = (s) => git("checkout", "-q", "-f", "--detach", s);
  const pr = {
    number: 7,
    state: "open",
    merged: false,
    head: { ref: "dev", sha: head, repo: { id: 42 } },
    base: { ref: "main", sha: base, repo: { id: 42 } },
  };
  const event = (s, patch = {}) => ({
    GITHUB_REPOSITORY: repo,
    EXPECTED_REPO_ID: "42",
    GITHUB_REPOSITORY_ID: "42",
    GITHUB_EVENT_NAME: "push",
    EVENT_CREATED: "false",
    EVENT_DELETED: "false",
    GITHUB_REF: "refs/heads/dev",
    BEFORE: base,
    AFTER: s,
    TARGET_SHA: s,
    GITHUB_SHA: s,
    BOOTSTRAP_ROOT_SHA: base,
    ...patch,
  });
  const main = "refs/heads/main";
  const root = event(base, { BEFORE: zero, EVENT_CREATED: "true" });
  const pull = event(merge, {
    PR_BASE: base,
    GITHUB_HEAD_REF: "dev",
    GITHUB_BASE_REF: "main",
    GITHUB_EVENT_NAME: "pull_request",
    SAME_REPO: "true",
    GITHUB_REF: "refs/pull/7/merge",
  });
  point(base);
  assert.equal(await gate({ ...root, GITHUB_REF: main }), "bootstrap-root");
  assert.equal(await gate({ ...root, GITHUB_REF: "refs/heads/dev" }), "aligned");
  for (const bad of [
    { GITHUB_REF: main, BOOTSTRAP_ROOT_SHA: head },
    { EXPECTED_REPO_ID: "43" },
    { EVENT_CREATED: undefined },
    { EVENT_DELETED: undefined },
    { EVENT_CREATED: "false" },
    { BEFORE: head },
    { AFTER: head },
    { GITHUB_REF: "refs/heads/test" },
  ])
    await assert.rejects(gate({ ...root, ...bad }));
  assert.equal(await gate(event(base, { BEFORE: head })), "aligned");
  assert.equal(await gate(event(zero, { EVENT_DELETED: "true" })), "deleted");
  await assert.rejects(gate(event(zero, { EVENT_DELETED: "true", BEFORE: zero })));
  point(head);
  assert.equal(await gate(event(head)), "dev");
  git("update-ref", `${tracking}dev`, head);
  const dispatch = event(head, {
    GITHUB_EVENT_NAME: "workflow_dispatch",
    REQUESTED_SHA: head,
    GITHUB_WORKFLOW_SHA: head,
  });
  assert.equal(await gate(dispatch), "milestone");
  for (const changes of [
    { GITHUB_REF: main },
    { REQUESTED_SHA: base },
    { GITHUB_WORKFLOW_SHA: base },
    { REQUESTED_SHA: undefined },
  ]) {
    await assert.rejects(gate({ ...dispatch, ...changes }));
  }
  git("update-ref", `${tracking}dev`, base);
  await assert.rejects(gate(dispatch));
  git("update-ref", `${tracking}main`, head);
  await assert.rejects(
    gate(
      event(head, {
        GITHUB_REF: main,
        EVENT_CREATED: "true",
        BEFORE: zero,
        BOOTSTRAP_ROOT_SHA: head,
      }),
    ),
  );
  const devNext = snapshot("dev-next", [head]);
  const devSameTree = snapshot("change", [head]);
  point(head);
  assert.equal(
    await gate(
      event(head, {
        BEFORE: zero,
        EVENT_CREATED: "true",
        GITHUB_REF: "refs/heads/dev",
      }),
    ),
    "aligned",
  );
  point(devNext);
  assert.equal(
    await gate(
      event(devNext, {
        BEFORE: zero,
        EVENT_CREATED: "true",
        GITHUB_REF: "refs/heads/dev",
      }),
    ),
    "dev",
  );
  await assert.rejects(
    gate(
      event(devNext, {
        BEFORE: head,
        EVENT_CREATED: "true",
        GITHUB_REF: "refs/heads/dev",
      }),
    ),
  );
  point(base);
  await assert.rejects(
    gate(
      event(base, {
        BEFORE: zero,
        EVENT_CREATED: "true",
        GITHUB_REF: "refs/heads/dev",
      }),
    ),
  );
  point(devSameTree);
  await assert.rejects(
    gate(
      event(devSameTree, {
        BEFORE: zero,
        EVENT_CREATED: "true",
        GITHUB_REF: "refs/heads/dev",
      }),
    ),
  );
  point(change);
  await assert.rejects(
    gate(
      event(change, {
        BEFORE: zero,
        EVENT_CREATED: "true",
        GITHUB_REF: "refs/heads/dev",
      }),
    ),
  );
  git("update-ref", `${tracking}main`, base);
  git("update-ref", `${tracking}pr-merge`, merge);
  await assert.rejects(gate(pull, pr));
  point(merge);
  assert.equal(await gate(pull, pr), "merge");
  assert.equal(await gate({ ...pull, AFTER: head }, pr), "merge");
  for (const patch of [
    { SAME_REPO: "false" },
    { PR_BASE: change },
    { GITHUB_SHA: head },
    { GITHUB_REF: "refs/pull/8/merge" },
  ])
    await assert.rejects(gate({ ...pull, ...patch }, pr));
  for (const part of [{ ref: "feature" }, { repo: { id: 43 } }, { sha: change }])
    await assert.rejects(gate(pull, { ...pr, head: { ...pr.head, ...part } }));
  for (const [m, s] of [
    [wrong, head],
    [noDiff, empty],
    [snapshot("bad", [head, base]), head],
  ]) {
    point(m);
    git("update-ref", `${tracking}pr-merge`, m);
    await assert.rejects(
      gate({ ...pull, TARGET_SHA: m, GITHUB_SHA: m }, { ...pr, head: { ...pr.head, sha: s } }),
    );
  }
  const closed = { ...pr, state: "closed", merged: true, merge_commit_sha: change };
  point(change);
  for (const bad of [
    null,
    { merge_commit_sha: head },
    { state: "open" },
    { merged: false },
    { head: { ...pr.head, repo: { id: 9 } } },
    { base: { ...pr.base, ref: "other" } },
  ]) {
    let count = 0;
    const call = async (path) => {
      if (path === `${repo}/commits/${change}/pulls`) return ++count === 1 ? [] : [{ number: 7 }];
      assert.equal(path, `${repo}/pulls/7`);
      return { ...closed, ...bad };
    };
    const check = gate(event(change, { GITHUB_REF: main }), null, call, async () => {});
    if (bad) await assert.rejects(check);
    else assert.equal(await check, "main");
    assert.equal(count, bad ? 3 : 2);
  }
  await assert.rejects(
    gate(event(change, { GITHUB_REF: main, BEFORE: head }), null, async () => []),
  );
  const lock = {
    repo,
    newRepoId: 42,
    number: 7,
    admin: 1,
    base,
    head,
    merge,
    workflowId: 22,
    devWorkflowId: 24,
    desktopWorkflowId: 23,
    desktopRuns: [{ id: 34, attempt: 1, workflowSha: merge }],
    runs: [
      { id: 31, attempt: 2, workflowSha: head },
      { id: 32, attempt: 1, workflowSha: merge },
    ],
  };
  const page = (obj, n = 1, total = 1) => ({
    items: [obj],
    total,
    page: n,
    next: n === total ? null : n + 1,
  });
  const admin = {
    id: 1,
    type: "User",
    login: "owner",
    permissions: { push: true, maintain: true, admin: true },
  };
  const reader = {
    id: 2,
    type: "User",
    login: "reader",
    permissions: { push: false, maintain: false, admin: false },
  };
  const data = {
    "pulls/7": pr,
    "git/ref/heads/main": { object: { sha: base } },
    "git/ref/heads/dev": { object: { sha: head } },
    "git/ref/pull/7/merge": { object: { sha: merge } },
    [`commits/${merge}`]: { parents: [{ sha: base }, { sha: head }] },
    "collaborators?per_page=100&page=1": page(admin, 1, 2),
    "collaborators?per_page=100&page=2": page(reader, 2, 2),
  };
  for (const file of ["ci.yml", "desktop-ci.yml", "dev.yml"]) {
    for (const ref of [head, merge])
      data[`contents/.github/workflows/${file}?ref=${ref}`] = { type: "file", sha: head };
  }
  const jobs = (id) => `actions/runs/${id}/attempts/${id === 31 ? 2 : 1}/jobs?per_page=100&page=1`;
  for (const { id, attempt, workflowSha } of lock.runs) {
    const ref = id === 31 ? "refs/heads/dev" : "refs/pull/7/merge";
    const event = id === 31 ? "push" : "pull_request";
    const path = id === 31 ? ".github/workflows/dev.yml" : ".github/workflows/ci.yml";
    data[`actions/runs/${id}`] = {
      id,
      run_attempt: attempt,
      repository: { id: 42 },
      head_repository: { id: 42 },
      head_sha: head,
      head_branch: "dev",
      event,
      path,
      workflow_id: id === 31 ? 24 : 22,
      pull_requests: [pr],
      status: "completed",
      conclusion: "success",
    };
    data[jobs(id)] = page({
      name: id === 31 ? "dev" : "full",
      id: id + 100,
      run_id: id,
      status: "completed",
      conclusion: "success",
    });
    data[id + 100] = {
      job: id === 31 ? "dev" : "full",
      event,
      ref,
      head: workflowSha,
      workflow: `${repo}/${path}@${ref}`,
      sha: workflowSha,
      run_id: String(id),
      run_attempt: String(attempt),
    };
  }
  for (const id of [34]) {
    const path = ".github/workflows/desktop-ci.yml";
    data[`actions/runs/${id}`] = {
      ...data[`actions/runs/${id - 2}`],
      id,
      path,
      workflow_id: 23,
      run_attempt: 1,
    };
    const items = ["windows", "android"].map((name, i) => {
      const job = id + 200 + i * 10;
      const original = data[id + 98];
      data[job] = {
        ...original,
        job: name,
        run_id: String(id),
        run_attempt: "1",
        workflow: `${repo}/${path}@${original.ref}`,
      };
      return { name, id: job, run_id: id, status: "completed", conclusion: "success" };
    });
    data[jobs(id)] = { items, total: 2, page: 1, next: null };
  }
  const transport = (d) => ({ get: async (key) => d[key], receipt: async (id) => d[id] });
  assert.deepEqual(await verifyMerge(lock, transport(data)), { sha: head, merge_method: "squash" });
  for (const mutate of [
    (d) => {
      d[`contents/.github/workflows/desktop-ci.yml?ref=${merge}`].sha = base;
    },
    (d) => {
      d["actions/runs/32"].event = "workflow_dispatch";
    },
    (d) => {
      d["actions/runs/34"].event = "workflow_dispatch";
    },
    (d) => {
      d["actions/runs/31"].workflow_id = 22;
    },
    ...[34].flatMap((id) => [
      (d) => {
        delete d[jobs(id)];
      },
      (d) => d[`actions/runs/${id}`].workflow_id++,
      (d) => d[`actions/runs/${id}`].repository.id++,
      ...[0, 1].flatMap((i) => [
        (d) => {
          d[jobs(id)].items.splice(i, 1);
          d[jobs(id)].total = 1;
        },
        (d) => {
          d[id + 200 + i * 10].sha = change;
        },
        (d) => {
          d[id + 200 + i * 10].head = base;
        },
        ...["failure", "skipped", "neutral", "cancelled"].map((status) => (d) => {
          d[jobs(id)].items[i].conclusion = status;
        }),
      ]),
    ]),
    (d) => d["pulls/7"].head.repo.id++,
    (d) => d["pulls/7"].base.repo.id++,
    (d) => {
      d["pulls/7"].head.sha = change;
    },
    (d) => {
      d["pulls/7"].head.ref = "other";
    },
    (d) => d["pulls/7"].number++,
    (d) => {
      d["pulls/7"].state = "closed";
    },
    (d) => {
      d["pulls/7"].base.ref = "other";
    },
    (d) => {
      d["git/ref/heads/main"].object.sha = change;
    },
    (d) => {
      d["git/ref/heads/dev"].object.sha = change;
    },
    (d) => {
      d["actions/runs/32"].event = "push";
    },
    (d) => {
      d["actions/runs/31"].head_branch = "other";
    },
    (d) => {
      d["collaborators?per_page=100&page=2"].items[0].type = "unknown";
    },
    (d) => {
      d["git/ref/pull/7/merge"].object.sha = change;
    },
    (d) => d[`commits/${merge}`].parents.reverse(),
    (d) => {
      d["collaborators?per_page=100&page=1"].next = null;
    },
    (d) => {
      d["collaborators?per_page=100&page=2"].items[0].permissions.maintain = true;
    },
    (d) => {
      d["collaborators?per_page=100&page=2"].items[0].permissions = {};
    },
    (d) => d["actions/runs/32"].workflow_id++,
    (d) => d["actions/runs/31"].run_attempt++,
    (d) => d["actions/runs/32"].head_repository.id++,
    (d) => {
      d[132].head = head;
    },
    (d) => {
      d[132].head = change;
    },
    (d) => {
      d[131].workflow = "other";
    },
    (d) => {
      d[132].sha = base;
    },
    (d) => {
      d[jobs(31)] = null;
    },
    ...["neutral", "skipped", "failure"].flatMap((v) =>
      [31, 32].map((id) => (d) => {
        d[jobs(id)].items[0].conclusion = v;
      }),
    ),
  ]) {
    const copy = structuredClone(data);
    mutate(copy);
    await assert.rejects(verifyMerge(lock, transport(copy)));
  }
  let reads = 0;
  await assert.rejects(
    mergeOnce(lock, {
      ...transport(data),
      get: async (key) => {
        if (key === "pulls/7" && ++reads === 2) return { ...pr, head: { ...pr.head, sha: change } };
        return data[key];
      },
    }),
  );
  assert.equal(reads, 2);
  let sent = 0;
  const recovery = [];
  assert.equal(
    await mergeOnce(lock, {
      ...transport(data),
      get: async (key) => {
        if (!sent) return data[key];
        recovery.push(key);
        return key === "pulls/7" ? closed : { object: { sha: change } };
      },
      put: async () => {
        sent++;
        throw Error("timeout");
      },
    }),
    change,
  );
  assert.deepEqual(recovery, ["pulls/7", "git/ref/heads/main"]);
  assert.equal(sent, 1);
  testSteps(yaml, pull, pr);
  cpSync(join(cwd, "templates"), "templates", { recursive: true });
  execFileSync(process.execPath, [join(cwd, "scripts/miniapp-cli.mjs"), "new", "example"]);
  safeBox("example");
  const box = "miniapps/example/";
  assert.equal(JSON.parse(readFileSync(`${box}package.json`)).license, "MIT");
  assert.deepEqual(
    readFileSync(`${box}LICENSE`),
    readFileSync("templates/miniapp-starter/LICENSE"),
  );
  const reject = (script, ...args) => {
    const r = spawnSync(process.execPath, [join(cwd, "scripts", script), ...args], {
      encoding: "utf8",
    });
    assert.equal(r.status, 1, r.stdout + r.stderr);
  };
  const invalidBox = () => {
    reject("miniapp-cli.mjs", "check", "example");
    reject("check-guards.mjs", "--miniapp", "example");
  };
  for (const file of ["index.tsx", "package.json", "tsconfig.json", "manifest.json", "LICENSE"]) {
    linkSync(box + file, "alias");
    invalidBox();
    unlinkSync("alias");
    linkSync(join("templates/miniapp-starter", file), "alias");
    reject("miniapp-cli.mjs", "new", "unmade");
    assert(!existsSync("miniapps/unmade"));
    unlinkSync("alias");
  }
  const pkgBytes = readFileSync(`${box}package.json`);
  const incomplete = JSON.parse(pkgBytes);
  incomplete.license = undefined;
  writeFileSync(`${box}package.json`, JSON.stringify(incomplete));
  invalidBox();
  writeFileSync(`${box}package.json`, pkgBytes);
  const licenseBytes = readFileSync(`${box}LICENSE`);
  unlinkSync(`${box}LICENSE`);
  invalidBox();
  writeFileSync(`${box}LICENSE`, "MIT License\n");
  invalidBox();
  writeFileSync(`${box}LICENSE`, licenseBytes);
  safeBox("example");
  console.log(
    "Rejected five project and five starter hard links, missing license field, missing and truncated LICENSE",
  );
  mkdirSync(`${box}sub`);
  writeFileSync(`${box}sub/LICENSE`, "text");
  assert.throws(() => safeBox("example"));
  rmSync(`${box}sub/LICENSE`);
  mkdirSync(join(temp, "outside"));
  symlinkSync(join(temp, "outside"), `${box}sub/link`, "junction");
  assert.throws(() => safeBox("example"));
  unlinkSync(`${box}sub/link`);
  writeFileSync(`${box}LICENSE`, Buffer.of(0));
  assert.throws(() => safeBox("example"));
  for (const pkg of [
    { license: "MIT " },
    { dependencies: { react: "1.0.0" } },
    { scripts: { preinstall: "exit" } },
  ])
    assert.throws(() =>
      inspectPackage({ private: true, license: "MIT", ...pkg }, "lockfileVersion: '9.0'"),
    );
  assert(!repository("invalid/../repo") && !repository("x/.") && repository(repo));
  for (const pkg of [
    { scripts: { install: "exit" } },
    { dependencies: { x: "link:../x" } },
    { dependencies: { x: "1.0.0" } },
  ])
    assert.throws(() => inspectPackage({ private: true, license: "MIT", ...pkg }));
  assert.throws(() =>
    inspectPackage(
      { private: true, license: "MIT" },
      "lockfileVersion: '9.0'\n  tarball: https://invalid",
    ),
  );
  const validLock =
    "lockfileVersion: '9.0'\nsettings:\n  excludeLinksFromLockfile: false\npackages:\n  example@1.0.0:\n    resolution: {integrity: sha512-abcd==}";
  assert.deepEqual(
    inspectPackage(
      { private: true, license: "MIT", dependencies: { example: "1.0.0" } },
      validLock,
    ),
    ["example"],
  );
  for (const invalid of [
    "'tarball': /private",
    "resolution: {directory: ./private}",
    "specifier: file:local",
    "version: git+ssh://invalid",
  ])
    assert.throws(() =>
      inspectPackage({ private: true, license: "MIT" }, `${validLock}\n    ${invalid}`),
    );
  for (const scenario of [
    "first",
    "query",
    "drift",
    "ahead",
    "merged",
    "lease",
    "push-url",
    "fetch-url",
    "proof",
  ]) {
    let pushed = false;
    const mock = (bin, cmd, ...rest) => {
      if (bin === "gh") {
        if (scenario === "query") throw Error();
        return JSON.stringify([
          {
            state: "MERGED",
            mergedAt: "2026-01-01",
            headRepositoryOwner: { login: "example-org" },
            headRepository: { name: "daydream-hotel" },
            baseRefName: "main",
            headRefName: "dev",
            headRefOid: scenario === "proof" ? change : head,
          },
        ]);
      }
      if (cmd === "remote") {
        if (scenario === (rest.includes("--push") ? "push-url" : "fetch-url")) return "invalid";
        return `https://github.com/${repo}.git`;
      }
      if (cmd === "rev-parse") return rest[0].endsWith("dev") ? head : base;
      if (cmd === "ls-remote") {
        const name = rest.at(-1);
        if (name.endsWith("main")) return `${scenario === "drift" ? change : base}\t${name}`;
        return scenario === "first" ? "" : `${head}\t${name}`;
      }
      if (cmd === "for-each-ref") return scenario === "ahead" ? change : "";
      if (cmd === "rev-list") return rest[1] === base ? "" : rest[1];
      if (cmd === "push") {
        assert.equal(
          rest[0],
          `--force-with-lease=refs/heads/dev:${scenario === "first" ? "" : head}`,
        );
        if (scenario === "lease") throw Error("lease mismatch");
        pushed = true;
      }
      return "";
    };
    if (["first", "merged"].includes(scenario)) sync("dev", mock, undefined, repo);
    else assert.throws(() => sync("dev", mock, undefined, repo));
    assert.equal(pushed, ["first", "merged"].includes(scenario));
  }
} finally {
  process.chdir(cwd);
  rmSync(temp, { recursive: true, force: true });
}
console.log(
  "SHA-256 bootstrap, S/M checkout, squash proof, independent evidence, lease, package and lock checks passed",
);
