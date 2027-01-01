import { visitReceipt } from "./checks/personal-confirmation.mjs";
//! Ephemeral identity signer, real Rust identity renderer, hotel, private volume and PostgreSQL.
import { strict as assert } from "node:assert";
import { execFileSync, spawn } from "node:child_process";
import { createHash, createHmac, randomBytes, sign, randomUUID as uuid } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { connect } from "node:tls";
import { checkPrivacyLocks } from "./checks/check-privacy-locks.mjs";
import { cloudPreferences, startCloudSession } from "./sdk/dist/privacy.js";
import { fixtureSource } from "./checks/verify-source.mjs";

function certificate() {
  const tmp = mkdtempSync(join(tmpdir(), "ddh-privacy-"));
  const path = (file) => join(tmp, file);
  try {
    writeFileSync(path("cfg"), "[req]\ndistinguished_name=subject\n[subject]\n");
    execFileSync(
      "openssl",
      [
        "req",
        "-config",
        "cfg",
        "-newkey",
        "rsa:2048",
        "-x509",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=identity.example.test",
        "-keyout",
        "key.pem",
        "-out",
        "chain.pem",
        "-addext",
        "subjectAltName=DNS:identity.example.test",
        "-addext",
        "basicConstraints=critical,CA:FALSE",
      ],
      { cwd: tmp, windowsHide: true, stdio: "ignore" },
    );
    return {
      key: path("key.pem"),
      chain: path("chain.pem"),
      clean: () => rmSync(tmp, { recursive: true, force: true }),
    };
  } catch (e) {
    rmSync(tmp, { recursive: true, force: true });
    throw e;
  }
}

async function tunnelPage(port, prompt, operation, privateKey, ca, body = "") {
  const socket = await new Promise((resolve, reject) => {
    const r = request({
      host: "127.0.0.1",
      port,
      path: "/private/privacy-tunnel",
      headers: {
        "x-identity-key": privateKey,
        "x-hotel-operation": operation,
        "x-hotel-prompt": prompt.id,
        Connection: "Upgrade",
        Upgrade: "ddh-identity-tls-v1",
      },
    });
    r.once("error", reject);
    r.once("response", (response) => {
      response.resume();
      reject(Error(`Upgrade status ${response.statusCode}`));
    });
    r.once("upgrade", (_, socket) => resolve(socket));
    r.end();
  });
  const inner = connect({
    socket,
    servername: "identity.example.test",
    ca,
    rejectUnauthorized: true,
  });
  try {
    await once(inner, "secureConnect");
    assert(inner.authorized);
    const target = new URL(prompt.url);
    const headers = [
      `${body ? "POST" : "GET"} ${target.pathname} HTTP/1.1`,
      `Host: ${target.host}`,
      "Connection: close",
    ];
    if (body)
      headers.push(
        `Origin: ${target.origin}`,
        "Content-Type: application/x-www-form-urlencoded",
        `Content-Length: ${Buffer.byteLength(body)}`,
      );
    inner.write(`${headers.join("\r\n")}\r\n\r\n${body}`);
    const parts = [];
    for await (const part of inner) parts.push(part);
    const response = Buffer.concat(parts).toString("utf8");
    assert(response.startsWith("HTTP/1.1 200 "));
    return response;
  } finally {
    inner.destroy();
  }
}

function canonical(v) {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === "object")
    return Object.fromEntries(
      Object.keys(v)
        .sort()
        .map((k) => [k, canonical(v[k])]),
    );
  return v;
}
function hash(value) {
  return createHash("sha256").update(value).digest("hex");
}

// Same traveler and same resource names, but a different signed package.
// Even a valid object id and an active cursor in A convey no authority in B.
async function verifyCompartments({
  rpc,
  db,
  builder,
  instance,
  pkg,
  ctx,
  external,
  reader,
  currentStream,
  id,
}) {
  const source = fixtureSource(db, "other-journal");
  const { id: dream } = await rpc(
    "create",
    {
      slug: "other-journal",
      title: "另一间书房",
      summary: "记录书目",
      category: "生活",
      source,
    },
    "studio",
  );
  const copy = structuredClone(pkg);
  copy.resources = copy.resources.filter((r) => ["journal", "photos"].includes(r.id));
  for (const resource of copy.resources) {
    resource.privacy = undefined;
    resource.classification = "ordinary";
  }
  const meta = structuredClone(copy);
  for (const layer of Object.values(meta.layers)) layer.body = undefined;
  const digest = hash(JSON.stringify(canonical(meta)));
  assert.notEqual(digest, ctx.digest);
  const revision = "1f".repeat(32);
  const signature = sign(
    null,
    Buffer.from(["ddh-program-v1", instance, dream, revision, source, digest].join("\n")),
    builder.privateKey,
  );
  await rpc("queue", { dream, revision }, "studio");
  await db.query(
    "insert into edition(dream_id,digest,version,revision,sdk,manifest,signature) values($1,$2,$3,$4,5,$5,$6)",
    [dream, digest, copy.version, revision, copy, signature],
  );
  await db.query(
    "update build_job set status='verified',digest=$1 where dream_id=$2 and revision=$3",
    [digest, dream, revision],
  );
  await rpc("publish", { dream, digest, policy: "compatible" }, "studio");
  await rpc("allowProgram", { dream, digest, allow: ["localCompute", "read", "write"] });
  const target = { ...ctx, dream, digest };
  assert.equal((await rpc("open", target)).epoch, ctx.epoch);
  const { run } = await external.send("startPrivacyRun", { ...target, source: "main" });
  const file = (fileId) => ({ command: "fileRead", id: fileId, part: 0 });
  const data = (resource, operation) => ({ ...target, run, resource, operation, request: uuid() });
  const send = (payload, status = 200, subject = "alice") =>
    external.send("privacyRead", payload, status, subject);
  const list = data("photos", { command: "fileList" });
  assert.deepEqual((await send(list)).value, []);
  const selection = { table: "entries" };
  const watch = data("journal", { kind: "poll", selection, cursor: currentStream.cursor });
  const write = {
    kind: "commit",
    request: uuid(),
    actions: [{ kind: "kvSet", key: "first", value: "wrong owner" }],
  };
  // Capture only hashes, never fixture secrets or raw rows.
  const snapshot = async () => {
    const h = createHash("sha256");
    for (const name of [
      "managed_subscription",
      "managed_item",
      "managed_receipt",
      "record_blob",
      "attachment",
      "cloud_folder",
      "cloud_preference",
      "grants_v2",
      "program_grant",
    ]) {
      const rows = await db.query(`select to_jsonb(t)::text as value from ${name} t order by 1`);
      h.update(name).update(JSON.stringify(rows.rows));
    }
    return h.digest("hex");
  };
  const before = await snapshot();
  const rejected = async (payload, status, code, subject) => {
    const result = await send(payload, status, subject);
    assert.deepEqual(result, { error: code });
  };
  for (const fileId of [id, uuid()])
    await rejected(data("photos", file(fileId)), 404, "FILE_NOT_FOUND");
  await rejected(watch, 409, "SUBSCRIPTION_RESET");
  await rejected({ ...watch, run: reader.run }, 409, "PRIVACY_CONTEXT_CHANGED");
  await rejected({ ...data("photos", file(id)), digest: ctx.digest }, 403, "UNKNOWN_PACKAGE");
  console.log(
    "Cross-dream: valid and missing file identical 404, list empty, foreign cursor/run 409, mixed package 403",
  );
  const privateWrite = {
    ...ctx,
    run: reader.run,
    resource: "journal",
    operation: write,
    request: uuid(),
  };
  await rejected(privateWrite, 403, "PRIVACY_LOGIN_REQUIRED", "bob");
  await rejected({ ...privateWrite, run }, 409, "PRIVACY_CONTEXT_CHANGED");
  await rejected({ ...privateWrite, digest }, 403, "UNKNOWN_PACKAGE");
  await rejected({ ...privateWrite, epoch: ctx.epoch + 1 }, 409, "DATA_GENERATION_CHANGED");
  const publicOnly = await rpc("records", privateWrite, "traveler", 403);
  assert.equal(publicOnly.error, "PRIVACY_REQUIRED");
  const ungranted = await rpc("records", privateWrite, "traveler", 403, "outside");
  assert.equal(ungranted.error, "NOT_MEMBER");
  const memberOnly = await rpc(
    "records",
    { ...target, resource: "journal", operation: write },
    "traveler",
    403,
    "bob",
  );
  assert.deepEqual(memberOnly, { error: "DENIED" });
  assert.equal(await snapshot(), before);
  console.log(
    "Identity: wrong actor, session, resource owner, digest and epoch denied. Data, files, subscriptions and grants unchanged",
    before,
  );
  await external.send("endPrivacyRun", { ...target, run });
}

export async function verifyPrivacy({
  rpc,
  db,
  builder,
  instance,
  hotel,
  keys,
  visitKey,
  binaries,
}) {
  const tmp = createServer();
  tmp.listen(0, "127.0.0.1");
  await once(tmp, "listening");
  const port = tmp.address().port;
  await new Promise((resolve) => tmp.close(resolve));
  const origin = "https://identity.example.test";
  const privateKey = randomBytes(32).toString("hex");
  const tls = certificate();
  const identity = spawn(
    join(binaries, process.platform === "win32" ? "identity.exe" : "identity"),
    [],
    {
      windowsHide: true,
      stdio: "inherit",
      env: {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        HOTEL_BIND: `127.0.0.1:${port}`,
        IDENTITY_KEY_TRAVELER: privateKey,
        IDENTITY_UPSTREAM: hotel,
        IDENTITY_TLS_CHAIN: tls.chain,
        IDENTITY_TLS_KEY: tls.key,
        IDENTITY_ORIGIN: origin,
        PRIVACY_HOTEL_ENTRY: hotel,
        HOTEL_VISIT_KEY: visitKey.toString("base64url"),
        HOTEL_SYNC_KEY: randomBytes(32).toString("base64url"),
      },
    },
  );
  const page = (path, h = {}, form = undefined) =>
    new Promise((resolve, reject) => {
      const r = request(
        {
          host: "127.0.0.1",
          port,
          path,
          method: form === undefined ? "GET" : "POST",
          headers: {
            Host: "identity.example.test",
            ...h,
            ...(form ? { "Content-Type": "application/x-www-form-urlencoded" } : {}),
          },
        },
        (res) => {
          const parts = [];
          res.on("data", (p) => parts.push(p));
          res.once("end", () =>
            resolve({
              status: res.statusCode,
              body: Buffer.concat(parts).toString("utf8"),
              headers: res.headers,
            }),
          );
        },
      );
      r.on("error", reject);
      r.end(form);
    });
  try {
    let ready = false;
    for (let i = 0; i < 100 && !ready; i++) {
      try {
        await page("/");
        ready = true;
      } catch {
        await delay(100);
      }
    }
    assert(ready);
    const source = fixtureSource(db, "privacy-journal");
    const { id: dream } = await rpc(
      "create",
      {
        slug: "privacy-journal",
        title: "云中日记",
        summary: "分开存放日记和健康数据",
        category: "生活",
        source,
      },
      "studio",
    );
    const pkg = JSON.parse(
      readFileSync(new URL("./fixtures/programs/manual/dream.json", import.meta.url), "utf8"),
    );
    const bridge = JSON.parse(
      readFileSync(new URL("./fixtures/programs/reminder/dream.json", import.meta.url), "utf8"),
    ).layers.bridge;
    pkg.layers.bridge = bridge;
    pkg.layers.main.requires = { bridge: 1 };
    pkg.layers.large = { ...pkg.layers.main, label: "大字版" };
    const { installOwnReader, verifyOwnReader } = await import("./verify-read-own.mjs");
    const object = (id, label, purpose, contents, kind = "database") => ({
      id,
      kind,
      label,
      location: "cloud",
      classification: "private",
      access: "owner",
      encrypted: false,
      privacy: { purpose, contents, revision: 1 },
      ...(kind === "database" ? { schema: { version: 1, kv: true } } : {}),
    });
    pkg.resources = [
      object("journal", "日记库", "记录旅途故事", ["日记正文内容", "写作日期记绿"]),
      object("health", "健康记录", "整理健康记录", ["每日步数记录"]),
      object("photos", "日记照片", "回看日记照片", ["旅途照片原件"], "folder"),
      object("ids", "证件照片", "证件资料留存", ["身份资料图片"], "folder"),
      {
        ...object("drafts", "本地草稿", "离线收藏草稿", ["草稿图片原件", "填写日其"], "folder"),
        location: "local",
      },
    ];
    installOwnReader(pkg, hash);
    pkg.resources[0].schema.tables = {
      entries: { columns: { text: { type: "text", required: true } } },
    };
    pkg.resources.splice(-1, 0, {
      id: "albums",
      label: "共享相册",
      kind: "database",
      location: "cloud",
      access: "owner",
      classification: "ordinary",
      encrypted: false,
      schema: {
        version: 1,
        tables: {
          moments: { permission: "members", columns: { title: { type: "text", required: true } } },
        },
      },
    });
    let current;
    const publish = async (suffix) => {
      const revision = suffix.repeat(32);
      const descriptors = structuredClone(pkg);
      for (const layer of Object.values(descriptors.layers)) layer.body = undefined;
      const digest = hash(JSON.stringify(canonical(descriptors)));
      const signature = sign(
        null,
        Buffer.from(["ddh-program-v1", instance, dream, revision, source, digest].join("\n")),
        builder.privateKey,
      );
      await rpc("queue", { dream, revision }, "studio");
      await db.query(
        "insert into edition(dream_id,digest,version,revision,sdk,manifest,signature) values($1,$2,$3,$4,5,$5,$6)",
        [dream, digest, pkg.version, revision, pkg, signature],
      );
      await db.query(
        "update build_job set status='verified',digest=$1 where dream_id=$2 and revision=$3",
        [digest, dream, revision],
      );
      const payload = { dream, digest, policy: "compatible", base: current };
      if (suffix === "8d") {
        await rpc("publish", payload, "studio", 409);
        const change = { resource: "journal", fromDigest: current, toDigest: digest };
        await rpc(
          "publish",
          { ...payload, privacyCorrections: [{ ...change, fromDigest: digest }] },
          "studio",
          409,
        );
        payload.privacyCorrections = [change];
        await rpc("publish", payload, "studio", 409); // local declaration also needs review
        payload.privacyCorrections.push({ ...change, resource: "drafts" });
      }
      await rpc("publish", payload, "studio");
      current = digest;
      const ctx = {
        dream,
        digest,
        version: pkg.version,
        sdk: 5,
        protocolVersion: 5,
        manifestVersion: 1,
        hostSdkVersion: "0.6.0",
      };
      for (const subject of ["alice", "bob"]) {
        await rpc(
          "allowProgram",
          {
            dream,
            digest,
            allow: pkg.resources.some((r) => r.location === "local")
              ? ["localCompute", "localState", "read", "write"]
              : ["localCompute", "read", "write"],
          },
          "traveler",
          200,
          subject,
        );
        const opened = await rpc("open", ctx, "traveler", 200, subject);
        ctx.epoch = opened.epoch;
        if (suffix === "8d") {
          assert.deepEqual(opened.privacyCorrections, [
            {
              resource: "drafts",
              fromDigest: payload.base,
              toDigest: digest,
              previous: {
                purpose: "离线收藏草稿",
                revision: 1,
                contents: ["草稿图片原件", "填写日其"],
              },
            },
          ]);
        }
      }
      return ctx;
    };
    let ctx = await publish("8c");
    const policy = await (await fetch(`${hotel}/ready`)).json();
    const revision = policy.loginRevision;
    const legal = {
      issue: policy.legal.digest,
      accepted: policy.legal.agreementDigest,
      informed: policy.legal.privacyDigest,
    };
    const signature = (purpose, v) =>
      createHmac("sha256", visitKey)
        .update(JSON.stringify(["ddh-cloud-privacy-v1", purpose, v]))
        .digest("base64url");
    function session(mode = "external", web = true, client = "traveler") {
      const operation = randomBytes(32).toString("hex");
      const issued = Math.floor(Date.now() / 1000);
      const proof = signature("login", [
        instance,
        "traveler",
        operation,
        mode,
        origin,
        web,
        issued,
        client,
      ]);
      const cookie = `__Host-ddh-privacy-${hash(operation).slice(0, 24)}=${signature("browser", [operation, mode])}`;
      const auth = {
        issued,
        expires: issued + 3600,
        mode,
        operation,
        proof,
        web,
        client,
        revision,
        origin,
        transport: "direct",
      };
      const send = async (command, data = {}, status = 200, subject = "alice", extras = {}) => {
        const reply = await fetch(`${hotel}/v2`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-hotel-key": keys.traveler },
          body: JSON.stringify({
            instance,
            subject,
            command,
            product: "traveler",
            authenticated: issued,
            data: command === "me" && extras.interactive ? { ...data, legal } : data,
            privacySession: auth,
            confirmedLogin: command === "me" && extras.interactive === true,
            ...extras,
          }),
        });
        assert.equal(reply.headers.get("cache-control"), "no-store");
        const text = await reply.text();
        let value = {};
        if (text) {
          try {
            value = JSON.parse(text);
          } catch {
            value = { error: reply.ok ? "INVALID_RESPONSE" : reply.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE" };
          }
        } else if (!reply.ok) {
          value = { error: reply.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE" };
        }
        if (status === null) {
          if (!reply.ok) throw Error(value.error ?? "REQUEST_FAILED");
          return value;
        }
        assert.equal(
          reply.status,
          status,
          `${command} ${reply.status} ${value.error ?? "unexpected success"}`,
        );
        return value;
      };
      return { auth, cookie, send };
    }
    const establish = (client) => client.send("me", {}, 200, "alice", { interactive: true });
    const external = session();
    const other = session();
    await establish(external);
    await establish(other);
    await external.send("me", {}, 403, "alice", { interactive: true });
    await external.send("startPrivacyRun", { ...ctx, source: "main" }, 403, "bob");
    const open = (client, source = "main", status = 200, extras = {}) =>
      client.send("startPrivacyRun", { ...ctx, source }, status, "alice", extras);
    const key = "first";
    const get = { kind: "kvGet", key };
    const read = (run, resource = "journal", operation = get) => ({
      ...ctx,
      run,
      resource,
      operation,
      request: uuid(),
    });
    const poll = (data, status = 200, client = external, extras = {}) =>
      client.send("privacyRead", data, status, "alice", extras);
    const path = (prompt) => `/_ddh/privacy/${prompt.id}`;
    async function decide(prompt, choice, cookie = external.cookie) {
      const target = path(prompt);
      const form = await page(target, { cookie });
      assert.equal(form.status, 200);
      assert.equal(form.headers["x-frame-options"], "DENY");
      assert.match(form.headers["content-security-policy"], /frame-ancestors 'none'/);
      const onlyOnce = form.body.includes("fileShare");
      const requiredTerms = onlyOnce
        ? [
            "单次确认共享",
            "fileShare",
            "目标文件",
            "independent",
            "linked",
            "ceiling",
            "唯一业务消费者（梦境本地后端）",
          ]
        : [
            "单次",
            "单运行",
            "永久",
            "不再问（危险：梦境升级或撤销后会失效）",
            "唯一业务消费者（梦境本地后端）",
            "造梦者声明",
            "酒店服务端",
          ];
      for (const term of requiredTerms) assert(form.body.includes(term));
      if (onlyOnce) {
        assert(!form.body.includes('value="running"'));
        assert(!form.body.includes('value="remember"'));
      }
      assert(!form.body.includes("sample-secret"));
      const csrf = form.body.match(/name="csrf" value="([^"]+)"/)[1];
      const body = new URLSearchParams({ choice, csrf }).toString();
      assert.equal(
        (await page(target, { Origin: "https://app.example.test", cookie }, body)).status,
        403,
      );
      assert.equal(
        (await page(target, { Origin: origin, cookie }, "choice=once&csrf=x")).status,
        403,
      );
      assert.equal((await page(target, { Origin: origin, cookie }, body)).status, 200);
      assert.equal((await page(target, { Origin: origin, cookie }, body)).status, 403);
      return form.body;
    }
    await rpc("startPrivacyRun", { ...ctx, source: "main" }, "traveler", 403);
    await open(external, "main", 403, {
      privacySession: { ...external.auth, mode: "internal", web: false },
    });
    await open(external, "issuer", 403);
    const { run } = await open(external);
    const seed = read(run, "journal", {
      kind: "commit",
      request: uuid(),
      actions: [{ kind: "kvSet", key, value: "sample-secret" }],
    });
    assert.equal((await poll(seed)).state, "approved");
    const first = read(run);
    await rpc("records", { ...first, allow: true }, "traveler", 403);
    await poll({ ...first, choice: "once" }, 400);
    const challenge = await poll(first);
    assert.equal(challenge.state, "pending");
    assert.equal(challenge.mode, "external");
    assert.equal(challenge.url, origin + path(challenge));
    assert.equal((await page(path(challenge))).status, 403);
    assert.equal((await page(path(challenge), { Cookie: other.cookie })).status, 403);
    assert.equal(
      (await page(path(challenge), { Cookie: external.cookie, "sec-fetch-dest": "iframe" })).status,
      403,
    );
    await poll(first, 409, other);
    await poll({ ...first, resource: "health", prompt: challenge.id }, 409);
    const form = await decide(challenge, "once");
    assert(form.includes("日记正文内容"));
    assert.equal((await poll({ ...first, prompt: challenge.id })).value.value, "sample-secret");
    await poll(first, 410);
    await checkPrivacyLocks({ db, poll, read, run, decide });
    const second = read(run);
    await decide(await poll(second), "cancel");
    await poll(second, 403);
    const third = read(run);
    await decide(await poll(third), "running");
    await poll(third);
    assert.equal((await poll(read(run))).state, "approved");
    assert.equal((await poll(read(run, "health"))).state, "pending");
    const { run: fresh } = await open(external);
    await poll(read(run), 409);
    const fourth = read(fresh);
    await decide(await poll(fourth), "remember");
    await poll(fourth);
    const prefs = cloudPreferences(external.send);
    assert.equal((await prefs.list()).length, 1);
    assert.deepEqual(await other.send("privacyPreferences", {}, 200, "bob"), []);
    const { run: renewed } = await open(other);
    assert.equal((await poll(read(renewed), 200, other)).value.value, "sample-secret");
    const foreign = session("external", true, "other-traveler-client");
    await establish(foreign);
    const { run: foreignRun } = await open(foreign);
    const pendingForeign = await poll(read(foreignRun), 200, foreign);
    assert.equal(pendingForeign.state, "pending");
    const changedClient = await decide(pendingForeign, "cancel", foreign.cookie);
    assert(changedClient.includes("读取环境已更改"));
    assert(changedClient.includes("other-traveler-client"));
    await open(external, "main", 403, {
      privacySession: { ...external.auth, client: "other-traveler-client" },
    });
    const { run: large } = await open(external, "large");
    const changed = read(large);
    // R11 binds permanent consent to dream package & local backend digest, not frontend variant.
    assert.equal((await poll(changed)).value.value, "sample-secret");
    await external.send("forgetPrivacy", { object: (await prefs.list())[0].object });
    assert.equal((await prefs.list()).length, 0);
    assert.equal((await poll(read(large))).state, "pending");

    // A real private upload goes through the same chunk store and ledger.
    await rpc("grant", { dream, cap: "fileUpload" });
    const upload = uuid();
    const pieces = [Buffer.alloc(512 * 1024, 65), Buffer.from("second part")];
    const checksum = hash(pieces.map(hash).join("\n"));
    const file = (operation, status = 200) => poll(read(large, "photos", operation), status);
    const meta = await file({
      command: "fileBegin",
      request: upload,
      bytes: pieces[0].length + pieces[1].length,
      kind: "application/octet-stream",
      name: "trip.bin",
      checksum,
    });
    const id = meta.value.id;
    for (const [part, b] of pieces.entries())
      await file({
        command: "filePart",
        id,
        request: upload,
        part,
        data: b.toString("base64"),
        sha256: hash(b),
      });
    await file({ command: "fileCommit", id, request: upload });
    const part = read(large, "photos", { command: "fileRead", id, part: 0 });
    const reminder = await poll(part);
    await decide(reminder, "once");
    assert.equal((await poll(part)).value.sha256, hash(pieces[0]));
    assert.equal(
      (await poll({ ...part, operation: { command: "fileRead", id, part: 1 } })).value.sha256,
      hash(pieces[1]),
    );
    assert.equal((await file({ command: "fileRead", id, part: 0 })).state, "pending");
    assert.equal((await poll(read(large, "ids", { command: "fileList" }))).state, "pending");
    // Login-only preauthorization belongs to the verified visit and creates no preference.
    const claim = external.auth.operation;
    const login = {
      visit: claim,
      visitReceipt: visitReceipt(visitKey, claim),
      visitExpires: external.auth.expires,
    };
    await external.send("me", {}, 200, "alice", login);
    assert.equal((await poll(read(large), 200, external, { visit: claim })).state, "approved");
    assert.equal((await prefs.list()).length, 0);
    await external.send("closeLoginChoice", { scope: "cloudPrivacy" }, 200, "alice", {
      visit: claim,
    });
    assert.equal((await poll(read(large), 200, external, { visit: claim })).state, "pending");

    // A native internal login may only open a prompt on its bound TLS channel.
    const directInternal = session("internal", false);
    await directInternal.send("me", {}, 403, "alice", { interactive: true });
    const internal = session("internal", false);
    internal.auth.transport = "tunnel";
    await establish(internal);
    const { run: local } = await open(internal);
    const attempt = read(local);
    const prompt = await poll(attempt, 200, internal);
    assert.equal(prompt.mode, "internal");
    assert.equal((await page(path(prompt), { Cookie: external.cookie })).status, 403);
    const promptPage = (operation, form) =>
      tunnelPage(port, prompt, operation, privateKey, readFileSync(tls.chain), form);
    await assert.rejects(promptPage(external.auth.operation), /Upgrade status 403/);
    const document = await promptPage(internal.auth.operation);
    const proof = document.match(/name="csrf" value="([^"]+)"/)[1];
    const internalForm = new URLSearchParams({ choice: "once", csrf: proof }).toString();
    assert((await promptPage(internal.auth.operation, internalForm)).includes("已确认本次读取"));
    await assert.rejects(promptPage(internal.auth.operation, internalForm), /Upgrade status (403|404|409|410)/);
    assert.equal((await poll(attempt, 200, internal)).value.value, "sample-secret");
    const nativeTool = session("external", false);
    await establish(nativeTool);
    const ordinaryRun = await open(nativeTool);
    // A compatibility browser and a self-asserted marker never receive a local cache key.
    const cacheRead = { kind: "authorizeCacheRead" };
    const deniedCache = await poll({ ...read(large, "journal", cacheRead), browserBackend: true }, 403);
    assert(!Object.hasOwn(deniedCache, "syncKey"));
    const nativeAuth = { visit: nativeTool.auth.operation };
    const silent = await nativeTool.send("syncPull", {
      ...ctx, resource: "journal", pullId: uuid(),
    }, 200, "alice", nativeAuth);
    assert.equal(silent.digest, ctx.digest);
    assert.equal(silent.objects.length, 1);
    assert(!JSON.stringify(silent).includes("sample-secret"));
    assert(!Object.hasOwn(silent, "syncKey"));
    // A file above the per-item bound makes the whole pull fail explicitly.
    const largeFile = await nativeTool.send("syncPull", {
      ...ctx, resource: "photos", pullId: uuid(),
    }, 413, "alice", nativeAuth);
    assert.equal(largeFile.error, "SYNC_ITEM_LIMIT");
    for (const resource of ["journal", "photos"]) {
      const operation = read(ordinaryRun.run, resource, cacheRead);
      const ask = await poll(operation, 200, nativeTool);
      assert.equal(ask.state, "pending");
      const shown = await decide(ask, "once", nativeTool.cookie);
      assert(shown.includes("仅同步密文不会取得读取权限"));
      const selected = { ...operation, prompt: ask.id };
      const answer = await poll(selected, 200, nativeTool);
      assert.deepEqual(answer.value, { authorized: true });
      assert.equal(answer.syncKey.mode, "once");
      assert.equal(answer.syncKey.digest, ctx.digest);
      assert.equal(answer.syncKey.epoch, ctx.epoch);
      assert.equal((await poll(selected, 410, nativeTool)).error, "PRIVACY_EXPIRED");
      const next = await poll(read(ordinaryRun.run, resource, cacheRead), 200, nativeTool);
      assert.equal(next.state, "pending");
      await decide(next, "cancel", nativeTool.cookie);
    }
    const pairedReader = {
      pair: uuid(),
      nonce: uuid(),
      resource: "journal",
      key,
      name: "Test Reader",
    };

    {
      // Alice owns the "first" record and a previously committed private file.
      // Bob has his own signed-in account with a fully approved private reader.
      const bob = session("external", false);
      await bob.send("me", {}, 200, "bob", { interactive: true });
      const reader = {
        ...pairedReader,
        pair: uuid(),
        nonce: uuid(),
        loginProof: randomBytes(32).toString("base64url"),
      };
      const proof = createHash("sha256").update(reader.loginProof).digest("base64url");
      const binding = createHash("sha256")
        .update(JSON.stringify(["ddh-login-tool/1", reader.pair, reader.name, proof]))
        .digest("base64url");
      const visit = bob.auth.operation;
      const state = await bob.send("me", {}, 200, "bob", {
        visit,
        visitReceipt: visitReceipt(visitKey, visit, binding),
        visitExpires: bob.auth.expires,
      });
      assert.equal(state.loginChoices.cloudPrivacy, true);
      const b = await bob.send("startPrivacyRun", { ...ctx, pairedReader: reader }, 200, "bob", {
        visit,
      });
      const own = await bob.send(
        "privacyRead",
        { ...read(b.run), pairedReader: reader },
        200,
        "bob",
        { visit },
      );
      assert.equal(own.value.value, null);
      assert.equal(own.state, "approved");
      assert(!JSON.stringify(own).includes("sample-secret"));
      const sameAgent = { ...reader, pair: uuid() };
      const another = await bob.send(
        "startPrivacyRun",
        { ...ctx, pairedReader: sameAgent },
        200,
        "bob",
        { visit },
      );
      const notPaired = await bob.send(
        "privacyRead",
        { ...read(another.run), pairedReader: sameAgent },
        200,
        "bob",
        { visit },
      );
      assert.equal(notPaired.state, "pending");
      assert(!Object.hasOwn(notPaired, "value"));
      const bs = await bob.send("startPrivacyRun", { ...ctx, source: "main" }, 200, "bob", {
        visit,
      });
      const fileResult = await bob.send(
        "privacyRead",
        read(bs.run, "photos", { command: "fileRead", id, part: 0 }),
        404,
        "bob",
        { visit },
      );
      assert.equal(fileResult.error, "FILE_NOT_FOUND");
      await external.send("privacyRead", read(large), 403, "bob", { visit });
      console.log(
        "V35 independent Bob signed-in with selected AI cannot read Alice record, file or privacy run, same-label foreign tool must ask",
      );
    }

    const pairData = { ...ctx, pairedReader };
    await external.send("startPrivacyRun", pairData, 403);
    await nativeTool.send("startPrivacyRun", { ...pairData, source: "main" }, 403);
    const toolRun = await nativeTool.send("startPrivacyRun", pairData);
    const toolQuery = { ...read(toolRun.run), pairedReader };
    await poll({ ...toolQuery, pairedReader: undefined }, 409, nativeTool);
    await poll({ ...toolQuery, pairedReader: { ...pairedReader, nonce: uuid() } }, 409, nativeTool);
    await poll({ ...toolQuery, operation: { kind: "kvGet", key: "other" } }, 403, nativeTool);
    await poll({ ...toolQuery, operation: { kind: "kvList" } }, 403, nativeTool);
    const offer = await poll(toolQuery, 200, nativeTool);
    assert.equal(offer.state, "pending");
    assert(!JSON.stringify(offer).includes("sample-secret"));
    const label = await decide(offer, "running", nativeTool.cookie);
    assert(label.includes(pairedReader.pair) && label.includes("Test Reader"));
    assert(!label.includes(pairedReader.nonce));
    assert.equal(
      (await poll({ ...toolQuery, prompt: offer.id }, 200, nativeTool)).value.value,
      "sample-secret",
    );
    const sameRun = await nativeTool.send("startPrivacyRun", pairData);
    assert.equal(sameRun.run, toolRun.run);
    assert.equal(
      (await poll({ ...toolQuery, request: uuid() }, 200, nativeTool)).state,
      "approved",
    );
    const separate = { ...pairedReader, pair: uuid(), nonce: uuid() };
    const thirdRun = await nativeTool.send("startPrivacyRun", { ...ctx, pairedReader: separate });
    assert.equal(
      (await poll({ ...read(thirdRun.run), pairedReader: separate }, 200, nativeTool)).state,
      "pending",
    );
    assert.equal((await poll(read(ordinaryRun.run), 200, nativeTool)).state, "pending");
    await nativeTool.send("endPrivacyRun", { ...pairData, run: toolRun.run });
    await poll(toolQuery, 409, nativeTool);
    console.log("V29 independent tool, browser, run, private key and decision boundaries OK");
    const tunneled = session("internal", false);
    tunneled.auth.transport = "tunnel";
    await establish(tunneled);
    const tunnelRun = await open(tunneled);
    const innerRead = read(tunnelRun.run);
    const tunnelPrompt = await poll(innerRead, 200, tunneled);
    assert.equal(tunnelPrompt.transport, "tunnel");
    assert.equal((await page(path(tunnelPrompt), { cookie: tunneled.cookie })).status, 403);
    const viaTLS = (form) =>
      tunnelPage(
        port,
        tunnelPrompt,
        tunneled.auth.operation,
        privateKey,
        readFileSync(tls.chain),
        form,
      );
    const innerForm = await viaTLS();
    const antiCSRF = innerForm.match(/name="csrf" value="([^"]+)"/)[1];
    assert(
      (await viaTLS(new URLSearchParams({ choice: "once", csrf: antiCSRF }).toString())).includes(
        "已确认本次读取",
      ),
    );
    assert.equal((await poll(innerRead, 200, tunneled)).value.value, "sample-secret");
    await tunneled.send("endCloudLogin");
    await open(tunneled, "main", 403);
    let streamPrompts = 0;
    const single = async () =>
      startCloudSession(external.send, ctx, "main", async (p) => {
        streamPrompts++;
        await decide(p, "once");
      });
    const reader = await single();
    const secondLogin = session();
    await establish(secondLogin);
    const otherRun = await startCloudSession(secondLogin.send, ctx, "main", async () => {
      assert.fail("Cursor closure must never open a data prompt");
    });
    const currentStream = await reader.records("journal").subscribe({ table: "entries" });
    await verifyCompartments({
      rpc,
      db,
      builder,
      instance,
      pkg,
      ctx,
      external,
      reader,
      currentStream,
      id,
    });
    const cursorPresent = async () =>
      (
        await db.query("SELECT 1 FROM managed_subscription WHERE cursor_id=$1", [
          currentStream.cursor,
        ])
      ).rowCount;
    assert.equal(streamPrompts, 1);
    await otherRun.records("journal").unsubscribe(currentStream.cursor);
    assert.equal(await cursorPresent(), 1);
    await reader.records("journal").unsubscribe(currentStream.cursor);
    assert.equal(await cursorPresent(), 0);
    assert.equal(streamPrompts, 1);
    await reader.close();
    await otherRun.close();
    await secondLogin.send("endCloudLogin");
    const { verifyDerived } = await import("./checks/verify-private-views.mjs");
    await verifyDerived({ db, ctx, external, open, poll, read, decide, prefs, hash, rpc });
    const { verifyAttachmentAccess } = await import("./checks/verify-attachment-access.mjs");
    await verifyAttachmentAccess({
      db,
      ctx,
      external,
      open,
      poll,
      read,
      decide,
      session,
      hash,
      rpc,
    });
    await verifyOwnReader({ session, external, ctx, read, decide, db, rpc });
    // A compatible release must not invalidate a still approved running
    // edition, its outstanding prompt or its private subscription.
    const prior = ctx;
    const compatibleRun = (await open(external)).run;
    const selection = { table: "entries" };
    const observe = read(compatibleRun, "journal", { kind: "subscribe", selection });
    await decide(await poll(observe), "once");
    const priorStream = (await poll(observe)).value;
    const waiting = read(compatibleRun);
    const waitingPrompt = await poll(waiting);
    pkg.version = "0.3.1-compat";
    const newer = await publish("8b");
    await decide(waitingPrompt, "running");
    assert.equal((await poll(waiting)).value.value, "sample-secret");
    assert.equal((await poll(read(compatibleRun))).value.value, "sample-secret");
    await delay(priorStream.intervalMs + 20);
    const ongoing = await poll(
      read(compatibleRun, "journal", { kind: "poll", selection, cursor: priorStream.cursor }),
    );
    assert.equal(ongoing.value.reset, false);
    // An older frontend may not need its first cloud read until after the
    // compatible publication. It must be able to open a fresh scoped run.
    const late = await open(other);
    const lateRead = read(late.run);
    const firstPrompt = await poll(lateRead, 200, other);
    await decide(firstPrompt, "once", other.cookie);
    assert.equal((await poll(lateRead, 200, other)).value.value, "sample-secret");
    await rpc(
      "publish",
      { dream, digest: prior.digest, base: newer.digest, policy: "compatible" },
      "studio",
    );
    current = prior.digest;
    assert.equal((await poll(read(compatibleRun), 409)).error, "PRIVACY_CONTEXT_CHANGED");
    assert.equal(
      (
        await db.query("SELECT 1 FROM managed_subscription WHERE cursor_id=$1", [
          ongoing.value.cursor,
        ])
      ).rowCount,
      0,
    );
    assert.equal((await poll(read((await open(external)).run))).state, "pending");
    // The operator can terminate a previously compatible package while
    // its browser prompt is pending. Neither its form nor its read can finish.
    const older = await other.send("startPrivacyRun", { ...newer, source: "main" });
    const restricted = { ...read(older.run), ...newer };
    const finalPrompt = await poll(restricted, 200, other);
    assert.equal(finalPrompt.state, "pending");
    const restriction = { dream, digest: newer.digest, base: prior.digest };
    await rpc("restrictEdition", { ...restriction, policy: "force" }, "admin");
    assert.equal((await poll(restricted, 409, other)).error, "UPDATE_REQUIRED");
    assert((await page(path(finalPrompt), { cookie: other.cookie })).status >= 400);
    await rpc("restrictEdition", { ...restriction, policy: "revoke" }, "admin");
    assert.equal((await poll(restricted, 410, other)).error, "VERSION_REVOKED");
    console.log(
      "Compatible publication preserved prompt, run, cursor and lazy start. Rollback cleared prior authority. Operator force and revoke invalidated pending reads.",
    );
    const sdk = await startCloudSession(external.send, ctx, "main", async (p) => {
      await decide(p, "remember");
    });
    assert.equal((await sdk.records("journal").kv.get(key)).value, "sample-secret");
    await sdk.close();
    pkg.version = "0.3.2";
    pkg.resources[0].privacy.contents[1] = "写作日期记录";
    pkg.resources.at(-1).privacy.contents[1] = "填写日期";
    const initial = ctx;
    ctx = await publish("8d");
    assert.equal(
      (
        await db.query(
          "SELECT 1 FROM privacy_correction c JOIN dream d ON d.id=c.dream AND c.reviewer=d.owner_id WHERE c.prior=$1 AND c.package=$2 AND c.dream=$3",
          [initial.digest, ctx.digest, dream],
        )
      ).rowCount,
      2,
    );
    await rpc("open", initial, "traveler", 409);
    const corrected = ctx;
    const next = await open(external);
    // R11: any dream upgrade invalidates permanent privacy consent and surfaces an upgrade warning.
    const upgradeReq = read(next.run);
    const promptUpgraded = await poll(upgradeReq);
    assert.equal(promptUpgraded.state, "pending");
    const upgradeForm = await decide(promptUpgraded, "remember");
    assert(upgradeForm.includes("梦境已升级，请重新确认"));
    assert.equal((await poll({ ...upgradeReq, prompt: promptUpgraded.id })).state, "approved");
    const oldCursor = (
      await poll(
        read(next.run, "journal", {
          kind: "subscribe",
          selection: { table: "entries" },
        }),
      )
    ).value.cursor;
    pkg.version = "0.3.3";
    pkg.resources[0].privacy.revision = 2;
    pkg.resources[0].privacy.contents.push("日记心情标签");
    ctx = await publish("8e");
    assert.equal(
      (await db.query("SELECT 1 FROM managed_subscription WHERE cursor_id=$1", [oldCursor]))
        .rowCount,
      0,
    );
    assert.equal((await db.query("SELECT 1 FROM cloud_run WHERE id=$1", [next.run])).rowCount, 0);
    await rpc("open", corrected, "traveler", 409);
    await rpc(
      "publish",
      { dream, base: ctx.digest, digest: corrected.digest, policy: "compatible" },
      "studio",
      409,
    );
    const changedScope = await open(external);
    const expanded = await poll(read(changedScope.run));
    assert.equal(expanded.state, "pending");
    assert.equal((await prefs.list()).length, 0);
    assert((await decide(expanded, "once")).includes("日记心情标签"));
    await rpc("revoke", { dream, cap: "read" });
    await poll(read(changedScope.run), 403);
    const beforeRemoval = ctx;
    pkg.resources.pop();
    pkg.version = "0.3.4";
    ctx = await publish("8f");
    await rpc("open", beforeRemoval, "traveler", 409);
    await rpc(
      "publish",
      { dream, base: ctx.digest, digest: beforeRemoval.digest, policy: "compatible" },
      "studio",
      409,
    );
    console.log(
      "Privacy corrections: exact signed package pair, explicit local and cloud reviews, issuer, downgrade and re-add denial OK",
    );
    const { verifyStorage } = await import("./verify-storage.mjs");
    await verifyStorage({ rpc, db, builder, instance, hotel, visitKey, session, decide });
    // R11 V46: Ordinary client proxy direct closeLoginChoice/forgetPrivacy must return 403 HIGHER_PRIVILEGE_REQUIRED,
    // while higher-privilege separate-origin /_ddh/manage/{id} revokes login permissions & clears permanent privacy.
    {
      const mgmt = session("external", true);
      const claim = mgmt.auth.operation;
      const issued = Date.now();
      const perms = "cloudPrivacyRead";
      const permsB64 = Buffer.from(perms, "utf8").toString("base64url");
      const mac = createHmac("sha256", visitKey)
        .update(`ddh.visit/2.${issued}.${claim}..custom.${perms}`)
        .digest("base64url");
      const v2Receipt = `v2.${issued}.custom.${permsB64}.${mac}`;
      const meInit = await mgmt.send("me", {}, 200, "alice", {
        interactive: true,
        visit: claim,
        visitReceipt: v2Receipt,
        visitExpires: mgmt.auth.expires,
      });
      assert.equal(meInit.loginChoices.cloudPrivacy, true);
      assert.equal(meInit.loginChoices.preset, "custom");
      assert.deepEqual(meInit.loginChoices.cloudAllowed, ["cloudPrivacyRead"]);

      // Direct client-proxy mutations MUST be rejected with 403 HIGHER_PRIVILEGE_REQUIRED
      const deniedClose = await mgmt.send(
        "closeLoginChoice",
        { scope: "cloudPrivacyRead" },
        403,
        "alice",
        { visit: claim, fromClientProxy: true },
      );
      assert.equal(deniedClose.error, "HIGHER_PRIVILEGE_REQUIRED");
      const deniedForget = await mgmt.send(
        "forgetPrivacy",
        { object: uuid() },
        403,
        "alice",
        { fromClientProxy: true },
      );
      assert.equal(deniedForget.error, "HIGHER_PRIVILEGE_REQUIRED");

      // Open higher-privilege cloud management page and revoke cloudPrivacyRead via isolated origin POST
      const opened = await mgmt.send("openCloudManage", { kind: "login" }, 200, "alice", {
        visit: claim,
      });
      assert.equal(opened.state, "pending");
      assert(opened.url.endsWith(`/_ddh/manage/${opened.id}`));
      const managePath = new URL(opened.url).pathname;
      const getPage = await page(managePath, {
        Cookie: mgmt.cookie,
        "sec-fetch-dest": "document",
      });
      assert.equal(getPage.status, 200);
      assert(getPage.headers["content-security-policy"].includes("script-src 'none'"));
      assert(getPage.body.includes("cloudPrivacyRead"));
      const csrfMatch = getPage.body.match(/name="csrf" value="([^"]+)"/);
      assert(csrfMatch, "manage page must carry HMAC csrf token");
      const postRevoke = await page(
        managePath,
        {
          Cookie: mgmt.cookie,
          Origin: origin,
          "sec-fetch-site": "same-origin",
          "sec-fetch-dest": "document",
          "content-type": "application/x-www-form-urlencoded",
        },
        new URLSearchParams({
          csrf: csrfMatch[1],
          op: "revoke_login",
          scope: "cloudPrivacyRead",
        }).toString(),
      );
      assert.equal(postRevoke.status, 200);
      const checked = await mgmt.send("checkManagePrompt", { prompt: opened.id }, 200, "alice");
      assert.equal(checked.state, "completed");
      assert.equal(checked.discardSyncKey, true);
      const meAfter = await mgmt.send("me", {}, 200, "alice", { visit: claim });
      assert.equal(meAfter.loginChoices.cloudPrivacy, false);
      assert.deepEqual(meAfter.loginChoices.cloudAllowed, []);
    }
    console.log(
      "Cloud privacy: PostgreSQL, signed scopes, per-object choices, isolated identity GET/POST, origin/cookie/CSRF/replay, login opt-in and revocation, higher-privilege /_ddh/manage, cold client denial, identity TLS upgrade, account binding, two file parts, cross-run trust, signed client change, revision expansion",
    );
  } finally {
    if (identity.exitCode === null) {
      const stopped = once(identity, "exit");
      identity.kill();
      await stopped;
    }
    tls.clean();
  }
}
