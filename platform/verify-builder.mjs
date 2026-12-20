// Launch the same standalone signer used by deployment. On Unix the
// disposable fixture replaces systemd socket activation only.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { chmodSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

export async function signerRole(db, connection) {
  const {
    rows: [{ schema }],
  } = await db.query("SELECT current_schema() AS schema");
  assert(/^(?:public|[fb]_[0-9a-f]+)$/.test(schema));
  const url = new URL(connection);
  assert(url.hostname === "127.0.0.1" && /^\/(?:daydream_test|id_[0-9a-f]+)$/.test(url.pathname));
  const role = `builder_${randomBytes(12).toString("hex")}`;
  const pass = randomBytes(32).toString("hex");
  await db.query(`CREATE ROLE ${role} LOGIN PASSWORD '${pass}'`);
  const close = async () => {
    // Revoke only the privileges granted to this disposable random role.
    await db.query(`REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA ${schema} FROM ${role}`);
    await db.query(`REVOKE USAGE ON SCHEMA ${schema} FROM ${role}`);
    await db.query(`DROP ROLE ${role}`);
  };
  try {
    await db.query(`GRANT USAGE ON SCHEMA ${schema} TO ${role}`);
    await db.query(
      readFileSync(new URL("./builder-role.sql", import.meta.url), "utf8").replaceAll(
        "daydream_builder",
        role,
      ),
    );
    url.username = role;
    url.password = pass;
    return { name: role, url: url.href, close };
  } catch (e) {
    await close();
    throw e;
  }
}

// The CI caller copies the packaged binary into a private, traversable directory.
// Forward API settings over stdin so passwords never appear in sudo arguments.
// The compiler only receives the binary frame via the existing Unix socket.
export function processFor(bin, command, seed, opts) {
  const compiler = command === "compiler";
  if (process.env.TEST_ISOLATED_UIDS !== "1") {
    return spawn(bin, compiler ? ["compiler"] : [], opts);
  }
  assert(
    process.env.GITHUB_ACTIONS === "true" && process.platform === "linux" && process.getuid() !== 0,
  );
  const user = compiler ? "nobody" : "daemon";
  const script = `
    test "$(id -un)" = "$1"
    test -f "$2" && test ! -r "$2" || exit 29
    cd /
    export TOKIO_WORKER_THREADS=2
    if [ "$1" = nobody ]; then
       exec "$3" compiler
    fi
    while IFS= read -r assignment; do export "$assignment"; done
    exec "$3"
  `;
  const p = spawn(
    "/usr/bin/sudo",
    [
      "-n",
      "-u",
      user,
      "--",
      "/usr/bin/env",
      "-i",
      "PATH=/usr/bin:/bin",
      "/bin/sh",
      "-ec",
      script,
      "isolation",
      user,
      seed,
      bin,
    ],
    {
      cwd: "/",
      env: { PATH: "/usr/bin:/bin" },
      stdio: ["pipe", "pipe", "pipe"],
    },
  );
  if (!compiler) {
    const settings = Object.entries(opts.env)
      .filter(([key, v]) => v !== undefined && !["PATH", "HOME", "TMP", "TEMP"].includes(key))
      .map(([key, v]) => {
        assert(/^[A-Z_]+$/.test(key) && !/[\r\n]/.test(v));
        return `${key}=${v}\n`;
      });
    p.stdin.on("error", () => p.kill());
    p.stdin.end(settings.join(""));
  }
  return p;
}

export async function startBuilder(bin, env, collect = (buf) => process.stderr.write(buf)) {
  const base = {
    PATH: process.env.PATH,
    SystemRoot: process.env.SystemRoot,
    TOKIO_WORKER_THREADS: "2",
  };
  const linux = process.platform !== "win32";
  const home = mkdtempSync(join(tmpdir(), "ddh-abi-"));
  const file = join(home, "abi.sock");
  let child;
  const compilers = new Set();
  const server = createServer((socket) => {
    const worker = processFor(bin, "compiler", env.BUILDER_PRIVATE_FILE, {
      env: base,
      cwd: home,
      stdio: ["pipe", "pipe", "pipe"],
    });
    compilers.add(worker);
    worker.on("exit", () => compilers.delete(worker));
    socket.on("error", () => worker.kill());
    worker.stdin.on("error", () => socket.destroy());
    socket.pipe(worker.stdin);
    worker.stdout.pipe(socket);
    worker.stderr.on("data", collect);
  });
  const stop = async () => {
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, "exit");
      child.kill();
      await exited;
    }
    for (const proc of compilers) proc.kill();
    if (server.listening) await new Promise((resolve) => server.close(resolve));
    rmSync(home, { recursive: true, force: true, maxRetries: 3 });
  };
  try {
    if (linux) {
      chmodSync(home, 0o700);
      server.listen(file);
      await once(server, "listening");
      chmodSync(file, 0o600);
      base.BUILDER_COMPILE_SOCKET = file;
    }
    child = spawn(bin, ["builder"], {
      windowsHide: true,
      cwd: home,
      env: { ...base, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.stderr.on("data", collect);
    await new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("close", () => reject(Error("build coordinator startup failed")));
      child.stdout.on("data", (buf) => {
        collect(buf);
        if (buf.toString().includes("Build coordinator ready")) resolve();
      });
    });
    return stop;
  } catch (e) {
    await stop();
    throw e;
  }
}
