// Explicitly invoked through verify.mjs only. Uses its isolated schema,
// synthetic accounts, signed publication and loopback hotel. No real users.
import { strict as assert } from "node:assert";
import { randomUUID } from "node:crypto";
import { statfsSync } from "node:fs";
import { createHistogram } from "node:perf_hooks";
import { setTimeout as delay } from "node:timers/promises";

const tiers = {
  smoke: [2, 256, 12],
  small: [4, 1024, 3600],
  medium: [16, 4096, 3600],
  large: [48, 8192, 3600],
  soak: [4, 1024, 86400],
};
function summary(h) {
  return {
    count: h.count,
    p50: h.percentile(50) / 1000,
    p95: h.percentile(95) / 1000,
    p99: h.percentile(99) / 1000,
    max: h.max / 1000,
  };
}
export async function verifyLoad({ tier, db, rpc, root, data, pid }) {
  assert(Object.hasOwn(tiers, tier), "Use --load smoke|small|medium|large|soak");
  const [workers, size, seconds] = tiers[tier];
  const total = tier === "soak" ? workers : workers * 2;
  const log = (fields) =>
    console.log(JSON.stringify({ time: new Date().toISOString(), tier, pid, ...fields }));
  const accounts = [];
  const payload = () => randomUUID().padEnd(size, ".");
  const head = (actor) => ({
    ...data,
    key: "reading",
    revision: actor.revision,
    value: null,
    request: randomUUID(),
  });
  const read = async (actor) => {
    const { result } = await rpc("read", head(actor), "traveler", 200, actor.subject);
    assert(result.revision === actor.revision && result.value === actor.value, "readback mismatch");
  };
  const write = async (actor) => {
    const value = payload();
    const { result } = await rpc(
      "write",
      { ...head(actor), value },
      "traveler",
      200,
      actor.subject,
    );
    assert(
      Number.isSafeInteger(result.revision) && result.revision > actor.revision,
      "missing revision",
    );
    actor.value = value;
    actor.revision = result.revision;
  };
  for (let i = 0; i < total; i++) {
    const subject = `load${i}`;
    await db.query("INSERT INTO traveler(subject,name) VALUES ($1,$1)", [subject]);
    for (const cap of ["open", "read", "write"])
      await rpc("grant", { dream: data.dream, cap }, "traveler", 200, subject);
    const actor = { subject, value: null, revision: 0 };
    await rpc("open", data, "traveler", 200, subject);
    await write(actor);
    await read(actor);
    accounts.push(actor);
  }
  let pass = true;
  async function phase(name, slots, duration) {
    const reads = createHistogram();
    const writes = createHistogram();
    const lag = createHistogram();
    const started = performance.now();
    let failures = 0;
    let active = 0;
    let peak = 0;
    let missed = 0;
    let stopped = false;
    async function report(final) {
      const disk = statfsSync(root);
      const free = disk.bavail * disk.bsize;
      const {
        rows: [row],
      } = await db.query(`SELECT pg_database_size(current_database())::float8 AS bytes,
        (SELECT count(*)::int FROM build_job WHERE status='queued') AS queued,
        (SELECT count(*)::int FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock') AS waiting`);
      const elapsed = (performance.now() - started) / 1000;
      const requests = reads.count + writes.count;
      const sample = {
        name,
        final,
        slots,
        size,
        elapsed,
        requests,
        rps: requests / elapsed,
        failures,
        missed,
        active,
        peak,
        readMs: summary(reads),
        writeMs: summary(writes),
        delayMs: summary(lag),
        free,
        ...row,
      };
      log(sample);
      if (free < 8 * 2 ** 30 || row.bytes > 16 * 2 ** 30) throw Error("load fixture storage stop");
      if (final) {
        pass &&=
          requests === slots * duration &&
          !missed &&
          failures / requests < 0.001 &&
          reads.count > 0 &&
          writes.count > 0 &&
          sample.readMs.p95 <= 300 &&
          sample.writeMs.p95 <= 600;
      }
    }
    async function drive(actor, index) {
      for (let tick = 0; tick < duration && !stopped; tick++) {
        const at = started + tick * 1000;
        await delay(Math.max(0, at - performance.now()));
        if (stopped) return;
        const late = performance.now() - at;
        if (late >= 1000) {
          missed++;
          continue;
        }
        lag.record(Math.max(1, Math.round(late * 1000)));
        active++;
        peak = Math.max(active, peak);
        const mutating = (index + tick) % 5 === 0;
        const before = performance.now();
        try {
          await (mutating ? write : read)(actor);
        } catch (e) {
          if (e.code === "ERR_ASSERTION" && !/^(read|write) [1-5]\d\d /.test(e.message)) throw e;
          failures++;
          if (failures <= 5)
            log({ error: e.name, status: e.message.match(/^(?:read|write) (\d{3}) /)?.[1] });
        } finally {
          (mutating ? writes : reads).record(
            Math.max(1, Math.round((performance.now() - before) * 1000)),
          );
          active--;
        }
      }
    }
    const tasks = accounts.slice(0, slots).map(drive);
    const running = Promise.all(tasks);
    let timer;
    try {
      while (true) {
        timer = new AbortController();
        if (
          await Promise.race([
            running.then(() => true),
            delay(60000, false, { signal: timer.signal }),
          ])
        )
          break;
        await report(false);
      }
      await delay(Math.max(0, started + duration * 1000 - performance.now()));
      for (const actor of accounts) await read(actor);
      await report(true);
    } finally {
      stopped = true;
      timer?.abort();
      await Promise.allSettled(tasks);
    }
  }
  log({ phase: "start", workers, seconds, size, total });
  await phase("base", workers, seconds);
  if (tier !== "soak") await phase("burst", total, tier === "smoke" ? 6 : 600);
  assert(pass, "Load gate failed, review per-phase metrics");
  log({ passed: true });
}
