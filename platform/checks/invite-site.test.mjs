// Run with node --test platform/checks/invite-site.test.mjs.
import assert from "node:assert/strict";
import test from "node:test";
import { channelAudit } from "./invite-site.mjs";

test("a public cache miss can finish after either routed response", () => {
  const audit = channelAudit();
  const info = audit.begin();
  const login = audit.begin("first");
  audit.observe("/ready", "first");
  login();
  const call = audit.begin("first");
  audit.observe("/ready", "first");
  assert.equal(audit.observe("/v2", "first"), "first");
  call();
  info();
});

test("a cached public request takes no route and calls can finish out of order", () => {
  const audit = channelAudit();
  const info = audit.begin();
  const a = audit.begin("first");
  const b = audit.begin("second");
  audit.observe("/v2", "second");
  audit.observe("/v2", "first");
  a();
  info();
  b();
});

test("a completed channel cannot cover a second business call on its peer", () => {
  const audit = channelAudit();
  const info = audit.begin();
  const login = audit.begin("first");
  const call = audit.begin("first");
  audit.observe("/ready", "first");
  login();
  audit.observe("/v2", "first");
  audit.observe("/v2", "first");
  call();
  assert.throws(info, /do not match/);
});

test("a later channel cannot cover a call made before it opened", () => {
  const audit = channelAudit();
  const info = audit.begin();
  const first = audit.begin("first");
  audit.observe("/ready", "first");
  audit.observe("/v2", "first");
  const next = audit.begin("first");
  first();
  next();
  assert.throws(info, /do not match/);
});

test("neither public info nor another account can cover a private request", () => {
  const audit = channelAudit();
  const info = audit.begin();
  const other = audit.begin("second");
  assert.throws(() => audit.observe("/private/grant", "first"), /No routed request/);
  info();
  assert.throws(other, /do not match/);
});

function phaseAudit() {
  const audit = channelAudit({ policy: true });
  const pool = "first";
  const events = [];
  const enter = (op, status = 200) => audit.phase({ pool, op, status }, events);
  function request(op, owner = pool) {
    const close = audit.begin(owner);
    audit.observe(op, pool);
    close();
  }
  return { audit, pool, events, enter, request };
}

test("a duplicated login check cannot make up for a missed callback check", () => {
  const { audit, enter, request } = phaseAudit();
  const publicInfo = audit.begin();
  const login = enter("login");
  request("/ready");
  request("/ready");
  login();
  const callback = enter("callback");
  request("/token");
  callback();
  assert.throws(publicInfo, /do not match/);
});

test("an accepted confirmation probes again but a cancellation does not", () => {
  const { audit, pool, events, enter, request } = phaseAudit();
  enter("confirm")();
  const confirmed = enter("confirm");
  request("/ready");
  request("/v2");
  events.push({ op: "me", pool, confirmed: true });
  confirmed();
  audit.settled();
  const cancelled = enter("confirm");
  request("/ready");
  assert.throws(cancelled, /do not match/);
});

test("a parallel business call can straddle either or both edges of each policy phase", () => {
  for (const op of ["connection", "login", "callback", "confirm"]) {
    for (const startEarly of [true, false]) {
      for (const endLate of [true, false]) {
        const { audit, pool, events, enter, request } = phaseAudit();
        const info = audit.begin();
        let business = startEarly ? audit.begin(pool) : undefined;
        const finish = enter(op);
        business ??= audit.begin(pool);
        audit.observe("/v2", pool);
        if (!endLate) business();
        request("/ready");
        if (op === "confirm") events.push({ pool, confirmed: true });
        finish();
        if (endLate) business();
        info();
        audit.settled();
      }
    }
  }
});

test("a probe must arrive and finish inside its phase, even across a delayed body", () => {
  for (const scenario of ["early", "late", "pending"]) {
    const { audit, pool, enter } = phaseAudit();
    const at = audit.atArrival(pool);
    let close = scenario === "early" ? audit.begin(pool) : undefined;
    const login = enter("login");
    close ??= scenario === "pending" ? audit.begin(pool, at) : audit.begin(pool);
    audit.observe("/ready", pool);
    if (scenario === "late") {
      login();
      assert.throws(close, /do not match/);
    } else {
      close();
      assert.throws(login, /do not match/);
    }
  }
});

test("a public refresh cannot supply the only proof when the channel serves a private call", () => {
  const { audit, pool, enter } = phaseAudit();
  const login = enter("login");
  const info = audit.begin();
  const business = audit.begin(pool);
  audit.observe("/ready", pool);
  audit.observe("/v2", pool);
  info();
  business();
  assert.throws(login, /do not match/);
});

test("overlapping foreground phases are ambiguous even with an extra check later", () => {
  const { audit, enter, request } = phaseAudit();
  const login = enter("login");
  assert.throws(() => enter("callback"), /Ambiguous foreground/);
  assert.throws(() => audit.settled(), /Unfinished/);
  request("/ready");
  login();
  audit.settled();
});

test("an overlapping refresh can use an earlier observation while the probe uses a later one", () => {
  const { audit, pool, enter } = phaseAudit();
  const login = enter("login");
  const info = audit.begin();
  const probe = audit.begin(pool);
  audit.observe("/ready", pool);
  info();
  audit.observe("/ready", pool);
  probe();
  login();
  audit.settled();
});
