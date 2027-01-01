// node platform/checks/verify-invite-container.mjs <binary-dir> <web-dist> <firefox>
// Optional filters in any order, e.g. traveler browser universal invite second.
// Each selected flow gets a fresh Firefox profile. The two users and the daily
// points ledger belong to one synthetic hotel per product/runtime/site.
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { withContainer } from "./firefox-container.mjs";
import { inviteBusiness } from "./invite-business.mjs";
import { inviteSite, verifyAccountFlow, withCertificate } from "./invite-site.mjs";

const [bin, web, executable, ...filters] = process.argv.slice(2);
assert(
  bin && web && executable,
  "Pass binary directory, Web dist directory and Firefox executable",
);
const bins = resolve(bin);
const dist = resolve(web);
const firefox = resolve(executable);
assert.match(basename(firefox), /^firefox(?:-bin)?(?:\.exe)?$/i);
const axes = {
  product: ["traveler", "studio", "admin"],
  runtime: ["compatibility", "browser"],
  site: ["hotel", "universal"],
  method: ["invite", "manual"],
  start: ["first", "second"],
};
const selected = new Set();
for (const filter of filters) {
  const parts = filter.replace(/^--/, "").split("=");
  const value = parts.at(-1);
  const choices = parts.length === 1 ? Object.values(axes).flat() : axes[parts[0]];
  assert(parts.length <= 2 && Array.isArray(choices) && choices.includes(value), "Invalid filter");
  selected.add(value);
}
const choose = (list) => {
  const chosen = list.filter((x) => selected.has(x));
  return chosen.length ? chosen : list;
};
const opposite = (pool) => (pool === "first" ? "second" : "first");
const count = (s) => [
  s.routes.length,
  s.events.length,
  s.edge.filter((a) => ["connection", "login", "callback", "confirm", "rpc"].includes(a.op)).length,
];

async function drive(s, { api, main, click, pause, switchTo }, method, start) {
  const other = opposite(start);
  const manual = method === "manual";
  const browser = s.architecture === "browser";
  const setting = browser ? "连接设置与邀请" : "站点到酒店的连接与邀请";
  const ready = "已核对本次连接，登录成功后绑定账号。";
  const { claims, ledger } = s.operations;
  const initialClaims = claims.length;
  const initialIdentity = s.identitySteps.length;
  const initialEdge = s.edge.length;
  const initialEvents = s.events.length;
  const evaluate = (script, ...args) => api("ExecuteScript", { script, args });
  const wait = async (locate, description) => {
    const end = Date.now() + 18000;
    do {
      s.ensure();
      const found = await locate();
      if (found) return found;
      await pause(80);
    } while (Date.now() < end);
    throw Error(`Missing ${description}`);
  };
  const lookup = (text, selector = "button", enabled = true) =>
    evaluate(
      `return [...document.querySelectorAll(arguments[1])].find(e =>
        e.getClientRects().length && (!arguments[2] || !e.disabled) &&
        (arguments[0] === "" || e.innerText.trim() === arguments[0])) || false`,
      text,
      selector,
      enabled,
    );
  const find = (text, selector) => wait(() => lookup(text, selector), text || selector);
  const press = async (text, selector) => {
    const element = await find(text, selector);
    await api("ElementClick", { id: Object.values(element)[0] });
  };
  const visible = (text) => evaluate("return document.body.innerText.includes(arguments[0])", text);
  const expectText = (text, label = text) => wait(() => visible(text), label);
  const field = async (selector, text) => {
    const el = await api("FindElement", { using: "css selector", value: selector });
    const id = Object.values(el)[0];
    if (text === "") await api("ElementClear", { id });
    else await api("ElementSendKeys", { id, text });
  };
  const paste = async (text) => {
    await find("", ".connectionPanel textarea:not([readonly])");
    await evaluate(
      `const event = new Event("paste", {bubbles:true, cancelable:true});
       const value = arguments[0];
       Object.defineProperty(event, "clipboardData", {
         value: {getData: type => type === "text/plain" ? value : ""}
       });
       document.querySelector(".connectionPanel textarea:not([readonly])").dispatchEvent(event);`,
      text,
    );
  };
  const accountCommand = async (action) => {
    const offset = s.edge.length;
    await press("确认继续");
    await wait(
      () =>
        s.edge
          .slice(offset)
          .some((e) => e.op === "accounts" && e.command === action && e.status === 200),
      `successful account action ${action}`,
    );
    // Switching can leave the old account's navigation visible until the
    // replacement document has loaded its site information.
    await wait(
      () => s.edge.slice(offset).some((e) => e.op === "info" && e.status === 200),
      `document reload after ${action}`,
    );
    return offset;
  };

  async function writeRoute(proxy, text) {
    const option = await evaluate(
      `return [...document.querySelectorAll('select[name="proxy"] option')]
        .find(e => e.value === arguments[0]) || false`,
      proxy,
    );
    assert(option, "Missing approved proxy option");
    await api("ElementClick", { id: Object.values(option)[0] });
    const headers = 'textarea[name="headers"]';
    if (await evaluate("return !!document.querySelector(arguments[0]).value", headers))
      await field(headers, "");
    if (text) await field(headers, text);
    assert(
      await evaluate(
        `return document.querySelector('select[name="proxy"]').value === arguments[0] &&
          document.querySelector('textarea[name="headers"]').value === arguments[1]`,
        proxy,
        text,
      ),
      "Connection fields did not retain the selected values",
    );
  }

  async function invitation(pool, headers, checkAdmission) {
    await press("生成邀请");
    await press("全选");
    await press("显示邀请文本");
    await find("", ".connectionPanel textarea[readonly]");
    const text = await evaluate(
      "return document.querySelector('.connectionPanel textarea[readonly]').value",
    );
    const expected = {
      type: "ddh.connection",
      v: 1,
      entry: s.origin,
      proxy: s.proxies[pool],
      headers: Object.entries(headers).filter(([key]) => key !== "Cookie"),
      cookies: [["ddh_route", pool]],
    };
    // Check the UI-generated invitation without echoing it to the test log.
    assert(
      isDeepStrictEqual(JSON.parse(Buffer.from(text, "base64")), expected),
      "Generated invitation differs from the selected fields",
    );
    await press("返回连接设置");
    await press("高级连接设置", "summary");
    await writeRoute("", "");
    await press("使用邀请");
    if (checkAdmission) {
      async function refuse(part, message) {
        await paste(Buffer.from(JSON.stringify({ ...expected, ...part })).toString("base64"));
        await expectText(message);
        assert(!(await lookup("确认并连接", "button", false)));
      }
      await refuse({ proxy: s.auth }, "本站未开放此代理地址");
      await refuse(
        { headers: [...expected.headers, ["X-Route-Other", "unused"]] },
        "本站未开放请求头",
      );
      await refuse({ cookies: [["ddh_route_other", "unused"]] }, "本站未开放 Cookie");
      await refuse(
        { headers: [["X-Hotel-Product", s.product === "admin" ? "studio" : "admin"]] },
        "与当前客户端不匹配",
      );
      const alternate = "https://127.0.0.3";
      const suggestion = 'div[aria-live="polite"] a[target="_blank"]';
      if (s.site === "universal") {
        await refuse({ entry: alternate }, "邀请指向另一家已准入酒店");
        assert(
          await evaluate(
            `const link = document.querySelector(arguments[0]);
             return link?.href === arguments[1] && link.rel === "noopener noreferrer"`,
            suggestion,
            `${alternate}/${s.product}/`,
          ),
        );
        await refuse({ entry: "https://127.0.0.4" }, "不在此站点的准入名单内");
      } else {
        await refuse({ entry: alternate }, "酒店入口与本站选定的酒店不符");
      }
      assert(!(await lookup("", suggestion)));
      await paste(text);
      await press("取消邀请");
      await press("使用邀请");
    }
    await paste(text);
    await find("邀请草稿", "h2");
    assert(await lookup("确认并连接", "button", false));
    assert(!(await lookup("确认并连接")));
    await press("我已核对目标和参数，同意用于本次连接", "label");
  }

  async function configure(pool, { check = false, edit = false } = {}) {
    const previous = s.labels.get(pool);
    await press(setting);
    const entry = '.connectionForm input[type="url"]';
    await find("", entry);
    assert(
      await evaluate(
        "const e = document.querySelector(arguments[0]); return e.readOnly && e.value === arguments[1]",
        entry,
        s.origin,
      ),
    );
    await expectText(s.site === "hotel" ? "本站仅连接本酒店。" : "本页仅连接目录中已选的酒店。");
    const before = count(s);
    await press("高级连接设置", "summary");
    // On re-entry remove the optional manual product header. The real channel
    // must still insert the correct product, using this account's proxy and label.
    const headers = {
      ...(!edit && { "X-Hotel-Product": s.product }),
      "X-Route": pool,
      Cookie: `ddh_route=${pool}`,
    };
    await writeRoute(s.proxies[pool], JSON.stringify(headers));
    if (!manual) await invitation(pool, headers, check);
    const submit = manual ? "连接酒店" : "确认并连接";
    await find(submit);
    assert.deepEqual(count(s), before, "Unexpected traffic while editing or previewing");
    if (check) {
      const offset = s.edge.length;
      s.activity.offline = true;
      try {
        await press(submit);
        await expectText("已有账号未更改");
        assert(s.edge.slice(offset).some((e) => e.op === "connection" && e.status >= 400));
        assert(s.labels.get(pool) === previous, "Failed probe replaced an account route");
      } finally {
        s.activity.offline = false;
      }
    }
    const index = s.routes.length;
    const offset = s.edge.length;
    await press(submit);
    await find(ready, "output");
    s.ensure();
    assert(
      s.edge
        .slice(offset)
        .some((e) => e.op === "connection" && e.pool === pool && e.status === 200),
    );
    assert.deepEqual(s.routes.slice(index), [{ pool, status: 204 }]);
    assert(s.labels.has(pool) && s.labels.get(pool) !== previous, "Expected a fresh account route");
  }

  let attempt;
  async function login(pool, allow) {
    attempt = {
      pool,
      start: Date.now(),
      identity: s.identitySteps.length,
      edge: s.edge.length,
      event: s.events.length,
    };
    const startEvent = s.events.length;
    const startEdge = s.edge.length;
    const routes = s.routes.length;
    if (await lookup("我同意酒店用户协议", "button", false)) {
      await press("阅读隐私规则", "summary");
      await press("我同意酒店用户协议");
    }
    await press("内置认证");
    // The new tab can request assets before the opener has received the
    // extension's acknowledgement. Observe both sides before typing credentials.
    await wait(async () => {
      assert(
        !s.edge.slice(startEdge).some((a) => a.op === "cancel"),
        "Login cancelled before the isolated window was ready",
      );
      return (
        (await visible("请在独立认证窗口完成登录。")) &&
        s.events.slice(startEvent).some((e) => e.op === "/auth/v1/users/register")
      );
    }, "identity window ready");
    const isolated = await switchTo("/auth/v1/oidc/authorize");
    assert.notEqual(isolated, main);
    await wait(
      () =>
        evaluate(
          'return !document.querySelector("#submit")?.disabled && !!document.querySelector("#email")',
        ),
      "hotel identity",
    );
    const visitor = allow === "visitor";
    await field("#email", visitor ? "visitor@example.test" : `${pool}@example.test`);
    await field("#password", "synthetic-test-only");
    await click("#submit");
    if (visitor) {
      assert.equal(s.product, "admin");
      await expectText("此账号未获准进入");
      await expectText("酒店管理权限");
      const steps = s.edge.slice(startEdge);
      const denied = steps.findLast((e) => e.op === "callback");
      assert(denied?.isolated && denied.status === 403);
      assert(!steps.some((e) => ["confirmation", "confirm"].includes(e.op)));
      assert(s.events.slice(startEvent).some((e) => e.interactive && e.op === "me"));
      assert.equal(s.codes.size, 0);
      await api("CloseWindow");
      await api("SwitchToWindow", { handle: main });
      await api("Navigate", { url: s.origin + s.prefix });
      await find(setting);
      assert(!(await visible("认证与条款")));
      assert(!(await api("GetCookies")).some((c) => c.name.endsWith("-session")));
      assert(
        !s.events
          .slice(startEvent)
          .some((e) => e.confirmed || ["catalog", "loginPolicy"].includes(e.op)),
      );
      return;
    }
    await wait(
      () => s.edge.slice(startEdge).some((a) => a.op === "confirmation" && a.status === 200),
      "local confirmation page",
    );
    assert.equal(await switchTo("/client/confirmation"), isolated);
    await expectText(`测试旅者-${pool}`);
    const steps = s.edge.slice(startEdge);
    assert.equal(steps.findLast((e) => e.op === "login").command, "internal");
    assert.equal(steps.findLast((e) => e.op === "callback").status, 303);
    assert(s.routes.length >= routes + 5, "Incomplete routed authentication and admission");
    const calls = s.events.slice(startEvent).map((e) => e.op);
    for (const op of [
      "/ready",
      "/auth/v1/oidc/session",
      "/auth/v1/pow",
      "/auth/v1/oidc/authorize",
      "/token",
      "me",
    ])
      assert(calls.includes(op), `Missing login step ${op}`);
    assert(!calls.includes("catalog") && !calls.includes("projects"));
    assert.equal(s.codes.size, 0);
    const groups = s.product === "traveler" ? [s.group, "functions", "localCompute"] : [s.group];
    for (const group of groups) {
      const selector = `input[name="enable.${group}"]`;
      assert(
        await evaluate("return document.querySelector(arguments[0])?.checked === false", selector),
      );
      if (allow) await click(selector);
    }
    const end = s.edge.length;
    // The extension closes its own tab. A successful 303 and a fresh owner
    // document must both be observed even if the click loses its window.
    await click(`button[value="${allow ? "allow" : "cancel"}"]`).catch(() => {});
    await wait(
      () => s.edge.slice(end).some((e) => e.op === "confirm" && e.status === 303),
      "personal confirmation",
    );
    await wait(async () => (await api("GetWindowHandles")).length === 1, "container handoff");
    await wait(
      () => s.edge.slice(end).some((e) => e.op === "info" && e.status === 200),
      "owner document reload",
    );
    await api("SwitchToWindow", { handle: main });
    if (!allow) {
      await find(setting);
      assert(!(await visible(ready)));
      const cancelled = s.events.slice(startEvent);
      assert.equal(cancelled.filter((e) => e.op === "me").length, 1);
      assert.deepEqual(cancelled.filter((e) => e.op === "endCloudLogin").map((e) => e.pool), [pool]);
      assert(
        !cancelled.some(
          (e) => e.confirmed || ["projects", "catalog", "loginPolicy"].includes(e.op),
        ),
      );
    }
    s.ensure();
    attempt = undefined;
    return end;
  }

  function seen(command, pool, offset) {
    const rpc = s.edge.slice(offset).findLast((e) => e.op === "rpc" && e.command === command);
    assert(rpc?.status === 200, `Missing successful ${command}`);
    assert.equal(rpc.pool, pool);
    assert.equal(rpc.worker, browser);
    assert.equal(rpc.route, browser);
    assert.equal(s.events.findLast((e) => e.op === command)?.pool, pool);
  }

  async function admin(pool) {
    const offset = s.edge.length;
    await press("认证与条款", '[role="tab"]');
    await find("酒店认证方式", "h2");
    await wait(
      () =>
        evaluate(`
        const rows = [...document.querySelectorAll("[data-admin-root] .adminSwitch")];
        const active = name => rows.find(e => e.innerText.trim() === name)
          ?.querySelector("input")?.checked;
        return active("内置认证") === true && active("外部认证") === false;
      `),
      "current login settings",
    );
    seen("loginPolicy", pool, offset);
    assert(await lookup("保存认证设置", "button", false));
    assert(!(await lookup("保存认证设置")));
    assert(!(await visible("异机备份与接管")));
    assert(!(await visible("发起异机备份")));
    assert(!s.events.slice(initialEvents).some((e) => e.op === "setLoginPolicy"));
  }

  async function studio(pool) {
    const { jobs, revision, listing, inputSha256 } = s.operations;
    const offset = s.edge.length;
    await expectText(`${s.origin}/project-${pool}`, "this account's project source");
    await wait(
      () =>
        evaluate(`return [...document.querySelectorAll("button.creatorJob")].some(
        e => e.innerText.includes("已构建") && e.innerText.includes("详情"))`),
      "verified candidate",
    );
    await press("", 'button.creatorJob[aria-expanded="false"]');
    await expectText(`任务 ${jobs.get(pool)}`, "this account's job");
    await expectText(`提交 ${revision}`, "source revision");
    await expectText(`包摘要 ${listing.digest}`, "package digest");
    await press("候选能力与开发工具", "summary");
    await press("查询当前能力");
    await expectText(inputSha256, "candidate source digest");
    await wait(
      () =>
        evaluate(`return /登录上架权限.*不可用.*来源许可.*已满足.*候选.*当前不可发布/
        .test(document.body.innerText.replace(/\\s+/g, " "))`),
      "distinct login, source and candidate decisions",
    );
    seen("releaseDetails", pool, offset);
    seen("studioCapabilities", pool, offset);
    assert(!s.events.slice(initialEvents).some((e) => e.op === "publish"));
  }

  async function traveler(pool) {
    const { listing, balance, amount } = s.operations;
    const offset = s.edge.length;
    await press(`回环业务-${pool}`, "button[data-shelf-key] strong");
    await press("", `button[data-dream-open="${listing.id}"]`);
    await find("领取今日积分");
    seen("open", pool, offset);
    const claim = async (first) => {
      const at = s.edge.length;
      const previous = balance(pool);
      const untouched = balance(opposite(pool));
      const count = claims.length;
      await press("领取今日积分");
      await expectText(first ? `今天收到 ${amount} 积分。` : "今天已领取。");
      const current = previous + (first ? amount : 0);
      await expectText(`当前余额 ${current} 积分。`);
      assert.equal(claims.length, count + 1);
      assert.equal(claims.at(-1).pool, pool);
      assert.equal(claims.at(-1).awarded, first);
      assert.equal(balance(pool), current);
      assert.equal(balance(opposite(pool)), untouched);
      seen("callFunction", pool, at);
    };
    if (!ledger.has(pool)) await claim(true);
    await claim(false);
    await press("", 'button[aria-label="关闭梦境"]');
    await wait(async () => !(await lookup("领取今日积分", "button", false)), "dream close");
  }

  async function read(pool, offset) {
    await find("旅者档案");
    assert.equal(s.activity.pool, pool);
    if (s.product !== "admin") assert(!(await lookup("酒店管理", "button", false)));
    if (s.product !== "studio") assert(!(await lookup("梦境管理", "button", false)));
    if (s.product === "traveler") await press("梦境大厅");
    await expectText(`回环业务-${pool}`);
    assert(!(await visible(`回环业务-${opposite(pool)}`)));
    seen(s.product === "studio" ? "projects" : "catalog", pool, offset);
    await { traveler, studio, admin }[s.product](pool);
    s.ensure();
    await press("旅者档案");
  }

  try {
    assert.equal(s.origin, s.auth);
    assert.equal(s.prefix, `/${s.product}/`);
    await api("Navigate", { url: s.origin + s.prefix });
    await press("我已知悉，继续");
    await find(setting);
    await expectText("此站点需要使用 Firefox 和酒店独立认证扩展");
    assert.equal(await visible("选择酒店 · 当前为"), s.site === "universal");

    s.activity.pool = start;
    await configure(start, { check: true });
    if (method === "visitor") return await login(start, "visitor");
    await login(start, false);
    await configure(start);
    await read(start, await login(start, true));

    await press("添加账号");
    await accountCommand("add");
    await find(setting);
    s.activity.pool = other;
    await configure(other, { check: true });
    await read(other, await login(other, true));

    await press("切换至此账号");
    const switched = await accountCommand("switch");
    await read(start, switched);

    await press("修改本账号的酒店连接");
    await accountCommand("reconfigure");
    await find(setting);
    await expectText(`测试旅者-${start}`);
    await expectText("重新认证。");
    await configure(start, { edit: true, check: true });
    await read(start, await login(start, true));

    const logout = s.edge.length;
    await press("退出登录");
    await find(setting);
    assert(s.edge.slice(logout).some((e) => e.op === "logout" && e.status === 200));
    await press("全部退出");
    await accountCommand("clear");
    await find(setting);
    for (const label of ["切换至此账号", "重新登录此账号", "全部退出"])
      assert(!(await lookup(label, "button", false)));
    assert.equal((await api("GetWindowHandles")).length, 1);

    const edge = s.edge.slice(initialEdge);
    const events = s.events.slice(initialEvents);
    for (const op of ["callback", "confirmation", "confirm"]) {
      const steps = edge.filter((e) => e.op === op);
      assert.equal(steps.length, 4);
      assert(steps.every((e) => e.isolated));
    }
    verifyAccountFlow({ ...s, edge, events }, true, start);
    if (s.product === "traveler") {
      const calls = claims.slice(initialClaims);
      assert.deepEqual(
        calls.map((c) => c.pool),
        initialClaims ? [start, other, start, start] : [start, start, other, other, start, start],
      );
      assert.deepEqual(
        calls.filter((c) => c.awarded).map((c) => c.pool),
        initialClaims ? [] : [start, other],
      );
      assert.equal(ledger.size, 2);
      for (const pool of [start, other]) {
        assert.equal(claims.filter((c) => c.pool === pool && c.awarded).length, 1);
        const used = calls.filter((c) => c.pool === pool);
        assert(used.every((c) => c.balance === s.operations.balance(pool)));
      }
    }
  } catch (error) {
    console.error(
      s.product,
      s.architecture,
      s.site,
      method,
      start,
      attempt && { pool: attempt.pool, elapsedMs: Date.now() - attempt.start },
      s.edge
        .slice(attempt?.edge ?? initialEdge)
        .slice(-15)
        .map((a) => `${a.command || a.op}:${a.status}`),
      s.events
        .slice(attempt?.event ?? initialEvents)
        .slice(-10)
        .map((a) => a.op),
      s.identitySteps
        .slice(attempt?.identity ?? initialIdentity)
        .slice(-10)
        .map(({ op, status, complete, written, aborted, fault }) => ({
          op,
          status,
          complete,
          written,
          aborted,
          fault,
        })),
    );
    s.ensure();
    throw error;
  }
}

await withCertificate(async (certificate) => {
  for (const site of choose(axes.site))
    for (const product of choose(axes.product))
      for (const architecture of choose(axes.runtime)) {
        const s = await inviteSite({
          bins,
          dist,
          certificate,
          site,
          product,
          architecture,
          scenario: inviteBusiness,
          shared: true,
        });
        try {
          if (product === "admin") {
            const root = mkdtempSync(join(certificate.root, "firefox-"));
            await withContainer({ root, origin: s.origin, firefox, timeout: 240000 }, (driver) =>
              drive(s, driver, "visitor", choose(axes.start)[0]),
            );
            await s.settled();
            console.log(
              product,
              architecture,
              site,
              "Firefox denied ordinary member without session OK",
            );
          }
          for (const start of choose(axes.start))
            for (const method of choose(axes.method)) {
              const root = mkdtempSync(join(certificate.root, "firefox-"));
              await withContainer({ root, origin: s.origin, firefox, timeout: 240000 }, (driver) =>
                drive(s, driver, method, start),
              );
              await s.settled();
              console.log(
                product,
                architecture,
                site,
                start,
                method,
                "single-origin Firefox container, account routing, business and reconnection OK",
              );
            }
        } finally {
          await s.close();
        }
      }
});
