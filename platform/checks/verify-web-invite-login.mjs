// Run with node platform/checks/verify-web-invite-login.mjs <binary-dir> <web-dist-dir>.
// Optional additional arguments select the product(s), runtime(s), or site(s).
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { inviteBusiness } from "./invite-business.mjs";
import { inviteSite, verifyAccountFlow, withCertificate } from "./invite-site.mjs";

const web = createRequire(new URL("../../apps/web/package.json", import.meta.url));
const { chromium } = web("playwright");
const [binaryDirectory, webDirectory, ...filters] = process.argv.slice(2);
assert(binaryDirectory && webDirectory, "Pass binary and built Web directories");
const bins = resolve(binaryDirectory);
const dist = resolve(webDirectory);
const products = ["traveler", "studio", "admin"];
const architectures = ["compatibility", "browser"];
const sites = ["universal", "hotel"];
const choose = (items) => {
  const chosen = items.filter((x) => filters.includes(x));
  return chosen.length ? chosen : items;
};
assert(filters.every((x) => [...products, ...architectures, ...sites].includes(x)));
const button = (page, name) => page.getByRole("button", { name, exact: true });
const connectLabel = (s) =>
  s.architecture === "browser" ? "连接设置与邀请" : "站点到酒店的连接与邀请";
const clicked = async (page, name) => button(page, name).click();
function count(s) {
  return [
    s.events.length,
    s.routes.length,
    s.edge.filter((a) => ["connection", "login", "callback", "confirm", "rpc"].includes(a.op))
      .length,
  ];
}

async function paste(page, text) {
  const field = page.getByLabel("粘贴 Base64 邀请");
  await field.evaluate((input, text) => {
    const clip = new DataTransfer();
    clip.setData("text/plain", text);
    input.dispatchEvent(
      new ClipboardEvent("paste", { clipboardData: clip, bubbles: true, cancelable: true }),
    );
  }, text);
}
async function configure(page, s, pool, negative, editing = false, manual = false) {
  if (!editing) await clicked(page, connectLabel(s));
  const target = page.getByLabel("酒店服务入口");
  assert.equal(await target.inputValue(), s.origin);
  assert(!(await target.isEditable()));
  const before = count(s);
  await page.getByText("高级连接设置").click();
  await page.getByLabel("代理地址", { exact: true }).selectOption(s.proxies[pool]);
  const headers = { "X-Hotel-Product": s.product, "X-Route": pool, Cookie: `ddh_route=${pool}` };
  await page.getByLabel("自定义请求头与 Cookie（JSON）").fill(JSON.stringify(headers));
  if (manual) {
    assert.deepEqual(count(s), before, "Manual edits must not initiate a connection");
  } else {
    await clicked(page, "生成邀请");
    await clicked(page, "全选");
    await clicked(page, "显示邀请文本");
    const text = await page.getByLabel("Base64 邀请文本").inputValue();
    const data = JSON.parse(Buffer.from(text, "base64"));
    assert.deepEqual(data, {
      type: "ddh.connection",
      v: 1,
      entry: s.origin,
      proxy: s.proxies[pool],
      headers: [
        ["X-Hotel-Product", s.product],
        ["X-Route", pool],
      ],
      cookies: [["ddh_route", pool]],
    });
    await clicked(page, "返回连接设置");
    await page.getByText("高级连接设置").click();
    await page.getByLabel("代理地址", { exact: true }).selectOption("");
    await page.getByLabel("自定义请求头与 Cookie（JSON）").fill("");
    await clicked(page, "使用邀请");
    const connections = [];
    const observe = (request) => connections.push(request.resourceType());
    page.context().on("request", observe);
    if (negative) {
      async function refuse(part, reason) {
        await paste(page, Buffer.from(JSON.stringify({ ...data, ...part })).toString("base64"));
        await page.getByText(reason).waitFor();
        assert.equal(await button(page, "确认并连接").count(), 0);
      }
      await refuse({ proxy: s.auth }, /本站未开放此代理地址/);
      await refuse({ headers: [...data.headers, ["X-Route-Other", "unused"]] }, /本站未开放请求头/);
      await refuse({ cookies: [["ddh_route_other", "unused"]] }, /本站未开放 Cookie/);
      await refuse(
        { headers: [["X-Hotel-Product", s.product === "admin" ? "studio" : "admin"]] },
        /与当前客户端不匹配/,
      );
      const other = "https://127.0.0.3";
      if (s.site === "universal") {
        await refuse({ entry: other }, /邀请指向另一家已准入酒店/);
        const link = page.getByRole("link", { name: /在新窗口打开/ });
        assert.equal(await link.getAttribute("href"), `${other}/${s.product}/`);
        assert.equal(await link.getAttribute("rel"), "noopener noreferrer");
        await refuse({ entry: "https://127.0.0.4" }, /不在此站点的准入名单内/);
        assert.equal(await link.count(), 0);
      } else {
        await refuse({ entry: other }, /酒店入口与本站选定的酒店不符/);
        assert.equal(await page.getByRole("link", { name: /在新窗口打开/ }).count(), 0);
      }
      await paste(page, text);
      await clicked(page, "取消邀请");
      await clicked(page, "使用邀请");
    }
    await paste(page, text);
    await page.getByText("邀请草稿").waitFor();
    assert(await button(page, "确认并连接").isDisabled());
    await page.getByText("我已核对目标和参数，同意用于本次连接").click();
    assert.deepEqual(count(s), before, "Unexpected traffic during invitation preview");
    page.context().removeListener("request", observe);
    assert.deepEqual(connections, [], "The paste and preview must be offline");
  }
  const connect = async () => {
    const response = page.waitForResponse(
      (r) => r.url() === `${s.origin + s.prefix}client/connection`,
    );
    await clicked(page, manual ? "连接酒店" : "确认并连接");
    const r = await response;
    assert.deepEqual(r.request().postDataJSON(), {
      entry: s.origin,
      proxy: s.proxies[pool],
      headers,
    });
    s.ensure();
    return r;
  };
  if (negative) {
    s.activity.offline = true;
    const rejected = await connect();
    assert.equal(rejected.ok(), false);
    assert.equal(await rejected.headerValue("set-cookie"), null);
    await page.getByText(/已有账号未更改/).waitFor();
    s.activity.offline = false;
  }
  const routes = s.routes.length;
  const r = await connect();
  assert.equal(r.status(), 200);
  const answer = await r.json();
  assert.equal(answer.instance, s.instance);
  assert.equal(answer.product, s.product);
  assert(!("headers" in answer || "proxy" in answer));
  assert.equal(s.routes.length, routes + 1);
  await page.getByText("已核对本次连接，登录成功后绑定账号。").waitFor();
  assert(s.labels.get(pool) === answer.route);
}
async function login(page, s, pool, allow) {
  const start = s.events.length;
  const first = s.routes.length;
  if (await button(page, "我同意酒店用户协议").isVisible()) {
    await page.getByText("阅读隐私规则", { exact: true }).click();
    await clicked(page, "我同意酒店用户协议");
  }
  const popup = page.context().waitForEvent("page");
  await clicked(page, "内置认证");
  const identity = await popup;
  await identity.waitForURL(
    (url) => url.origin === s.auth && url.pathname === "/auth/v1/oidc/authorize",
  );
  const visitor = allow === "visitor";
  await identity.locator("#email").fill(visitor ? "visitor@example.test" : `${pool}@example.test`);
  await identity.locator("#password").fill("synthetic-test-only");
  await identity.locator("#submit").click();
  if (visitor) {
    await identity.getByRole("heading", { name: "此账号未获准进入" }).waitFor();
    await identity.getByText(/酒店管理权限/).waitFor();
    assert.equal(s.edge.findLast((e) => e.op === "callback").status, 403);
    assert(!s.edge.some((e) => e.op === "confirmation" || e.op === "confirm"));
    assert(!s.events.some((e) => e.confirmed || ["catalog", "loginPolicy"].includes(e.op)));
    assert(s.events.some((e) => e.interactive && e.op === "me"));
    assert(!(await page.context().cookies(s.origin)).some((c) => c.name.endsWith("-session")));
    await identity.close();
    await page.reload();
    await button(page, connectLabel(s)).waitFor();
    assert.equal(await page.getByRole("tab", { name: "认证与条款" }).count(), 0);
    return;
  }
  await identity.waitForURL(`${s.origin + s.prefix}client/confirmation`);
  await identity.getByText(`测试旅者-${pool}`, { exact: true }).waitFor();
  const enable = identity.locator(`input[name="enable.${s.group}"]`);
  assert(!(await enable.isChecked()));
  assert(
    s.routes.length >= first + 5,
    "Routed policy lookup, grant, callback policy, exchange and admission",
  );
  assert.equal(s.edge.findLast((a) => a.op === "login").command, "internal");
  assert.equal(s.edge.findLast((a) => a.op === "callback").status, 303);
  assert.equal(s.edge.findLast((a) => a.op === "confirmation").status, 200);
  const calls = s.events.slice(start).map((event) => event.op);
  for (const op of [
    "/ready",
    "/auth/v1/oidc/session",
    "/auth/v1/pow",
    "/auth/v1/oidc/authorize",
    "/token",
    "me",
  ])
    assert(calls.includes(op), `Missing ${op}`);
  assert(!calls.includes("catalog") && !calls.includes("projects"));
  assert.equal(s.codes.size, 0);
  const activation = identity.waitForResponse(
    (r) => r.url() === `${s.origin + s.prefix}client/confirm`,
  );
  if (allow) {
    await enable.check();
    if (s.product === "traveler")
      for (const group of ["functions", "localCompute"]) {
        const item = identity.locator(`input[name="enable.${group}"]`);
        assert(!(await item.isChecked()));
        await item.check();
      }
  }
  await clicked(identity, allow ? "确认并进入" : "取消登录");
  const confirmed = await activation;
  assert.equal(confirmed.status(), 303);
  const confirmation = s.edge.findLast((a) => a.op === "confirm");
  assert.equal(confirmation.origin, "null");
  assert.equal(confirmation.mode, "navigate");
  assert.equal(confirmation.gesture, "?1");
  assert.equal(!!(await confirmed.headerValue("set-cookie"))?.includes("-session="), allow);
  await identity.close();
  if (!allow) {
    await page.getByText(/已取消本次确认。请重新填写连接参数或粘贴邀请/).waitFor();
    await page.getByLabel("酒店服务入口").waitFor();
    assert.equal(await button(page, connectLabel(s)).count(), 0);
    assert.equal(s.events.slice(start).filter((a) => a.op === "me").length, 1);
    assert.deepEqual(
      s.events.slice(start).filter((a) => a.op === "endCloudLogin").map((a) => a.pool),
      [pool],
    );
    assert(!s.events.slice(start).some((a) => ["catalog", "projects"].includes(a.op)));
  }
}
async function checkBusiness(page, s, pool, inspect = true) {
  await button(page, "旅者档案").waitFor();
  if (s.product !== "admin") assert.equal(await button(page, "酒店管理").count(), 0);
  if (s.product !== "studio") assert.equal(await button(page, "梦境管理").count(), 0);
  if (s.product === "traveler") await clicked(page, "梦境大厅");
  await page.getByText(`回环业务-${pool}`, { exact: true }).first().waitFor();
  const op = s.product === "studio" ? "projects" : "catalog";
  const latest = s.events.findLast((e) => e.op === op);
  assert.equal(latest.pool, pool);
  const rpc = s.edge.findLast((e) => e.op === "rpc" && e.command === op && e.status === 200);
  assert.equal(rpc.pool, pool);
  assert.equal(rpc.worker, s.architecture === "browser");
  assert.equal(rpc.route, s.architecture === "browser");
  if (inspect) await operations(page, s, pool);
  s.ensure();
}
async function operations(page, s, pool) {
  const { jobs, revision, inputSha256, listing, claims, balance, ledger, amount } = s.operations;
  const cursor = s.edge.length;
  const seen = (command) => {
    const event = s.edge.slice(cursor).findLast((e) => e.op === "rpc" && e.command === command);
    assert(event && event.status === 200, `Missing successful ${command}`);
    assert.equal(event.pool, pool);
    assert.equal(event.worker, s.architecture === "browser");
    assert.equal(event.route, s.architecture === "browser");
  };
  if (s.product === "admin") {
    await page.getByRole("tab", { name: "认证与条款" }).click();
    await page.getByRole("heading", { name: "酒店认证方式" }).waitFor();
    const internal = page.getByRole("switch", { name: "内置认证" });
    await internal.waitFor();
    assert(await internal.isChecked());
    assert(!(await page.getByRole("switch", { name: "外部认证" }).isChecked()));
    assert(await button(page, "保存认证设置").isDisabled());
    assert.equal(await page.getByText(/异机备份与接管|发起异机备份/).count(), 0);
    seen("loginPolicy");
  } else if (s.product === "studio") {
    await page.getByText(`${s.origin}/project-${pool}`, { exact: true }).first().waitFor();
    await page.getByRole("button", { name: /已构建.*详情/ }).click();
    await page.getByText(`任务 ${jobs.get(pool)}`, { exact: true }).waitFor();
    await page.getByText(`提交 ${revision}`, { exact: true }).waitFor();
    await page.getByText(`包摘要 ${listing.digest}`, { exact: true }).waitFor();
    await page.getByText("候选能力与开发工具").click();
    await clicked(page, "查询当前能力");
    await page.getByText(new RegExp(inputSha256)).waitFor();
    await page.getByText(/登录上架权限.*不可用.*来源许可.*已满足.*候选.*当前不可发布/).waitFor();
    seen("releaseDetails");
    seen("studioCapabilities");
    assert(!s.events.some((e) => e.op === "publish"));
  } else {
    await page.getByText(`回环业务-${pool}`, { exact: true }).first().click();
    await page.locator("[data-dream-open]").click();
    await button(page, "领取今日积分").waitFor();
    seen("open");
    const claim = async (first) => {
      const count = claims.length;
      const before = balance(pool);
      await clicked(page, "领取今日积分");
      await page
        .getByText(first ? `今天收到 ${amount} 积分。` : "今天已领取。", { exact: false })
        .waitFor();
      const current = before + (first ? amount : 0);
      await page.getByText(`当前余额 ${current} 积分。`, { exact: false }).waitFor();
      assert.equal(claims.length, count + 1);
      assert.equal(claims.at(-1).pool, pool);
      assert.equal(claims.at(-1).awarded, first);
      assert.equal(balance(pool), current);
      seen("callFunction");
    };
    if (!ledger.has(pool)) await claim(true);
    await claim(false);
    await clicked(page, "关闭梦境");
  }
}
async function run(browser, s, method, start = "first") {
  const other = start === "first" ? "second" : "first";
  const alreadyClaimed = s.operations.claims.length > 0;
  const manual = method === "manual";
  const startClaims = s.operations.claims.length;
  const startEdge = s.edge.length;
  const startEvents = s.events.length;
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    reducedMotion: "reduce",
    viewport: { width: 1440, height: 980 },
  });
  context.setDefaultTimeout(11500);
  const errors = [];
  const workers = [];
  context.on("page", (p) => {
    p.on("pageerror", (e) => errors.push(e.name));
    p.on("worker", (w) => workers.push(new URL(w.url()).pathname));
  });
  await context.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if ([s.origin, s.auth].includes(url.origin)) return route.continue();
    errors.push("unexpected origin");
    return route.abort();
  });
  const page = await context.newPage();
  try {
    await page.goto(s.origin + s.prefix);
    const info = page.waitForResponse((r) => r.url() === `${s.origin + s.prefix}client/info`);
    await clicked(page, "我已知悉，继续");
    const site = await (await info).json();
    assert.equal(site.product, s.product);
    assert.equal(site.architecture, s.architecture);
    assert.equal(site.site, s.site);
    assert.equal(site.authenticated, false);
    assert.equal(site.hotels.length, s.site === "hotel" ? 1 : 2);
    assert.equal(site.webIsolation, "separate-origin");
    await button(page, connectLabel(s)).waitFor();
    s.activity.pool = start;
    await configure(page, s, start, true, false, manual);
    if (method === "visitor") {
      await login(page, s, start, "visitor");
      s.ensure();
      assert.deepEqual(errors, []);
      return;
    }
    const cancelledRoute = s.labels.get(start);
    await login(page, s, start, false);
    // Cancelling in the detached confirmation form retires the route. Check
    // the original tab before editing, reloading or attempting another login.
    await page.getByText("已核对本次连接，登录成功后绑定账号。").waitFor({ state: "hidden" });
    await configure(page, s, start, false, true, manual);
    assert(s.labels.get(start) !== cancelledRoute, "Re-probe must issue a fresh route");
    await login(page, s, start, true);
    await checkBusiness(page, s, start);
    await clicked(page, "旅者档案");
    await clicked(page, "添加账号");
    await clicked(page, "确认继续");
    await button(page, connectLabel(s)).waitFor();
    s.activity.pool = other;
    await configure(page, s, other, true, false, manual);
    await login(page, s, other, true);
    await checkBusiness(page, s, other);
    const next = s.events.length;
    const sibling = await context.newPage();
    await sibling.goto(s.origin + s.prefix);
    await checkBusiness(sibling, s, other, false);
    const command = s.product === "studio" ? "projects" : "catalog";
    assert(s.events.slice(next).some((e) => e.op === command && e.pool === other));
    await clicked(page, "旅者档案");
    await clicked(page, "切换至此账号");
    // Keep the parked account's tab alive. It must follow the switch on
    // its own and obtain a new listing through the new account's channel.
    const switchAt = s.events.length;
    await clicked(page, "确认继续");
    // A local browser worker can invalidate its old session in the
    // current document. Navigation is not required to follow the switch.
    const old = sibling.getByText(`回环业务-${other}`, { exact: true });
    await old.first().waitFor({ state: "hidden" });
    await checkBusiness(sibling, s, start, false);
    assert.equal(await old.count(), 0);
    assert(s.events.slice(switchAt).some((e) => e.op === command && e.pool === start));
    await sibling.close();
    await checkBusiness(page, s, start);
    await clicked(page, "旅者档案");
    const original = s.labels.get(start);
    await clicked(page, "修改本账号的酒店连接");
    await clicked(page, "确认继续");
    await button(page, connectLabel(s)).waitFor();
    await page.getByText(new RegExp(`请用 .*测试旅者-${start}`)).waitFor();
    await configure(page, s, start, true, false, manual);
    assert(s.labels.get(start) !== original, "Reconnection must acquire a fresh route");
    await login(page, s, start, true);
    await checkBusiness(page, s, start);
    await clicked(page, "旅者档案");
    await clicked(page, "退出登录");
    await button(page, connectLabel(s)).waitFor();
    await clicked(page, "全部退出");
    // Both the parked-account document and the fresh login show the connect
    // button. Wait for the new document before checking that the list cleared.
    await Promise.all([page.waitForEvent("domcontentloaded"), clicked(page, "确认继续")]);
    await button(page, connectLabel(s)).waitFor();
    assert.equal(await button(page, "切换至此账号").count(), 0);
    assert.equal(await button(page, "重新登录此账号").count(), 0);
    assert(s.edge.slice(startEdge).some((e) => e.command === "clear" && e.status === 200));
    if (s.product === "traveler") {
      const calls = s.operations.claims.slice(startClaims);
      assert.deepEqual(
        calls.map((c) => c.pool),
        alreadyClaimed ? [start, other, start, start] : [start, start, other, other, start, start],
      );
      assert.deepEqual(
        calls.filter((c) => c.awarded).map((c) => c.pool),
        alreadyClaimed ? [] : [start, other],
      );
      assert.deepEqual(
        calls.map((c) => c.balance),
        calls.map((c) => s.operations.balance(c.pool)),
      );
      assert(workers.includes(`${s.prefix}device/program.worker.js`));
    }
    verifyAccountFlow(
      { ...s, edge: s.edge.slice(startEdge), events: s.events.slice(startEvents) },
      true,
      start,
    );
    assert.equal(
      workers.includes(`${s.prefix}index.html-runtime/browser-worker.js`),
      s.architecture === "browser",
    );
    assert.deepEqual(errors, []);
  } catch (error) {
    console.error(
      s.product,
      s.architecture,
      s.site,
      method,
      errors,
      workers,
      s.edge.slice(-18).map((a) => `${a.command || a.op}:${a.status}`),
      s.events.slice(-12).map((a) => a.op),
      s.routes.length,
    );
    s.ensure();
    throw error;
  } finally {
    await context.close();
  }
}
await withCertificate(async (certificate) => {
  const browser = await chromium.launch({
    headless: true,
    timeout: 60000,
    args: [
      "--proxy-server=http://127.0.0.1:1",
      "--proxy-bypass-list=127.0.0.1;127.0.0.2",
      "--host-resolver-rules=MAP * ~NOTFOUND,EXCLUDE 127.0.0.1,EXCLUDE 127.0.0.2",
      "--disable-background-networking",
    ],
  });
  try {
    for (const site of choose(sites))
      for (const product of choose(products))
        for (const architecture of choose(architectures)) {
          const s = await inviteSite({
            bins,
            dist,
            certificate,
            site,
            product,
            architecture,
            scenario: inviteBusiness,
          });
          try {
            if (product === "admin") {
              await run(browser, s, "visitor");
              await s.settled();
              console.log(
                product,
                architecture,
                site,
                "ordinary account declined by synthetic hotel, no session OK",
              );
            }
            // Reuse the same accounts, dream and ledger across all four contexts.
            for (const start of ["first", "second"]) {
              for (const method of ["invite", "manual"]) {
                await run(browser, s, method, start);
                await s.settled();
                console.log(
                  product,
                  architecture,
                  site,
                  start,
                  method,
                  "business and reconnection OK",
                );
              }
            }
            console.log(
              product,
              architecture,
              site,
              {
                traveler: "points opened, separate balances and single daily credit",
                studio: "candidate inspection, source and separate publishing rights",
                admin: "read-only authentication settings",
              }[product],
              "OK",
            );
          } finally {
            await s.close();
          }
        }
  } finally {
    await browser.close();
  }
});
