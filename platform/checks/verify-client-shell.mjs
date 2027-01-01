// Built product UI only. An offline context serves local assets and synthetic
// compatibility-Web replies, without contacting a hotel or the system clipboard.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const web = createRequire(new URL("../../apps/web/package.json", import.meta.url));
const playwright = web("playwright");
const dist = fileURLToPath(new URL("../../apps/web/v2/dist/", import.meta.url));
const scene = process.argv.includes("--scene");
const engines = process.argv.slice(2).filter((value) => value !== "--scene");
if (!engines.length) engines.push("chromium");
const labels = { traveler: "白日梦酒店", studio: "造梦空间", admin: "白日梦酒店后台" };
const origin = "https://ui.example";
const id = "00000000-0000-4000-9000-000000000001";
const instance = "00000000-0000-4000-8000-000000000001";

async function check(browser, product, shape) {
  const phone = shape === "phone";
  const tablet = shape === "tablet";
  const viewport = scene
    ? { width: 808, height: 550 }
    : phone
      ? { width: 390, height: 840 }
      : tablet
        ? { width: 600, height: 900 }
        : { width: 1100, height: 800 };
  const context = await browser.newContext({
    // Firefox rejects even a route.fulfill navigation in offline mode. All
    // requests still terminate in the handler below, including foreign URLs.
    viewport,
    screen: viewport,
    offline: browser.browserType().name() !== "firefox",
    serviceWorkers: "block",
    colorScheme: "light",
    reducedMotion: "reduce",
    locale: "zh-CN",
    ...(phone || tablet
      ? { hasTouch: true, userAgent: "Mozilla/5.0 (Linux; Android 14) Mobile" }
      : {}),
  });
  try {
    const app = join(dist, product);
    const errors = [];
    const writes = [];
    const page = await context.newPage();

    page.on("pageerror", (error) => errors.push(error.message));
    const me = {
      id,
      product,
      name: "合成测试旅者",
      instance,
      context: "ui-fixture",
      setupOnly: product === "admin",
      revision: 4,
      version: "0.3.4",
      channel: "stable",
      favorites: [id],
    };
    const dream = {
      id,
      title: "山林旅行日记",
      category: "户外工具",
      summary: "收藏本次旅行。",
      slug: "trip",
      uses: 1,
      rating: 4,
      online: 1,
      published: "2026-01-01",
      version: "1",
      manifest: {},
      recommended: true,
      digest: "demo",
      detailsAvailable: true,
    };
    const data = new Map(
      Object.entries({
        me,
        catalog: [dream],
        friends: [],
        published: [],
        adminCatalog: [],
        projects: [{ ...dream, source: "https://example.test/fixture" }],
        reviews: [],
        listingDetails: { reviewTools: true },
        editListing: {},
        legalEditor: {
          base: 1,
          draft: null,
          current: null,
          editor: {
            fields: [
              ["name", "服务名称"],
              ["operator", "运营主体"],
              ["support", "支持联络"],
              ["privacy", "隐私联络"],
              ["region", "适用地域"],
              ["service", "功能与平台"],
            ],
            process: [
              ["code", "用途编号"],
              ["purpose", "处理目的"],
              ["fields", "字段与来源"],
            ],
            template: { terms: "# 协议", privacy: "# 隐私" },
          },
          context: { flows: "酒店账号与存储", flowsDigest: "fixture" },
          preview: { missing: ["支持联络"] },
        },
        recoverableDreams: [],
        reviewQueue: [],
        pushDevice: {},
        listProjects: [],
      }),
    );
    await context.route("**/*", async (route) => {
      const req = route.request();
      const url = new URL(req.url());
      if (url.origin !== origin) {
        errors.push("Unexpected external resource");
        return route.abort();
      }
      if (url.pathname.startsWith("/client/")) {
        if (url.pathname === "/client/info")
          return route.fulfill({
            json: {
              product,
              architecture: "compatibility",
              site: "hotel",
              publicPath: "/",
              publicOrigin: origin,
              approvalOrigin: "https://approval.example",
              webIsolation: "separate-origin",
              connection: { entry: origin, proxies: [], headers: [], cookies: [] },
              instance,
              modes: [],
              webCapabilities: [],
              authenticated: !scene,
              hasAccounts: false,
              channel: "stable",
            },
          });
        const body = req.postData() ? req.postDataJSON() : {};
        if (
          ["review", "legalPublish", "legalSave", "legalDraft", "saveListing"].includes(
            body?.command,
          )
        )
          writes.push(body.command);
        if (url.pathname === "/client/rpc" && data.has(body?.command))
          return route.fulfill({ json: data.get(body.command) });
        return route.fulfill({ status: 400, json: { error: "OFFLINE" } });
      }
      const file = resolve(app, url.pathname === "/" ? "index.html" : `.${url.pathname}`);
      assert(file.startsWith(app + sep));
      return route.fulfill({ path: file });
    });
    await page.addInitScript(() => {
      Object.defineProperty(navigator, "clipboard", {
        value: {
          writeText: async (text) => {
            window.copied = text;
          },
        },
      });
    });
    await page.goto(`${origin}/`);
    const tone = async (colorScheme) => {
      await page.emulateMedia({ colorScheme, reducedMotion: "reduce" });
      const name = colorScheme === "dark" ? "night" : "day";
      await page.locator(`[data-ddh][data-tone="${name}"]`).waitFor();
    };
    const byName = (name) => page.getByRole("button", { name, exact: true });
    await byName("我已知悉，继续").waitFor();
    assert((await page.title()).startsWith(labels[product]));
    const fallback = () =>
      page
        .locator(".arrival .backdrop")
        .evaluate((el) => getComputedStyle(el, "::before").backgroundImage);
    await tone("dark");
    assert.match(await fallback(), /night-.*\.svg/);
    await tone("light");
    assert.match(await fallback(), /day-.*\.svg/);
    const fonts = await page.evaluate(async () => {
      const names = ["DDH Sans", "DDH Serif", "DDH Mono"];
      return Promise.all(
        names.map(async (name) => {
          const faces = await document.fonts.load(
            `400 16px "${name}"`,
            name === "DDH Mono" ? "0123" : "白日梦酒店",
          );
          return faces.length > 0 && faces.every((face) => face.status === "loaded");
        }),
      );
    });
    assert.deepEqual(fonts, [true, true, true]);
    assert(
      await page
        .locator(".arrival canvas")
        .evaluate((canvas) => getComputedStyle(canvas).visibility === "hidden"),
    );
    await byName("我已知悉，继续").click();
    if (scene) {
      // Compare only the scene area to the left of the form. Never persist
      // browser images or include login controls in the samples.
      const canvas = page.locator(".arrival .backdrop canvas");
      const sample = () => page.screenshot({ clip: { x: 0, y: 25, width: 290, height: 480 } });
      for (const colorScheme of ["light", "dark"]) {
        await page.emulateMedia({ colorScheme, reducedMotion: "no-preference" });
        await canvas.waitFor({ state: "visible", timeout: 90000 });
        assert(
          await canvas.evaluate((el) => el.width > 0 && el.height > 0 && !!el.getContext("webgl2")),
        );
        const first = await sample();
        await page.waitForTimeout(750);
        assert(!(await sample()).equals(first), "no motion in WebGL2 scene");
      }
      await tone("light");
      await canvas.waitFor({ state: "hidden" });
      assert.match(await fallback(), /day-.*\.svg/);
      assert.deepEqual(errors, []);
      return;
    }
    await page.locator(".rail").waitFor();

    async function axis() {
      const group = await page.locator(".rail button > :is(img,svg)").evaluateAll((items) =>
        items.map((item) => {
          const { x, width, height } = item.getBoundingClientRect();
          return [x + width / 2, width, height];
        }),
      );
      assert(group.length >= 3, "missing logo or navigation icons");
      for (const [center, width, height] of group) {
        assert(Math.abs(center - group[0][0]) <= 1, "misaligned navigation icons");
        assert(width > 0 && height > 0);
      }
      return group;
    }
    assert.equal(await page.locator("[data-ddh]").getAttribute("data-layout"), shape);
    if (!phone) {
      const mark = page.locator(".rail .mark");
      if (tablet) await page.setViewportSize({ width: 960, height: 600 });
      if (tablet) await page.locator('.shell[data-compact="false"]').waitFor();
      const expanded = await axis();
      await mark.click();
      assert.equal(await mark.getAttribute("aria-expanded"), "false");
      assert.deepEqual(await axis(), expanded);
      await page.setViewportSize({ width: 640, height: 700 });
      await page.locator('.shell[data-compact="true"]').waitFor();
      assert.deepEqual(await axis(), expanded);
      await mark.click();
      assert.equal(await mark.getAttribute("aria-expanded"), "true");
      assert.deepEqual(await axis(), expanded);
      await mark.click();
    }
    let field;
    if (product === "traveler") {
      await page.getByText(dream.title, { exact: true }).first().click();
      field = page.getByRole("textbox", { name: /我的评论/ });
    } else if (product === "studio") {
      await page.getByRole("tab", { name: "大厅资料" }).click();
      await byName("维护大厅详情").click();
      field = page.getByRole("textbox", { name: /梦境介绍/ });
    } else {
      field = page.getByRole("textbox", { name: /服务名称/ });
    }
    const unsubmitted = "editing-before-theme";
    await field.pressSequentially(unsubmitted);
    const before = await field.evaluate((el) => {
      el.focus();
      el.setSelectionRange(3, 9);
      return el.closest("main").scrollTop;
    });
    const intact = async () => {
      assert.equal(await field.inputValue(), unsubmitted);
      assert(
        await field.evaluate(
          (el) => document.activeElement === el && el.selectionStart === 3 && el.selectionEnd === 9,
        ),
      );
      assert.deepEqual(writes, []);
    };
    await tone("dark");
    await intact();
    assert.equal(await field.evaluate((el) => el.closest("main").scrollTop), before);
    const rotated = phone
      ? { width: 840, height: 390 }
      : tablet
        ? { width: 960, height: 600 }
        : { width: 1050, height: 810 };
    await page.setViewportSize(rotated);
    await tone("light");
    await intact();
    await page.setViewportSize(viewport);
    if (product === "traveler") {
      await byName("梦境大厅").click();
      const search = page.getByLabel("在大厅中搜索", { exact: true });
      await page.getByText("新梦境", { exact: true }).waitFor();
      await search.click();
      await search.pressSequentially("trip");
      await search.evaluate((field) => {
        field.focus();
        field.setSelectionRange(1, 3);
      });
      await tone("dark");
      await tone("light");
      assert(
        await search.evaluate(
          (field) =>
            document.activeElement === field &&
            field.value === "trip" &&
            field.selectionStart === 1 &&
            field.selectionEnd === 3,
        ),
      );
    }
    await byName("旅者档案").click();
    const nav = page.getByRole("navigation", { name: "设置" });
    await nav.waitFor();
    const categories = await nav.locator("button").allTextContents();
    await byName("AI 提示词").click();
    const prompt = page.getByLabel("提示词正文");
    await prompt.waitFor();
    const select = page.getByRole("combobox", { name: "操作指引" });
    await select.selectOption("0");
    const value = await prompt.inputValue();
    assert(
      value.includes(labels[product]) &&
        value.includes("独立登录") &&
        value.includes("无需重新登录"),
    );
    for (const secret of [me.name, instance, me.context, origin]) assert(!value.includes(secret));
    await byName("复制给 AI").click();
    await page.waitForFunction(() => typeof window.copied === "string");
    assert.equal(await page.evaluate(() => window.copied), value);
    const position = await prompt.evaluate((field) => {
      field.focus();
      field.setSelectionRange(140, 145);
      field.scrollTop = 48;
      return field.scrollTop;
    });
    await tone("dark");
    assert.equal(await prompt.evaluate((field) => field.scrollTop), position);
    if (phone) {
      await page.setViewportSize({ width: 840, height: 390 });
      await page.setViewportSize(viewport);
    } else {
      await page.setViewportSize(viewport);
      await page.setViewportSize(
        tablet ? { width: 960, height: 600 } : { width: 640, height: 700 },
      );
    }
    await tone("light");
    assert.equal(await select.inputValue(), "0");
    assert.equal(await prompt.inputValue(), value);
    assert(
      await prompt.evaluate(
        (field) =>
          document.activeElement === field &&
          field.selectionStart === 140 &&
          field.selectionEnd === 145,
      ),
    );
    assert(await prompt.evaluate((field) => field.scrollTop > 0));
    if (phone) {
      await byName("返回设置").click();
      assert(await byName("AI 提示词").evaluate((el) => el === document.activeElement));
    }
    await byName("外观与动态效果").click();
    await page.getByText(/系统已开启.*减少动态效果/).waitFor();
    assert.deepEqual(errors, []);
    return categories;
  } finally {
    await context.close();
  }
}
for (const engine of engines) {
  assert(
    ["chromium", "firefox", "webkit"].includes(engine),
    "expected chromium, firefox or webkit",
  );
  // An independent process per product also keeps the browser font/glyph cache
  // and the platform's settings from one product out of the others.
  for (const product of Object.keys(labels)) {
    const browser = await playwright[engine].launch({ headless: true });
    try {
      if (scene) {
        await check(browser, product, "desktop");
        console.log(engine, product, "live WebGL2 day/night and reduced-motion fallback passed");
        continue;
      }
      const desktop = await check(browser, product, "desktop");
      for (const shape of ["phone", "tablet"])
        assert.deepEqual(await check(browser, product, shape), desktop);
      console.log(
        engine,
        product,
        "offline shell, draft, focus, day/night, fonts, settings and prompt passed",
      );
    } finally {
      await browser.close();
    }
  }
}
