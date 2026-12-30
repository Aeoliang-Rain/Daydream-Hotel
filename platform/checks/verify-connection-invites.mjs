// Offline UI check of the real shared form up to its onConnect boundary.
// See ../connection-invites.md for dependencies, scope and separate login checks.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

const web = createRequire(new URL("../../apps/web/package.json", import.meta.url));
const esbuild = web("esbuild");
const playwright = web("playwright");
const source = fileURLToPath(new URL("../../apps/web/v2/", import.meta.url));
const engines = process.argv.slice(2);
if (!engines.length) engines.push("chromium", "firefox");
const modes = [
  ["native", ""],
  ["browser", "hotel"],
  ["browser", "universal"],
  ["compatibility", "hotel"],
  ["compatibility", "universal"],
];
const entry = "https://hotel.example";
const proxy = "https://proxy.example:8443";
const policy = {
  entry,
  proxies: [proxy],
  headers: ["X-Hotel-Product", "X-Route-Group"],
  cookies: ["ddh_route", "route_group"],
};

const bundles = new Map();
async function build(product) {
  if (bundles.has(product)) return bundles.get(product);
  const result = await esbuild.build({
    bundle: true,
    write: false,
    outdir: join(source, "dist"),
    platform: "browser",
    nodePaths: process.env.NODE_PATH?.split(delimiter).filter(Boolean),
    minify: true,
    jsx: "automatic",
    loader: { ".svg": "dataurl", ".woff2": "dataurl", ".ttf": "dataurl" },
    define: {
      "import.meta.env.VITE_PRODUCT": JSON.stringify(product),
      "process.env.NODE_ENV": '"production"',
    },
    stdin: {
      resolveDir: source,
      loader: "tsx",
      contents: `
        import { createRoot } from "react-dom/client";
        import { FluentProvider, webLightTheme, webDarkTheme } from "@fluentui/react-components";
        import logo from "./art/icon.svg";
        import theme from "./art/fluent-v9.json";
        import "./art/daydream.css";
        import "./hotel.css";
        import "./runtime.css";
        import "./art/stage.css";
        import { ConnectionForm } from "./ConnectionForm";
        import { checkWebConnection } from "./connectionInvite";
        const product = import.meta.env.VITE_PRODUCT;
        const root = createRoot(document.getElementById("root"));
        window.renderForm = ({architecture, site, policy}) => {
          const native = architecture === "native";
          const night = product === "admin";
          window.drafts = [];
          root.render(
            <FluentProvider
              theme={night ? {...webDarkTheme, ...theme.night} : {...webLightTheme,...theme.day}}
              data-ddh="" data-tone={night?"night":"day"} data-type={innerWidth<600?"touch":"compact"}
              className="sky"
            >
              <main className="arrival" data-onboarding="false" data-form={architecture + "-" + site}>
                <div className="backdrop"/>
                <div className="entry">
                  <div className="brand"><img src={logo} alt="星轨云鲸" />
                    <span>{{ traveler:"白日梦酒店", studio:"造梦空间", admin:"白日梦酒店后台" }[product]}</span>
                  </div>
                  <ConnectionForm key={architecture+site} architecture={architecture} site={site}
                    connection={native ? undefined : policy}
                    onConnect={draft => {
                      if(!native) checkWebConnection(draft, policy, product);
                      window.drafts.push(draft);
                    }}
                  />
                </div>
              </main>
            </FluentProvider>,
          );
        };
      `,
    },
  });
  const file = (suffix) => result.outputFiles.find((f) => f.path.endsWith(suffix)).text;
  const assets = { js: file(".js"), css: file(".css") };
  bundles.set(product, assets);
  return assets;
}

async function paste(page, invalid = false) {
  await page.waitForFunction(() => document.activeElement?.tagName === "TEXTAREA");
  await page.evaluate((invalid) => {
    const event = new Event("paste", { bubbles: true, cancelable: true });
    Object.defineProperty(event, "clipboardData", {
      value: {
        getData: (kind) => {
          if (kind !== "text/plain") throw Error("unexpected clipboard format");
          return invalid ? "broken" : window.copied;
        },
      },
    });
    document.activeElement.dispatchEvent(event);
  }, invalid);
}

async function check(page, product, assets) {
  const errors = [];
  const requests = [];
  page.setDefaultTimeout(15_000);
  page.on("pageerror", (error) => errors.push(error.name));
  page.on("request", (request) => {
    if (!request.url().startsWith("data:")) requests.push(request.resourceType());
  });
  page.on("websocket", () => requests.push("websocket"));
  await page.setContent(
    '<!doctype html><html lang="zh-CN"><body><div id="root"></div></body></html>',
  );
  await page.evaluate(() => {
    window.reads = 0;
    window.writes = 0;
    window.copied = "";
    window.denyCopy = false;
    const read = () => {
      window.reads++;
      throw Error("unrequested clipboard read");
    };
    // No operating-system clipboard access, even on successful trusted button clicks.
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        read,
        readText: read,
        writeText: async (text) => {
          window.writes++;
          if (window.denyCopy) throw Error("clipboard unavailable");
          window.copied = text;
        },
      },
    });
  });
  await page.addStyleTag({ content: assets.css });
  await page.addScriptTag({ content: assets.js });
  const button = (name) => page.getByRole("button", { name, exact: true });
  const fits = () =>
    page.evaluate(() => {
      const panel = document.querySelector(".entry");
      return (
        document.documentElement.scrollWidth <= innerWidth + 1 &&
        panel.scrollWidth <= panel.clientWidth + 1
      );
    });
  const headers = {
    "X-Hotel-Product": product,
    "X-Route-Group": "green",
    Cookie: "ddh_route=hotel; route_group=teal",
  };

  for (const [architecture, site] of modes) {
    const mobile = architecture === "native" || site === "hotel";
    await page.setViewportSize(mobile ? { width: 390, height: 844 } : { width: 1280, height: 810 });
    await page.evaluate((args) => window.renderForm(args), { architecture, site, policy });
    // Wait for this render, not a still-mounted control from the previous mode.
    const form = page.locator('[data-form="' + architecture + "-" + site + '"]');
    const target = form.getByLabel("酒店服务入口");
    await target.waitFor();
    const native = architecture === "native";
    assert.equal(await target.isEditable(), native);
    if (native) await target.fill(entry);
    await page.getByText("高级连接设置").click();
    const proxyField = page.getByLabel("代理地址", { exact: true });
    if (native) await proxyField.fill(proxy);
    else await proxyField.selectOption(proxy);
    await page
      .getByLabel("自定义请求头与 Cookie（JSON）")
      .fill(JSON.stringify(native ? { ...headers, "X-Private-Key": "excluded" } : headers));
    await button("生成邀请").click();
    await page.getByText(/已选 1 \/ 6/).waitFor();
    await button("全选").click();
    assert(await fits(), "sender fields overflow");
    if (native) {
      assert.equal(await page.evaluate(() => window.writes), 0);
      await page.evaluate(() => {
        window.denyCopy = true;
      });
      await button("复制邀请").click();
      await page.getByText(/无法自动复制/).waitFor();
      assert(await page.getByLabel("Base64 邀请文本").isVisible());
      await page.evaluate(() => {
        window.denyCopy = false;
      });
      await button("复制邀请").click();
      await page.getByText("已复制邀请。").waitFor();
    } else {
      await button("显示邀请文本").click();
      const identical = await page
        .getByLabel("Base64 邀请文本")
        .evaluate((input) => input.value === window.copied);
      assert(identical, "Web and native encoders disagree");
    }
    await button("返回连接设置").click();
    await button("使用邀请").click();
    await paste(page, true);
    await page.getByRole("alert").waitFor();
    await paste(page);
    await page.getByText("邀请草稿").waitFor();
    assert(await fits(), "review fields overflow");
    if (native) {
      const longOrigin = "https://hotel.example.long-routing-label.example";
      await target.fill(longOrigin);
      await page.getByText(`实际连接目标 · ${longOrigin}`).waitFor();
      assert(await fits(), "full hotel origin is clipped");
      await target.fill(entry);
    }
    assert(await page.evaluate(() => !/green|teal|excluded/.test(document.body.innerText)));
    assert.equal(await page.evaluate(() => window.drafts.length), 0);
    assert.equal(await page.evaluate(() => window.reads), 0);
    assert.equal(await page.evaluate(() => window.writes), 2);
    assert.equal(await button("确认并连接").isEnabled(), false);
    assert.deepEqual(requests, [], "network before confirmation");
    await page.getByText("我已核对目标和参数，同意用于本次连接").click();
    assert.equal(await page.evaluate(() => window.drafts.length), 0);
    await button("确认并连接").click();
    const drafts = await page.evaluate(() => window.drafts);
    assert(isDeepStrictEqual(drafts, [{ entry, proxy, headers }]), "unexpected connection draft");
    assert.deepEqual(errors, [], "unexpected page error");
    assert.deepEqual(requests, [], "this fixture must stay offline");
  }
}

for (const engine of engines) {
  assert(["chromium", "firefox", "webkit"].includes(engine), "expected chromium, firefox or webkit");
  const browser = await playwright[engine].launch({ headless: true });
  try {
    for (const product of ["traveler", "studio", "admin"]) {
      const context = await browser.newContext({ offline: true, serviceWorkers: "block" });
      try {
        await context.route("**/*", (route) => route.abort());
        await check(await context.newPage(), product, await build(product));
        console.log(engine, product, modes.length, "offline connection-form checks passed");
      } finally {
        await context.close();
      }
    }
  } finally {
    await browser.close();
  }
}
