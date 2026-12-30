// Isolated form test. Run after installing the web development dependencies.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { identityTools } from "./identity/catalog.js";

const web = createRequire(new URL("../apps/web/package.json", import.meta.url));
const { JSDOM } = web("jsdom");
const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const data = JSON.parse(read("./src/identity/catalog.json"));
const dom = new JSDOM(read("./identity/access.html"), { url: "https://login.example.test/" });
const { window } = dom;
globalThis.window = window;
globalThis.document = window.document;
globalThis.Option = window.Option;
const byId = (key) => document.getElementById(key);
const host = byId("tools");
byId("account").hidden = false;
let pending;
let report;
let saved = 0;
const sent = [];
const tools = identityTools({
  host,
  view(name) {
    assert.equal(name, "tools");
    host.hidden = false;
  },
  async post(payload) {
    sent.push(payload);
    if (payload.action === "tools")
      return { ...data, result: "tools", actions: data.actions.filter((op) => op.scope === payload.scope) };
    const operation = data.actions.find((item) => item.key === payload.form.key);
    if (payload.form.key === "user.find")
      return { result: "toolResult", title: operation.title, data: { name: "<script>test</script>" } };
    if (!payload.confirmation) {
      return {
        result: "reviewTool",
        title: operation.title,
        id: "test-approval",
        remaining: 60,
        target: payload.form.target,
        changes: payload.form.data,
        effect: operation.effect,
      };
    }
    assert.equal(payload.confirmation, "test-approval");
    if (payload.form.key === "policy.set") saved++;
    return { result: "toolResult", title: operation.title, data: null };
  },
  send() { throw Error("unexpected transfer"); },
  run(task) { pending = task(); },
  report(message) { report = message; },
  close() { throw Error("unexpected close"); },
});

const panel = () => host.querySelector(".identityForm");
const primary = async () => {
  pending = undefined;
  panel().querySelector(".primary").click();
  await pending;
};
const choose = (key) => {
  const menu = host.querySelector("select");
  menu.value = key;
  assert.equal(menu.value, key);
  menu.dispatchEvent(new window.Event("change"));
};

try {
  assert.equal(data.version, "0.38.3");
  assert.equal(new Set(data.actions.map((op) => op.key)).size, data.actions.length);
  for (const scope of ["user", "admin"]) {
    await tools.open(scope);
    const choices = data.actions.filter((item) => item.scope === scope);
    assert.equal(host.querySelector("select").options.length, choices.length);
    for (const item of choices) {
      choose(item.key);
      assert.equal(panel().querySelector("h3").textContent, item.title);
      assert(panel().querySelector("code").textContent.includes(item.path));
      const count = new Set(Array.from(item.path.matchAll(/\{(\w+)\}/g), (m) => m[1])
        .filter((k) => k !== "self")).size + Object.keys(data.types[item.shape] ?? {}).length;
      assert.equal(panel().querySelectorAll("input,select,textarea").length, count, item.key);
    }
  }
  choose("user.find");
  panel().querySelector("input").value = "one@example.test";
  await primary();
  assert(host.textContent.includes("<script>test</script>"));
  assert(!host.querySelector("script"));
  choose("policy.set");
  const [min, max] = panel().querySelectorAll("input");
  min.value = "12";
  max.value = "128";
  await primary();
  assert.deepEqual(sent.at(-1).form.data, { length_min: 12, length_max: 128 });
  assert.equal(saved, 0);
  assert.equal(host.querySelector("select").hidden, true);
  await primary();
  assert.equal(saved, 1);
  choose("session.all");
  await primary();
  const before = sent.length;
  await primary();
  assert.equal(sent.length, before);
  assert.match(report, /完整操作名称/);
  panel().querySelector("button.more").click();
  await pending;
  assert.equal(sent.at(-1).action, "tools");
  assert.equal(host.querySelector("select").hidden, false);
  choose("keys.create");
  panel().querySelector("input").value = "test";
  panel().querySelector("textarea").value = "{bad-json";
  const beforeBadData = sent.length;
  await primary();
  assert.equal(sent.length, beforeBadData);
  assert.match(report, /格式/);
  console.log("Rendered " + data.actions.length + " identity forms; checked review, cancellation, validation and escaped output.");
} finally {
  tools.clear();
  assert.equal(host.childElementCount, 0);
  dom.window.close();
}
