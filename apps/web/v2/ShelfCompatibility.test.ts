import { expect, test } from "vitest";
import sample from "../../../platform/fixtures/programs/manual/dream.json";
import type { Listing } from "../../../platform/sdk/src/client";
import type { Environment, Program } from "../../../platform/sdk/src/index";
import {
  hostRequirements,
  surfaceFailures,
  validWindowRules,
} from "../../../platform/sdk/src/windows";
import { assess, requiresPolicy } from "./ShelfCompatibility";

type Rules = Program["requirements"];
const desktop = {
  platform: "web",
  device: "desktop",
  backend: "browser",
  width: 1520,
  height: 880,
  input: ["pointer"],
  capabilities: ["fileRead", "captureCamera"],
  mode: "split",
} as Environment;
const packaged = sample.requirements as Rules;
const listing = (requirements: Rules, extra: Record<string, unknown> = {}) =>
  ({
    id: "travel",
    title: "旅途手记",
    summary: "测试",
    slug: "travel",
    category: "旅行",
    online: 0,
    uses: 0,
    published: "2026-01-01",
    recommended: false,
    rating: null,
    version: "1.0.0",
    digest: "1".repeat(64),
    protocols: [5],
    manifest: {
      format: "daydream.dream/1",
      sdk: 5,
      protocolVersion: 5,
      manifestVersion: 1,
      requirements,
      ...extra,
    },
  }) satisfies Listing;

test("a declared Web backend specializes a general desktop rule without changing the manifest", () => {
  const requirements: Rules = {
    ...packaged,
    onlyDeclaredHosts: true,
    windowRules: [
      { platform: "web", device: "desktop", windows: ["window"] },
      {
        platform: "web",
        device: "desktop",
        backend: "browser",
        windows: ["fullscreen"],
        orientation: ["landscape"],
        inputAny: ["pointer"],
        minWidth: 1100,
        preferredWidth: 1280,
      },
    ],
  };
  expect(validWindowRules(requirements)).toBe(true);
  const entry = listing(requirements);
  expect(assess(entry, desktop).mode).toBe("fullscreen");
  expect(assess(entry, { ...desktop, backend: "remote" }).mode).toBe("window");
  expect(assess(entry, { ...desktop, platform: "windows", backend: "native" }).blocked).toMatch(
    /组合/,
  );
  expect(assess(entry, { ...desktop, width: 800 }).blocked).toMatch(/1100/);
  expect(assess(entry, { ...desktop, input: ["touch"] }).blocked).toMatch(/键鼠/);
  expect(hostRequirements(requirements, desktop).windows).toEqual(["fullscreen"]);
  expect(requirements.windows).toEqual(packaged.windows);
  expect(surfaceFailures(requirements, { ...desktop, width: 700 })).toEqual([
    "MODE",
    "ORIENTATION",
    "SIZE",
  ]);
});

test("a requirement is enforced only in the applicable form and never grants access", () => {
  const requirements: Rules = {
    ...packaged,
    optional: ["captureCamera"],
    windowRules: [
      {
        platform: "web",
        device: "desktop",
        backend: "browser",
        windows: ["fullscreen"],
        required: ["captureCamera"],
      },
    ],
  };
  const entry = listing(requirements);
  const remote: Environment = { ...desktop, backend: "remote", capabilities: [] };
  expect(requiresPolicy(entry, desktop)).toBe(true);
  expect(requiresPolicy(entry, remote)).toBe(false);
  expect(assess(entry, remote).blocked).toBeUndefined();
  expect(assess(entry, { ...desktop, capabilities: [] }).blocked).toMatch(/摄像头/);
  const withPolicy = (denied: Record<string, string>) =>
    assess(entry, desktop, undefined, undefined, { available: [], denied });
  expect(withPolicy({ captureCamera: "CONSENT_REQUIRED" }).blocked).toBeUndefined();
  expect(withPolicy({ captureCamera: "CAPABILITY_DISABLED" }).blocked).toMatch(/酒店已限制/);
  expect(withPolicy({}).blocked).toMatch(/无法核实/);
});

test("local storage, verification and independent runtime versions are checked before launch", () => {
  const local = listing(packaged, { localObjects: true });
  const vault = listing(packaged, { localObjects: true, localVerification: true });
  expect(assess(local, desktop).blocked).toBeUndefined();
  expect(assess(local, { ...desktop, backend: "remote" }).blocked).toMatch(/本地存储/);
  expect(assess(vault, desktop).blocked).toMatch(/身份验证/);
  expect(
    assess(vault, { ...desktop, platform: "android", backend: "native" }).blocked,
  ).toBeUndefined();
  expect(assess({ ...local, protocolHeld: true }, desktop).blocked).toMatch(/停用/);
  expect(assess(listing(packaged, { manifestVersion: 2 }), desktop).blocked).toMatch(/清单/);
  expect(assess(listing(packaged, { protocolVersion: 6 }), desktop).blocked).toMatch(/协议/);
  expect(assess(listing(packaged, { sdkVersion: "0.5.2" }), desktop).blocked).toBeUndefined();
});

test("invalid host overrides fail closed without modifying the package-level fallback", () => {
  const rule = { platform: "web", device: "desktop", windows: ["window"] };
  for (const windowRules of [
    [rule, rule],
    [{ ...rule, platform: "windows", backend: "browser" }],
    [{ ...rule, device: "phone" }],
    [{ ...rule, inputAny: ["wheel"] }],
    [{ ...rule, orientation: [] }],
    [{ ...rule, required: ["fileRead"] }],
    [{ ...rule, preferredHeight: 1 }],
    [{ ...rule, preferredWidth: 720.1 }],
    [{ ...rule, unexpected: true }],
    [{ ...rule, backend: null }],
  ]) {
    const invalid = { ...packaged, windowRules } as Rules;
    expect(validWindowRules(invalid)).toBe(false);
    expect(assess(listing(invalid), desktop).blocked).toMatch(/运行要求不完整/);
  }
});

test("a compatibility site can host only a declared temporary online journal", () => {
  const requirements: Rules = {
    ...packaged,
    localState: "receipt",
    temporaryState: true,
    offline: "online",
    required: ["captureCamera"],
    optional: ["captureMicrophone"],
  };
  const site: Environment = { ...desktop, backend: "remote" };
  const allowed = ["dreams", "localCompute", "localState", "camera"];
  const check = (scopes: string[], r = requirements, localObjects = false) =>
    assess(listing(r, { localModule: true, localObjects }), site, 49, undefined, undefined, scopes);
  expect(check(allowed).blocked).toBeUndefined();
  for (const missing of allowed)
    expect(check(allowed.filter((name) => name !== missing)).blocked).toMatch(/站点能力/);
  expect(check(allowed, { ...requirements, temporaryState: false }).blocked).toMatch(/本地存储/);
  expect(check(allowed, { ...requirements, offline: "verified" }).blocked).toMatch(/本地存储/);
  expect(check(allowed, requirements, true).blocked).toMatch(/本地存储/);
});
