import { expect, test } from "vitest";
import workspace from "../../../package.json";
import release from "../../../platform/release.json";
import web from "../package.json";
import { buildVersion } from "./buildVersion";

test("the Web client and its bundled notice use the selected software release", () => {
  expect(workspace.version).toBe(release.softwareVersion);
  expect(web.version).toBe(release.softwareVersion);
  expect(buildVersion()).toBe(web.version);
  expect(buildVersion(web.version)).toBe(web.version);
  expect(buildVersion(`${web.version}-preview`)).toBe(release.previewVersion);
  expect(buildVersion("unknown-preview")).toBe(web.version);
});
