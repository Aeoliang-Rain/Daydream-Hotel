import { writePublicSettings } from "../deploy/rauthy/public-url.mjs";
import { render } from "./render-nginx-conf.mjs";
assert(
  process.env.BOOTSTRAP_ADMIN_USERNAME?.trim() &&
    process.env.INSTANCE_ID &&
    new URL(process.env.AUTH_ORIGIN).hostname === process.env.AUTH_HOST &&
    ["open", "closed", "invite_only"].includes(process.env.REGISTRATION_POLICY) &&
    (process.env.REGISTRATION_POLICY === "open") ===
      (process.env.RAUTHY_OPEN_REGISTRATION === "true"),
);
render(process.env);
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { lstatSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
const dir = "./data/uploads";
const stat = lstatSync(dir);
assert(
  stat.isDirectory() && stat.uid === 1000 && stat.gid === 1000,
  "Expected data/uploads owned by 1000:1000",
);
assert(process.getuid?.() === 1000 && process.getgid?.() === 1000, "Run as 1000:1000");
const token = randomUUID();
const path = `${dir}/.probe-${token}`;
writeFileSync(path, token, { flag: "wx" });
try {
  assert.equal(readFileSync(path, "utf8"), token);
} finally {
  unlinkSync(path);
}
writePublicSettings(process.env);
console.log("Upload directory and identity settings ready");
