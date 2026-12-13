import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { starter } from "./box-policy.mjs";
starter();
const args = process.argv.slice(2);
const slug = args[0] === "--miniapp" ? args[1] : args[0];
if (args[0] === "--miniapp" && !slug) throw Error("请指定小程序目录名");
execFileSync(
  process.execPath,
  [fileURLToPath(new URL("./miniapp-cli.mjs", import.meta.url)), "guard", slug ?? "--all"],
  {
    stdio: "inherit",
  },
);
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

const ROOT = process.cwd();
const TARGET_DIRS =
  slug && slug !== "--all" ? [`miniapps/${slug}`] : ["apps", "packages", "miniapps"];
const CODE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".css", ".html"]);

// Unicode Extended_Pictographic + Regional Indicators + Keycap Enclosing catching all Emoji symbols
const EMOJI_REGEX =
  /\p{Extended_Pictographic}|\p{Regional_Indicator}|\p{Emoji_Modifier}|\u20E3|\uFE0F/u;
// Forbidden 700+ font weights per DH-SPEC-01 section 3.2
const FORBIDDEN_WEIGHT_REGEX =
  /\bfont-(?:bold|extrabold|black)\b|font-weight\s*:\s*(?:700|800|900|bold|bolder)\b/;
// Forbidden synchronous browser dialogs per DH-SPEC-00 section 7.3
const FORBIDDEN_DIALOG_REGEX = /\b(?:window\.)?(?:alert|confirm|prompt)\s*\(/;
// Forbidden sub-12px arbitrary font sizes per DH-SPEC-01 section 3.2
const FORBIDDEN_TINY_TEXT_REGEX = /\btext-\[(?:[0-9]|10|11)px\]/;

function walk(dir, acc = []) {
  for (const entry of readdirSync(dir)) {
    if (
      entry === "node_modules" ||
      entry === "dist" ||
      entry === ".turbo" ||
      entry === "coverage"
    ) {
      continue;
    }
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walk(full, acc);
    } else {
      const dot = entry.lastIndexOf(".");
      const ext = dot >= 0 ? entry.slice(dot) : "";
      if (
        CODE_EXTENSIONS.has(ext) ||
        (entry === "manifest.json" &&
          /^miniapps\/[^/]+\/manifest\.json$/.test(relative(ROOT, full).split(sep).join("/")))
      ) {
        acc.push(full);
      }
    }
  }
  return acc;
}

const violations = [];

for (const dirName of TARGET_DIRS) {
  const fullDir = join(ROOT, dirName);
  if (dirName === "miniapps" && !existsSync(fullDir)) continue;
  const files = walk(fullDir);

  for (const file of files) {
    const rel = relative(ROOT, file).split(sep).join("/");
    const raw = readFileSync(file, "utf8");
    const content = rel.endsWith("/manifest.json") ? JSON.stringify(JSON.parse(raw)) : raw;
    const isTestFile = rel.includes(".test.") || rel.includes("__tests__/");

    if (
      !rel.startsWith("apps/api/") &&
      /VITE_GATE_HEADER_VALUE|INTERNAL_PROXY_SECRET|x-internal-proxy-secret/i.test(content)
    )
      violations.push(`[SECRET] ${rel}`);
    // 1. Zero Emoji Redline across all source & UI files
    if (!isTestFile && EMOJI_REGEX.test(content)) {
      const match = content.match(EMOJI_REGEX);
      violations.push(`[ZERO-EMOJI] ${rel}: Found forbidden Emoji character "${match?.[0] ?? ""}"`);
    }

    // 2. Font weight <= 600 & minimum 12px font size in frontend/UI code
    if (
      !isTestFile &&
      (rel.startsWith("apps/web/") || rel.startsWith("miniapps/") || rel.startsWith("packages/ui/"))
    ) {
      if (FORBIDDEN_WEIGHT_REGEX.test(content)) {
        violations.push(
          `[TYPOGRAPHY-WEIGHT] ${rel}: Forbidden 700+ font weight (use 400/500/600 only)`,
        );
      }
      if (FORBIDDEN_TINY_TEXT_REGEX.test(content)) {
        violations.push(`[TYPOGRAPHY-SIZE] ${rel}: Forbidden font size < 12px`);
      }
      if (FORBIDDEN_DIALOG_REGEX.test(content)) {
        violations.push(`[NATIVE-DIALOG] ${rel}: Forbidden window.alert/confirm/prompt`);
      }
    }
  }
}
if (violations.length > 0) {
  console.error("Daydream Hotel Architecture & UI Guard Violations:");
  for (const v of violations) {
    console.error(`  - ${v}`);
  }
  process.exit(1);
}

console.log("All Daydream Hotel architecture & UI redline checks passed (0 violations).");
