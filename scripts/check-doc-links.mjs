import { execFileSync } from "node:child_process";
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { join, posix } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const inventory = execFileSync(
  "git",
  ["ls-files", "-z", "--cached", "--others", "--exclude-standard"],
  {
    cwd: root,
    encoding: "utf8",
  },
)
  .split("\0")
  .filter(Boolean);
const files = new Set(inventory);
const paths = new Set(files);
for (const file of files) {
  for (
    let directory = posix.dirname(file);
    directory !== ".";
    directory = posix.dirname(directory)
  ) {
    paths.add(directory);
  }
}
const folded = new Map();
for (const path of paths) {
  const key = path.toLowerCase();
  if (!folded.has(key)) folded.set(key, []);
  folded.get(key).push(path);
}

// Resolve each exact on-disk name without following symbolic links or junctions.
function localPath(path) {
  let absolute = root;
  for (const name of path === "." ? [] : path.split("/")) {
    if (!readdirSync(absolute).includes(name)) return undefined;
    absolute = join(absolute, name);
    if (lstatSync(absolute).isSymbolicLink()) return undefined;
  }
  return absolute;
}

function visibleLines(text) {
  const lines = [];
  let fence;
  let comment = false;
  for (const [index, line] of text.split(/\r?\n/).entries()) {
    const marker = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(line);
    if (fence) {
      if (
        marker &&
        marker[1][0] === fence[0] &&
        marker[1].length >= fence.length &&
        !marker[2].trim()
      ) {
        fence = undefined;
      }
      continue;
    }
    if (!comment && marker) {
      fence = marker[1];
      continue;
    }
    if (!comment && /^(?: {4}|\t)/.test(line)) continue;
    const fragments = line.split(/(<!--|-->)/);
    let visible = "";
    for (const fragment of fragments) {
      if (fragment === "<!--") comment = true;
      else if (fragment === "-->") comment = false;
      else if (!comment) visible += fragment;
    }
    lines.push([index + 1, visible]);
  }
  return lines;
}

const docs = new Map();
function document(path) {
  if (!docs.has(path)) {
    const absolute = localPath(path);
    if (!absolute) return undefined;
    docs.set(path, visibleLines(readFileSync(absolute, "utf8")));
  }
  return docs.get(path);
}

const anchorCache = new Map();
function anchors(path) {
  if (anchorCache.has(path)) return anchorCache.get(path);
  const ids = new Set();
  let previous = "";
  for (const [, line] of document(path) ?? []) {
    for (const match of line.matchAll(/<[a-z][^<>]*?\s(?:id|name)\s*=\s*["']([^"']+)["']/gi)) {
      ids.add(match[1]);
    }
    const atx = /^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$/.exec(line);
    const heading = atx?.[1] ?? (/^ {0,3}(?:=+|-+)\s*$/.test(line) ? previous.trim() : "");
    previous = line;
    if (!heading) continue;
    const slug = heading
      .replace(/!?\[([^\]]+)\]\([^)]*\)/g, "$1")
      .replace(/<[^>]*>/g, "")
      .replace(/&(?:amp|lt|gt|quot|apos|#\d+|#x[\da-f]+);/gi, "")
      .toLowerCase()
      .replace(/[^\p{L}\p{N}\p{M}\p{Pc}\p{Extended_Pictographic}\- ]/gu, "")
      .replaceAll(" ", "-");
    if (!slug) continue;
    let unique = slug;
    for (let suffix = 1; ids.has(unique); suffix++) unique = `${slug}-${suffix}`;
    ids.add(unique);
  }
  anchorCache.set(path, ids);
  return ids;
}

// Markdown inline links, images and reference definitions share destination syntax.
const destination = String.raw`(?:<([^>]+)>|((?:\\.|[^\s()\\]|\((?:\\.|[^()\\])*\))+))`;
const inline = new RegExp(String.raw`(?<!\\)\]\(\s*${destination}(?=\s|\))`, "g");
const reference = new RegExp(String.raw`^ {0,3}\[[^\]]+\]:\s*${destination}`);
const html = /<(?:a|img)\b[^<>]*?\s(?:href|src)\s*=\s*["']([^"']+)["']/gi;

function check(source, value) {
  const hash = value.indexOf("#");
  const rawPath = (hash < 0 ? value : value.slice(0, hash)).split("?")[0];
  let decoded;
  let fragment;
  try {
    decoded = decodeURIComponent(rawPath);
    fragment = hash < 0 ? "" : decodeURIComponent(value.slice(hash + 1));
  } catch {
    return "invalid percent encoding";
  }
  const target = decoded
    ? posix
        .normalize(
          decoded.startsWith("/")
            ? decoded.slice(1) || "."
            : posix.join(posix.dirname(source), decoded),
        )
        .replace(/\/$/, "")
    : source;
  if (target === ".." || target.startsWith("../") || /[\\\0]/.test(target))
    return "outside repository";
  if (target !== "." && !paths.has(target)) {
    const exact = folded.get(target.toLowerCase());
    return exact
      ? `path case differs (use ${exact.join(" or ")})`
      : "target missing from Git inventory";
  }
  let absolute;
  try {
    absolute = localPath(target);
  } catch (error) {
    if (error.code !== "ENOTDIR" && error.code !== "ENOENT") throw error;
  }
  if (!absolute) return "target missing on disk, differs in case, or is a link";
  const directory = lstatSync(absolute).isDirectory();
  if (decoded.endsWith("/") && !directory) return "target is not a directory";
  if (fragment && directory) return "fragment belongs on a file";
  if (fragment && /\.md$/i.test(target) && !anchors(target).has(fragment)) {
    return `anchor #${fragment} is absent from ${target}`;
  }
}

let failures = 0;
let checked = 0;
const markdown = [...files].filter((file) => /\.md$/i.test(file)).sort();
for (const file of markdown) {
  // A tracked deletion will be reported where it is linked, and should not crash the scan.
  for (const [line, visible] of document(file) ?? []) {
    const text = visible.replace(/(`+).*?\1/g, "_");
    const defined = reference.exec(text);
    const destinations = [...text.matchAll(inline)].map((match) => match[1] ?? match[2]);
    if (defined) destinations.push(defined[1] ?? defined[2]);
    for (const match of text.matchAll(html)) destinations.push(match[1]);
    for (const raw of destinations) {
      const value = raw.replace(/\\([!-/:-@[-`{-~])/g, "$1");
      if (/^(?:[a-z][a-z\d+.-]*:|\/\/)/i.test(value)) continue;
      checked++;
      const problem = check(file, value);
      if (!problem) continue;
      failures++;
      console.error(`${file}:${line}: ${problem}: ${raw}`);
    }
  }
}
console.log(
  `Checked ${markdown.length} Markdown files and ${checked} local link destinations. ${failures} problem(s).`,
);
if (failures) process.exitCode = 1;
