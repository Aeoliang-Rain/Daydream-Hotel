import assert from "node:assert/strict";
import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, extname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { sourceFile } from "./box-policy.mjs";
import { guardSource, guardSources } from "./check-guards.mjs";
const safeArea =
  ":root{--dh-safe-top:env(safe-area-inset-top,0px);--dh-safe-right:env(safe-area-inset-right,0px);--dh-capsule-safe-top:calc(var(--dh-safe-top) + 52px);--dh-capsule-safe-right:calc(var(--dh-safe-right) + 148px)}";
const workspace = fileURLToPath(new URL("../", import.meta.url));
const web = join(workspace, "apps/web");
const fromWeb = createRequire(join(web, "package.json"));
const shared = [
  "react",
  "react-dom",
  "react/jsx-runtime",
  "@daydream/ui",
  "@daydream/sdk",
  "@daydream/sdk/react",
  "@daydream/contracts",
];
const sharedEntries = new Map([
  ["@daydream/sdk/react", join(workspace, "packages/sdk/dist/react.js")],
]);
const FORBIDDEN_GLOBALS = new Set([
  "fetch",
  "XMLHttpRequest",
  "WebSocket",
  "EventSource",
  "sendBeacon",
  "eval",
  "Function",
  "require",
  "Worker",
  "SharedWorker",
  "WebTransport",
  "__DAYDREAM_BRIDGE__",
]);
const GLOBAL_RECEIVERS = new Set(["globalThis", "window", "self", "top"]);
const text = (f) => readFileSync(f, "utf8");
const loaders = new Map([
  [".js", "js"],
  [".jsx", "jsx"],
  [".ts", "ts"],
  [".tsx", "tsx"],
  [".mjs", "js"],
  [".cjs", "js"],
  [".json", "json"],
  [".css", "css"],
]);
const decode = (bytes) => new TextDecoder("utf-8", { fatal: true }).decode(bytes);

function sharedExportNames(path) {
  const explicit = sharedEntries.get(path);
  if (explicit !== undefined) {
    assert(existsSync(explicit), `共享模块 ${path} 尚未构建: ${explicit}`);
    return Object.keys(fromWeb(explicit));
  }
  return Object.keys(fromWeb(path));
}

function unwrapExpression(node) {
  let current = node;
  while (
    current &&
    (ts.isParenthesizedExpression(current) ||
      ts.isAsExpression(current) ||
      ts.isTypeAssertionExpression(current) ||
      ts.isNonNullExpression(current) ||
      ts.isSatisfiesExpression(current))
  )
    current = current.expression;
  return current;
}

function isGlobalReceiver(node) {
  const target = unwrapExpression(node);
  return Boolean(target && ts.isIdentifier(target) && GLOBAL_RECEIVERS.has(target.text));
}

function isPropertyDeclarationName(node) {
  const parent = node.parent;
  if (!parent) return false;
  if (ts.isPropertyAssignment(parent) && parent.name === node) return true;
  if (ts.isPropertySignature(parent) && parent.name === node) return true;
  if (ts.isMethodSignature(parent) && parent.name === node) return true;
  if (ts.isPropertyDeclaration(parent) && parent.name === node) return true;
  if (ts.isMethodDeclaration(parent) && parent.name === node) return true;
  if (
    (ts.isGetAccessorDeclaration(parent) || ts.isSetAccessorDeclaration(parent)) &&
    parent.name === node
  )
    return true;
  if (ts.isBindingElement(parent) && parent.propertyName === node) return true;
  if (ts.isEnumMember(parent) && parent.name === node) return true;
  return false;
}

function assertNoForbiddenGlobals(sourceFile, file) {
  function visit(node) {
    if (ts.isIdentifier(node) && FORBIDDEN_GLOBALS.has(node.text)) {
      const parent = node.parent;
      if (parent && ts.isPropertyAccessExpression(parent) && parent.name === node) {
        assert(!isGlobalReceiver(parent.expression), `禁止访问全局对象属性 ${node.text}: ${file}`);
      } else {
        assert(isPropertyDeclarationName(node), `禁止使用全局标识符 ${node.text}: ${file}`);
      }
    }
    if (ts.isPropertyAccessExpression(node) && FORBIDDEN_GLOBALS.has(node.name.text)) {
      assert(!isGlobalReceiver(node.expression), `禁止访问全局对象属性 ${node.name.text}: ${file}`);
    }
    if (ts.isElementAccessExpression(node)) {
      assert(!isGlobalReceiver(node.expression), `禁止对全局对象使用动态下标访问: ${file}`);
    }
    if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      throw Error(`禁止动态导入 import(): ${file}`);
    }
    ts.forEachChild(node, visit);
  }
  visit(sourceFile);
}

// Resolve against the snapshot, including extensionless and TS .js imports.
// A package.json main field or an uninspected file cannot change this graph.
function localInput(modules, importer, spec) {
  assert(
    spec.startsWith("./") && !spec.includes("..") && !/[\\?#]/.test(spec),
    `非法的相对模块路径 ${spec} (来自 ${importer})`,
  );
  const path = resolve(dirname(importer), spec);
  const candidates = [path];
  if (path.endsWith(".js")) candidates.push(`${path.slice(0, -3)}.ts`, `${path.slice(0, -3)}.tsx`);
  if (!extname(path)) {
    for (const base of [path, join(path, "index")])
      for (const ext of loaders.keys()) candidates.push(base + ext);
  }
  const match = candidates.find((file) => modules.has(file));
  assert(match, `无法解析相对模块 ${spec} (来自 ${importer})`);
  return match;
}
function checkedInputs({ dir, sources, deps }) {
  const files = new Set(sources);
  const style = join(dir, "style.css");
  for (const file of [style, join(dir, "manifest.json")]) if (existsSync(file)) files.add(file);
  const modules = new Map();
  const texts = new Map();
  const icons = new Set();
  for (const file of files) {
    assert(
      file.startsWith(dir + sep) &&
        realpathSync(file) === file &&
        sourceFile(file) &&
        !file.slice(dir.length).split(sep).includes("node_modules"),
      `非法输入文件: ${file}`,
    );
    const stat = lstatSync(file);
    assert(stat.isFile() && stat.nlink === 1, `输入文件必须为单链接常规文件: ${file}`);
    const bytes = readFileSync(file);
    modules.set(file, bytes);
    texts.set(file, decode(bytes));
  }
  const ui = ["theme.css", "icons.tsx", "overlays.tsx", "primitives.tsx"].map((name) => {
    const file = join(workspace, "packages/ui/src", name);
    return [file, text(file)];
  });
  // Check all declarations before minification with the same project-wide
  // token definitions and compiler used by the standalone guards.
  const buildStyles = guardSources([...texts, ...ui, ["safe-area.css", safeArea]]);
  for (const [file, raw] of texts) {
    if (file.endsWith(".json")) continue;
    if (file.endsWith(".css")) {
      assert(!/@import|url\s*\(/i.test(raw), `CSS 禁止外部导入或 url(): ${file}`);
      continue;
    }
    const src = ts.createSourceFile(file, raw, ts.ScriptTarget.Latest, true);
    assertNoForbiddenGlobals(src, file);
    function visit(node) {
      if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
        const spec = node.moduleSpecifier?.text;
        if (spec) {
          if (spec === "@fluentui/react-icons") {
            assert(
              node.importClause?.namedBindings &&
                ts.isNamedImports(node.importClause.namedBindings) &&
                !node.importClause.name,
              `@fluentui/react-icons 只能使用具名导入: ${file}`,
            );
            for (const binding of node.importClause.namedBindings.elements)
              icons.add((binding.propertyName ?? binding.name).text);
          } else if (spec.startsWith("./")) localInput(modules, file, spec);
          else
            assert(
              shared.includes(spec) || deps.includes(spec),
              `不支持的模块导入 ${spec}: ${file}`,
            );
        }
      }
      ts.forEachChild(node, visit);
    }
    visit(src);
  }
  return { icons, modules, texts, buildStyles };
}
export function inspectSource(box) {
  return checkedInputs(box).icons;
}
export async function compileBox(box) {
  const { dir } = box;
  // Only feed the exact bytes inspected above to the bundler and CSS generator.
  const { icons, modules, texts, buildStyles } = checkedInputs(box);
  const generated = await buildStyles();
  const { build } = fromWeb("esbuild");
  assert(icons.size < 100, `Fluent 图标导入数量必须小于 100 (当前 ${icons.size})`);
  const iconRoot = resolve(fromWeb.resolve("@fluentui/react-icons"), "../../lib");
  const result = await build({
    entryPoints: [join(dir, "index.tsx")],
    bundle: true,
    outfile: "entry.js",
    write: false,
    format: "esm",
    target: "es2022",
    platform: "browser",
    jsx: "automatic",
    minify: true,
    metafile: true,
    logLevel: "silent",
    tsconfigRaw: {},
    plugins: [
      {
        name: "isolated",
        setup(ctx) {
          ctx.onResolve({ filter: /.*/ }, (args) => {
            if (args.kind === "entry-point") {
              assert(modules.has(args.path), `入口文件必须来自已检查快照: ${args.path}`);
              return { path: args.path };
            }
            if (modules.has(args.importer) && args.path.startsWith("./"))
              return { path: localInput(modules, args.importer, args.path) };

            if (shared.includes(args.path)) return { path: args.path, namespace: "shared" };
            if (args.path === "@fluentui/react-icons") return { path: join(iconRoot, "index.js") };
            if (
              args.path === "../utils/createFluentIcon.js" &&
              args.importer.startsWith(iconRoot + sep)
            )
              return { path: "factory", namespace: "fluent" };
            if (modules.has(args.importer))
              assert(
                box.deps.includes(args.path),
                `未在 dependencies 声明的私有依赖 ${args.path} (来自 ${args.importer})`,
              );
          });
          ctx.onLoad({ filter: /.*/, namespace: "shared" }, ({ path }) => {
            const names = sharedExportNames(path).filter(
              (n) => /^[A-Za-z_$][\w$]*$/.test(n) && n !== "default",
            );
            return {
              contents: `const lib=globalThis.__runtime[${JSON.stringify(path)}];export default lib;export const {${names.join(",")}}=lib`,
            };
          });
          ctx.onLoad({ filter: /.*/, namespace: "fluent" }, () => ({
            contents:
              "export const createFluentIcon=globalThis.__runtime['@daydream/ui'].createFluentIcon",
          }));
          ctx.onLoad({ filter: /.*/ }, ({ path, namespace }) => {
            assert.equal(namespace, "file");
            const loader = loaders.get(extname(path));
            assert(loader && sourceFile(path), `不支持的输入类型: ${path}`);
            const contents = modules.get(path);
            if (contents) return { contents, loader, resolveDir: dirname(path) };

            // Only locked dependencies and the host's Fluent icon chunks may
            // originate outside the snapshot. Never delegate a file load.
            const real = realpathSync(path);
            const icon =
              real.startsWith(iconRoot + sep) &&
              iconRoot.startsWith(join(workspace, "node_modules/.pnpm") + sep);
            assert(
              real === path &&
                (icon || (box.deps.length && real.startsWith(join(dir, "node_modules") + sep))),
              `禁止加载快照之外的输入文件: ${path}`,
            );
            let bytes = readFileSync(real);
            if (real === join(iconRoot, "index.js")) {
              const lines = decode(bytes)
                .split("\n")
                .filter((line) =>
                  /^export \* from '\.\/(?:sizedIcons|icons)\/chunk-\d+\.js';$/.test(line),
                );
              assert(lines.length, `Fluent 图标入口缺少导出块: ${path}`);
              bytes = Buffer.from(lines.join("\n"));
            } else if (icon) {
              // A chunk can also contain unrelated multicolor artwork. Select
              // just the requested named exports before validating their SVG.
              const lines = decode(bytes)
                .split("\n")
                .filter((line) => icons.has(/^export const (\w+) = /.exec(line)?.[1]));
              bytes = Buffer.from(
                lines.length
                  ? [
                      "import { createFluentIcon } from '../utils/createFluentIcon.js';",
                      ...lines,
                    ].join("\n")
                  : "export {}",
              );
            }
            guardSource(real, decode(bytes));
            return { contents: bytes, loader, resolveDir: dirname(real) };
          });
        },
      },
    ],
  });
  const out = result.metafile.outputs["entry.js"];
  const js = result.outputFiles.find((file) => file.path === resolve("entry.js"));
  const cssFile = result.outputFiles.find((file) => file.path === resolve("entry.css"));
  assert(js && result.outputFiles.length === (cssFile ? 2 : 1), "打包输出文件不符合预期");
  if (cssFile)
    assert(!result.metafile.outputs["entry.css"].imports.length, "生成的 CSS 不允许包含外部导入");
  assert(
    out.exports.includes("default") &&
      !out.imports.length &&
      Object.entries(out.inputs).filter(([k, v]) => k.includes("/icons/") && v.bytesInOutput)
        .length < 100,
    "入口必须默认导出且不得包含外部导入或超过 100 个图标",
  );
  const code = js.text;
  const bundle = ts.createSourceFile(
    "bundle.js",
    code,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.JS,
  );
  assertNoForbiddenGlobals(bundle, "bundle.js");
  const css = `${generated}\n${safeArea}`;
  const inputs = Object.keys(result.metafile.inputs);
  const style = join(dir, "style.css");
  const custom = inputs.some((file) => resolve(file) === style) ? "" : (texts.get(style) ?? "");
  return { inputs, code, css: `${css}\n${cssFile?.text ?? ""}${custom}` };
}
