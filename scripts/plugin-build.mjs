import assert from "node:assert/strict";
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve, sep } from "node:path";
import ts from "typescript";
const web = resolve("apps/web");
const fromWeb = createRequire(join(web, "package.json"));
const shared = [
  "react",
  "react-dom",
  "react/jsx-runtime",
  "@daydream/ui",
  "@daydream/sdk",
  "@daydream/contracts",
];
const text = (f) => readFileSync(f, "utf8");
export function inspectSource({ dir, sources, deps }) {
  const icons = new Set();
  for (const file of sources) {
    const src = ts.createSourceFile(file, text(file), ts.ScriptTarget.Latest, true);
    function visit(node) {
      if (ts.isIdentifier(node))
        assert(
          !/^(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|eval|require|Worker|SharedWorker|WebTransport|__DAYDREAM_BRIDGE__)$/.test(
            node.text,
          ),
        );
      if (ts.isCallExpression(node)) assert(node.expression.kind !== ts.SyntaxKind.ImportKeyword);
      if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
        const spec = node.moduleSpecifier?.text;
        if (spec) {
          if (spec === "lucide-react") {
            assert(
              node.importClause?.namedBindings &&
                ts.isNamedImports(node.importClause.namedBindings) &&
                !node.importClause.name,
            );
            for (const binding of node.importClause.namedBindings.elements)
              icons.add((binding.propertyName ?? binding.name).text);
          } else if (spec.startsWith("./"))
            assert(
              resolve(dir, spec).startsWith(dir + sep) &&
                !spec.includes("..") &&
                !spec.includes("node_modules"),
            );
          else assert(shared.includes(spec) || deps.includes(spec));
        }
      }
      ts.forEachChild(node, visit);
    }
    visit(src);
  }
  return icons;
}
export async function compileBox(box) {
  const { dir, sources } = box;
  const icons = inspectSource(box);
  const { build } = fromWeb("esbuild");
  const lucide = fromWeb
    .resolve("lucide-react")
    .replace(/[\\/]cjs[\\/]lucide-react.js$/, "/esm/lucide-react.js");
  const result = await build({
    entryPoints: [join(dir, "index.tsx")],
    bundle: true,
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
            if (shared.includes(args.path)) return { path: args.path, namespace: "shared" };
            if (args.path === "lucide-react") return { path: lucide };
          });
          ctx.onLoad({ filter: /.*/, namespace: "shared" }, ({ path }) => {
            const names = Object.keys(fromWeb(path)).filter(
              (n) => /^[A-Za-z_$][\w$]*$/.test(n) && n !== "default",
            );
            return {
              contents: `const lib=globalThis.__runtime[${JSON.stringify(path)}];export default lib;export const {${names.join(",")}}=lib`,
            };
          });
          ctx.onLoad({ filter: /lucide-react\.js$/ }, ({ path }) => {
            if (realpathSync(path) !== realpathSync(lucide)) return;
            const index = text(lucide);
            return {
              contents: [...icons]
                .map((name) => {
                  const line = index
                    .split("\n")
                    .find(
                      (line) =>
                        line.includes(`default as ${name},`) ||
                        line.includes(`default as ${name} }`),
                    );
                  assert(line?.includes("./icons/"));
                  return `export {default as ${name}} from ${line.split(" from ")[1]}`;
                })
                .join("\n"),
            };
          });
          ctx.onLoad({ filter: /.*/, namespace: "file" }, ({ path }) => {
            const real = realpathSync(path);
            assert(
              real.startsWith(dir + sep) ||
                (real.startsWith(resolve("node_modules/.pnpm") + sep) &&
                  real.includes("lucide-react")),
            );
          });
        },
      },
    ],
  });
  assert.equal(result.outputFiles.length, 1);
  const [out] = Object.values(result.metafile.outputs);
  assert(
    out.exports.includes("default") &&
      !out.imports.length &&
      Object.entries(out.inputs).filter(([k, v]) => k.includes("/icons/") && v.bytesInOutput)
        .length < 100,
  );
  const code = result.outputFiles[0].text;
  assert(
    !/\b(?:fetch|XMLHttpRequest|WebSocket|WebTransport|EventSource|sendBeacon|import)\s*\(/.test(
      code,
    ),
  );
  const { compile } = fromWeb("@tailwindcss/node");
  const compiler = await compile(
    `@import "tailwindcss/theme.css";\n@import "tailwindcss/preflight.css";\n@import "tailwindcss/utilities.css";\n${text("packages/ui/src/theme.css")}`,
    { base: web, onDependency: () => {} },
  );
  const tokens = new Set();
  for (const f of [
    ...sources,
    ...["icons", "overlays", "primitives"].map((n) => resolve("packages/ui/src", `${n}.tsx`)),
  ]) {
    for (const word of text(f).split(/[\s"'\x60{};<>]+/))
      if (word.length < 160 && !/url\(/i.test(word)) tokens.add(word);
  }
  const css = `${compiler.build([...tokens])}\n:root{--dh-safe-top:env(safe-area-inset-top,0px);--dh-safe-right:env(safe-area-inset-right,0px);--dh-capsule-safe-top:calc(var(--dh-safe-top) + 52px);--dh-capsule-safe-right:calc(var(--dh-safe-right) + 148px)}`;
  const style = join(dir, "style.css");
  const custom = existsSync(style) ? text(style) : "";
  assert(!/@import|url\s*\(/i.test(custom));
  return { inputs: Object.keys(result.metafile.inputs), code, css: `${css}\n${custom}` };
}
