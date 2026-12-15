import assert from "node:assert/strict";
import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, extname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { sourceFile } from "./box-policy.mjs";
import {
  SAFE_AREA_CSS,
  assertNoExternalCssDirectives,
  guardSource,
  guardSources,
} from "./check-guards.mjs";

const emoji = /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20E3|\uFE0F/u;
const safeArea = SAFE_AREA_CSS;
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
const FORBIDDEN_APIS = new Set([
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
const ALWAYS_FORBIDDEN_PROPS = new Set([
  "sendBeacon",
  "__DAYDREAM_BRIDGE__",
  "constructor",
  "defaultView",
  "contentWindow",
]);
const GLOBAL_ROOTS = new Set(["globalThis", "window", "self", "frames", "top", "parent"]);
const BANNED_ROOTS = new Set(["frames", "top", "parent"]);
const SAFE_GLOBAL_PROPS = new Set([
  "addEventListener",
  "removeEventListener",
  "innerWidth",
  "innerHeight",
  "matchMedia",
  "setTimeout",
  "clearTimeout",
  "setInterval",
  "clearInterval",
  "requestAnimationFrame",
  "cancelAnimationFrame",
  "devicePixelRatio",
  "getComputedStyle",
  "navigator",
  "document",
  "crypto",
  "URL",
  "Blob",
  "TextEncoder",
  "TextDecoder",
  "AbortController",
  "AbortSignal",
  "CustomEvent",
  "performance",
  "queueMicrotask",
  "structuredClone",
  "atob",
  "btoa",
  "firstTheme",
  "share",
]);
const SHARED_RUNTIME_SPECS = new Set([
  "react",
  "react-dom",
  "react/jsx-runtime",
  "@daydream/ui",
  "@daydream/sdk",
  "@daydream/sdk/react",
  "@daydream/contracts",
]);
const REFLECT_TRAPS = new Set([
  "get",
  "apply",
  "getOwnPropertyDescriptor",
  "getOwnPropertyDescriptors",
]);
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

export function packageRoot(spec) {
  assert(
    typeof spec === "string" &&
      spec.length > 0 &&
      !/[\\?#]|\.\./.test(spec) &&
      !spec.startsWith("/"),
  );
  if (spec.startsWith("@")) {
    const parts = spec.split("/");
    assert(parts.length >= 2 && parts[0].length > 1 && parts[1].length > 0);
    return `${parts[0]}/${parts[1]}`;
  }
  return spec.split("/")[0];
}

export function inspectBundleAst(code, filename, { compiled = false } = {}) {
  const fail = () => {
    throw Error(`[FORBIDDEN_API] ${filename}`);
  };
  if (emoji.test(code)) throw Error(`[ZERO-EMOJI] ${filename}`);
  const scriptKind = compiled
    ? ts.ScriptKind.JS
    : extname(filename) === ".tsx"
      ? ts.ScriptKind.TSX
      : extname(filename) === ".ts"
        ? ts.ScriptKind.TS
        : extname(filename) === ".jsx"
          ? ts.ScriptKind.JSX
          : ts.ScriptKind.JS;
  const ast = ts.createSourceFile(filename, code, ts.ScriptTarget.Latest, true, scriptKind);
  assert.equal(ast.parseDiagnostics.length, 0, `[SYNTAX] ${filename}`);
  function unwrap(node) {
    let current = node;
    while (
      current &&
      (ts.isParenthesizedExpression(current) ||
        ts.isAsExpression(current) ||
        ts.isSatisfiesExpression(current) ||
        ts.isTypeAssertionExpression(current) ||
        ts.isNonNullExpression(current))
    )
      current = current.expression;
    return current;
  }
  const STATIC_VALUE_LIMIT = 16;
  const STATIC_LENGTH_LIMIT = 128;
  const STATIC_DEPTH_LIMIT = 16;
  const bindingStrings = new Map();
  const overflowBindings = new Set();
  const forbiddenBindings = new Set();
  function addBindingValues(name, values) {
    if (!values?.size) return false;
    for (const value of values) {
      if (typeof value === "string" && isForbiddenKeyName(value)) forbiddenBindings.add(name);
    }
    let set = bindingStrings.get(name);
    if (!set) {
      set = new Set();
      bindingStrings.set(name, set);
    }
    let changed = false;
    for (const value of values) {
      if (typeof value !== "string" || value.length > STATIC_LENGTH_LIMIT) {
        overflowBindings.add(name);
        return changed;
      }
      if (set.has(value)) continue;
      if (set.size >= STATIC_VALUE_LIMIT) {
        overflowBindings.add(name);
        return changed;
      }
      set.add(value);
      changed = true;
    }
    return changed;
  }
  function concatStaticValues(left, right) {
    if (!left || !right) return undefined;
    const result = new Set();
    for (const a of left)
      for (const b of right) {
        if (typeof a !== "string" || typeof b !== "string") return undefined;
        const value = a + b;
        if (value.length > STATIC_LENGTH_LIMIT) return undefined;
        if (!result.has(value) && result.size >= STATIC_VALUE_LIMIT) return undefined;
        result.add(value);
      }
    return result;
  }
  function unionStaticValues(left, right) {
    if (!left || !right) return undefined;
    const result = new Set();
    for (const value of [...left, ...right]) {
      if (!result.has(value) && result.size >= STATIC_VALUE_LIMIT) return undefined;
      result.add(value);
    }
    return result;
  }
  function evalStaticStrings(input, depth = 0) {
    if (!input || depth > STATIC_DEPTH_LIMIT) return undefined;
    const v = unwrap(input);
    if (!v) return undefined;
    if (ts.isStringLiteralLike(v)) return new Set([v.text]);
    if (ts.isIdentifier(v)) {
      if (forbiddenBindings.has(v.text)) return new Set(["constructor"]);
      if (overflowBindings.has(v.text)) return undefined;
      const values = bindingStrings.get(v.text);
      return values ? new Set(values) : undefined;
    }
    if (ts.isBinaryExpression(v)) {
      if (v.operatorToken.kind === ts.SyntaxKind.PlusToken)
        return concatStaticValues(
          evalStaticStrings(v.left, depth + 1),
          evalStaticStrings(v.right, depth + 1),
        );
      if (v.operatorToken.kind === ts.SyntaxKind.CommaToken)
        return evalStaticStrings(v.right, depth + 1);
      return undefined;
    }
    if (ts.isTemplateExpression(v)) {
      let result = new Set([v.head.text]);
      for (const span of v.templateSpans) {
        result = concatStaticValues(result, evalStaticStrings(span.expression, depth + 1));
        if (!result) return undefined;
        result = concatStaticValues(result, new Set([span.literal.text]));
        if (!result) return undefined;
      }
      return result;
    }
    if (ts.isConditionalExpression(v)) {
      const whenTrue = evalStaticStrings(v.whenTrue, depth + 1);
      const whenFalse = evalStaticStrings(v.whenFalse, depth + 1);
      return unionStaticValues(whenTrue, whenFalse);
    }
    if (ts.isCallExpression(v)) {
      const callee = unwrap(v.expression);
      if (!ts.isPropertyAccessExpression(callee)) return undefined;
      if (callee.name.text === "concat") {
        let values = evalStaticStrings(callee.expression, depth + 1);
        if (!values) return undefined;
        for (const argument of v.arguments) {
          if (ts.isSpreadElement(argument)) return undefined;
          values = concatStaticValues(values, evalStaticStrings(argument, depth + 1));
          if (!values) return undefined;
        }
        return values;
      }
      if (callee.name.text === "join") {
        const array = unwrap(callee.expression);
        if (!array || !ts.isArrayLiteralExpression(array)) return undefined;
        let separator = new Set([","]);
        if (v.arguments.length > 0) {
          if (v.arguments.length > 1 || ts.isSpreadElement(v.arguments[0])) return undefined;
          separator = evalStaticStrings(v.arguments[0], depth + 1);
          if (!separator) return undefined;
        }
        let result = new Set([""]);
        for (const [index, element] of array.elements.entries()) {
          if (ts.isSpreadElement(element) || ts.isOmittedExpression(element)) return undefined;
          if (index > 0) {
            result = concatStaticValues(result, separator);
            if (!result) return undefined;
          }
          result = concatStaticValues(result, evalStaticStrings(element, depth + 1));
          if (!result) return undefined;
        }
        return result;
      }
      return undefined;
    }
    return undefined;
  }
  function collectBindingStrings() {
    for (let round = 0; round < 8; round++) {
      let changed = false;
      function scan(node) {
        if (ts.isVariableDeclaration(node) && node.initializer && ts.isIdentifier(node.name)) {
          if (addBindingValues(node.name.text, evalStaticStrings(node.initializer))) changed = true;
        }
        if (ts.isBinaryExpression(node)) {
          const left = unwrap(node.left);
          if (left && ts.isIdentifier(left)) {
            if (node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
              if (addBindingValues(left.text, evalStaticStrings(node.right))) changed = true;
            } else if (node.operatorToken.kind === ts.SyntaxKind.PlusEqualsToken) {
              const current = bindingStrings.get(left.text);
              if (current) {
                const right = evalStaticStrings(node.right);
                if (addBindingValues(left.text, concatStaticValues(new Set(current), right)))
                  changed = true;
              }
            }
          }
        }
        ts.forEachChild(node, scan);
      }
      scan(ast);
      if (!changed) break;
    }
  }
  function isForbiddenKeyName(name) {
    return ALWAYS_FORBIDDEN_PROPS.has(name) || FORBIDDEN_APIS.has(name);
  }
  function containsForbiddenStringLiteral(input) {
    let found = false;
    function scan(node) {
      if (found) return;
      if (
        (ts.isStringLiteralLike(node) || ts.isTemplateLiteralToken(node)) &&
        ALWAYS_FORBIDDEN_PROPS.has(node.text)
      ) {
        found = true;
        return;
      }
      ts.forEachChild(node, scan);
    }
    if (input) scan(input);
    return found;
  }
  function insideType(node) {
    let child = node;
    for (let current = node.parent; current; child = current, current = current.parent) {
      if (ts.isExpressionWithTypeArguments(current) && current.expression === child) continue;
      if (ts.isTypeNode(current) || ts.isTypeElement(current)) return true;
    }
    return false;
  }
  function isDeclarationName(node) {
    const parent = node.parent;
    if (!parent) return false;
    return (
      parent.name === node &&
      (ts.isVariableDeclaration(parent) ||
        ts.isParameter(parent) ||
        ts.isFunctionDeclaration(parent) ||
        ts.isFunctionExpression(parent) ||
        ts.isClassDeclaration(parent) ||
        ts.isClassExpression(parent) ||
        ts.isInterfaceDeclaration(parent) ||
        ts.isTypeAliasDeclaration(parent) ||
        ts.isEnumDeclaration(parent) ||
        ts.isEnumMember(parent) ||
        ts.isModuleDeclaration(parent) ||
        ts.isImportClause(parent) ||
        ts.isImportSpecifier(parent) ||
        ts.isImportEqualsDeclaration(parent) ||
        ts.isNamespaceImport(parent) ||
        ts.isExportSpecifier(parent) ||
        ts.isPropertySignature(parent) ||
        ts.isMethodSignature(parent) ||
        ts.isPropertyDeclaration(parent) ||
        ts.isGetAccessorDeclaration(parent) ||
        ts.isSetAccessorDeclaration(parent) ||
        ts.isBindingElement(parent) ||
        ts.isTypeParameterDeclaration(parent))
    );
  }
  function excludedGlobalIdentifier(node) {
    const parent = node.parent;
    if (!parent) return true;
    if (ts.isPropertyAccessExpression(parent) && parent.name === node) return true;
    if (ts.isPropertyAssignment(parent) && parent.name === node) return true;
    if (ts.isMethodDeclaration(parent) && parent.name === node) return true;
    if (insideType(node) || isDeclarationName(node)) return true;
    return false;
  }
  function allowedForbiddenIdentifier(node) {
    if (insideType(node)) return true;
    const parent = node.parent;
    if (!parent) return false;
    if (ts.isPropertyAccessExpression(parent) && parent.name === node) {
      const receiver = unwrap(parent.expression);
      return !(ts.isIdentifier(receiver) && GLOBAL_ROOTS.has(receiver.text));
    }
    if (ts.isPropertyAssignment(parent) && parent.name === node) return true;
    if (ts.isMethodDeclaration(parent) && parent.name === node) return true;
    if (ts.isPropertySignature(parent) && parent.name === node) return true;
    if (ts.isMethodSignature(parent) && parent.name === node) return true;
    if (ts.isPropertyDeclaration(parent) && parent.name === node) return true;
    return false;
  }
  function scanTrap(root) {
    function scan(node) {
      if (ts.isIdentifier(node)) {
        if (GLOBAL_ROOTS.has(node.text) && !excludedGlobalIdentifier(node)) fail();
        const parent = node.parent;
        if (
          parent &&
          ((ts.isPropertyAccessExpression(parent) && parent.name === node) ||
            (ts.isPropertyAssignment(parent) && parent.name === node) ||
            (ts.isShorthandPropertyAssignment(parent) && parent.name === node) ||
            (ts.isElementAccessExpression(parent) && parent.argumentExpression === node))
        ) {
          if (
            FORBIDDEN_APIS.has(node.text) ||
            ALWAYS_FORBIDDEN_PROPS.has(node.text) ||
            !SAFE_GLOBAL_PROPS.has(node.text)
          )
            fail();
        }
      }
      if (ts.isStringLiteralLike(node)) {
        if (
          FORBIDDEN_APIS.has(node.text) ||
          ALWAYS_FORBIDDEN_PROPS.has(node.text) ||
          !SAFE_GLOBAL_PROPS.has(node.text)
        )
          fail();
      }
      ts.forEachChild(node, scan);
    }
    scan(root);
  }
  function checkReflectTrap(node) {
    let callee = unwrap(node.expression);
    let wrapped = false;
    for (;;) {
      if (ts.isBinaryExpression(callee) && callee.operatorToken.kind === ts.SyntaxKind.CommaToken) {
        callee = unwrap(callee.right);
        wrapped = true;
        continue;
      }
      if (
        ts.isPropertyAccessExpression(callee) &&
        ["call", "apply", "bind"].includes(callee.name.text)
      ) {
        callee = unwrap(callee.expression);
        wrapped = true;
        continue;
      }
      break;
    }
    let owner;
    let methods;
    if (ts.isPropertyAccessExpression(callee)) {
      owner = unwrap(callee.expression);
      methods = new Set([callee.name.text]);
    } else if (ts.isElementAccessExpression(callee)) {
      owner = unwrap(callee.expression);
      const evaluated = evalStaticStrings(unwrap(callee.argumentExpression));
      if (!evaluated) {
        if (
          owner &&
          ts.isIdentifier(owner) &&
          (owner.text === "Reflect" || owner.text === "Object")
        )
          fail();
        return;
      }
      methods = evaluated;
    }
    if (
      !owner ||
      !ts.isIdentifier(owner) ||
      (owner.text !== "Reflect" && owner.text !== "Object") ||
      !methods
    )
      return;
    const traps = [...methods].filter((method) => REFLECT_TRAPS.has(method));
    if (traps.length === 0) return;
    for (const argument of node.arguments) {
      scanTrap(ts.isSpreadElement(argument) ? argument.expression : argument);
    }
    if (
      !wrapped &&
      traps.some((method) => method === "get" || method === "getOwnPropertyDescriptor")
    ) {
      const keyArgument = node.arguments[1];
      if (keyArgument) {
        const keyNode = unwrap(
          ts.isSpreadElement(keyArgument) ? keyArgument.expression : keyArgument,
        );
        const keys = evalStaticStrings(keyNode);
        if (!keys || keys.size === 0) fail();
        for (const key of keys) if (!SAFE_GLOBAL_PROPS.has(key)) fail();
      }
    }
  }
  function visit(node) {
    if (ts.isCallExpression(node)) {
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword) fail();
      checkReflectTrap(node);
    }
    if (ts.isPropertyAccessExpression(node) && ALWAYS_FORBIDDEN_PROPS.has(node.name.text)) fail();
    if (ts.isElementAccessExpression(node)) {
      const argument = node.argumentExpression;
      if (containsForbiddenStringLiteral(argument)) fail();
      const names = evalStaticStrings(unwrap(argument));
      if (names) {
        for (const name of names) if (isForbiddenKeyName(name)) fail();
      }
      const receiver = unwrap(node.expression);
      if (ts.isIdentifier(receiver) && GLOBAL_ROOTS.has(receiver.text)) fail();
    }
    if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)) {
      const bound = node.propertyName ?? node.name;
      if (bound && ts.isComputedPropertyName(bound)) {
        const expression = unwrap(bound.expression);
        if (containsForbiddenStringLiteral(expression)) fail();
        const names = evalStaticStrings(expression);
        if (names) {
          for (const name of names) if (isForbiddenKeyName(name)) fail();
        }
      } else if (bound && (ts.isIdentifier(bound) || ts.isStringLiteralLike(bound))) {
        if (isForbiddenKeyName(bound.text)) fail();
      }
    }
    if (ts.isIdentifier(node)) {
      if (GLOBAL_ROOTS.has(node.text) && !excludedGlobalIdentifier(node)) {
        if (BANNED_ROOTS.has(node.text)) fail();
        const parent = node.parent;
        if (!parent || !ts.isPropertyAccessExpression(parent) || parent.expression !== node) fail();
        const propName = parent.name.text;
        if (compiled && node.text === "globalThis" && propName === "__runtime") {
          const access = parent.parent;
          const allowed =
            access &&
            ((ts.isElementAccessExpression(access) &&
              access.expression === parent &&
              ts.isStringLiteral(access.argumentExpression) &&
              SHARED_RUNTIME_SPECS.has(access.argumentExpression.text)) ||
              (ts.isPropertyAccessExpression(access) &&
                access.expression === parent &&
                SHARED_RUNTIME_SPECS.has(access.name.text)));
          if (!allowed) fail();
        } else if (!SAFE_GLOBAL_PROPS.has(propName)) {
          fail();
        }
      }
      if (FORBIDDEN_APIS.has(node.text) && !allowedForbiddenIdentifier(node)) fail();
    }
    if ((ts.isStringLiteralLike(node) || ts.isTemplateLiteralToken(node)) && emoji.test(node.text))
      throw Error(`[ZERO-EMOJI] ${filename}`);
    ts.forEachChild(node, visit);
  }
  collectBindingStrings();
  visit(ast);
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
  for (const [file, raw] of texts) {
    if (file.endsWith(".css")) assertNoExternalCssDirectives(raw, file);
  }
  // Check all declarations before minification with the same project-wide
  // token definitions and compiler used by the standalone guards.
  const buildStyles = guardSources([...texts, ...ui, ["safe-area.css", safeArea]]);
  for (const [file, raw] of texts) {
    if (file.endsWith(".json") || file.endsWith(".css")) continue;
    inspectBundleAst(raw, file, { compiled: false });
    const src = ts.createSourceFile(file, raw, ts.ScriptTarget.Latest, true);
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
          else assert(shared.includes(spec) || deps.includes(packageRoot(spec)));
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
export async function compileBox(box, options = {}) {
  const { dir } = box;
  // Only feed the exact bytes inspected above to the bundler and CSS generator.
  const { icons, modules, texts, buildStyles } = checkedInputs(box);
  const depsRoot = options.depsRoot ?? join(dir, "node_modules");
  const depsStoreRoot = options.depsStoreRoot ?? join(depsRoot, ".pnpm");
  const allowedDepsRoots = [depsRoot, depsStoreRoot]
    .filter((path) => existsSync(path))
    .map((path) => realpathSync(path));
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
    nodePaths: box.deps.length && existsSync(depsRoot) ? [depsRoot] : [],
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
            if (args.kind === "url-token" && /^#[a-z_][\w:.-]*$/i.test(args.path))
              return { path: args.path, external: true };

            if (shared.includes(args.path)) return { path: args.path, namespace: "shared" };
            if (args.path === "@fluentui/react-icons") return { path: join(iconRoot, "index.js") };
            if (
              args.path === "../utils/createFluentIcon.js" &&
              args.importer.startsWith(iconRoot + sep)
            )
              return { path: "factory", namespace: "fluent" };
            if (modules.has(args.importer)) assert(box.deps.includes(packageRoot(args.path)));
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
            const stat = lstatSync(real);
            const icon =
              real === path &&
              stat.isFile() &&
              real.startsWith(iconRoot + sep) &&
              iconRoot.startsWith(join(workspace, "node_modules/.pnpm") + sep);
            const inDeps =
              box.deps.length > 0 &&
              allowedDepsRoots.some((root) => real.startsWith(root + sep)) &&
              stat.isFile() &&
              stat.nlink === 1;
            assert(icon || inDeps);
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
            const realText = decode(bytes);
            if (extname(real) === ".css") {
              assertNoExternalCssDirectives(realText, real);
            }
            guardSource(real, realText);
            if (!icon && ["js", "jsx", "ts", "tsx"].includes(loader))
              inspectBundleAst(realText, real, { compiled: false });
            return { contents: bytes, loader, resolveDir: dirname(real) };
          });
        },
      },
    ],
  });
  const out = result.metafile.outputs["entry.js"];
  const js = result.outputFiles.find((file) => file.path === resolve("entry.js"));
  const cssFile = result.outputFiles.find((file) => file.path === resolve("entry.css"));
  assert(js && result.outputFiles.length === (cssFile ? 2 : 1));
  if (cssFile)
    assert(
      result.metafile.outputs["entry.css"].imports.every(
        (item) => item.kind === "url-token" && /^#[a-z_][\w:.-]*$/i.test(item.path),
      ),
    );
  assert(
    out.exports.includes("default") &&
      !out.imports.length &&
      Object.entries(out.inputs).filter(([k, v]) => k.includes("/icons/") && v.bytesInOutput)
        .length < 100,
    "入口必须默认导出且不得包含外部导入或超过 100 个图标",
  );
  const code = js.text;
  inspectBundleAst(code, "entry.js", { compiled: true });
  const css = `${generated}\n${safeArea}`;
  const inputs = Object.keys(result.metafile.inputs);
  const style = join(dir, "style.css");
  const custom = inputs.some((file) => resolve(file) === style) ? "" : (texts.get(style) ?? "");
  const cssOut = `${css}\n${cssFile?.text ?? ""}${custom}`;
  assert(Buffer.byteLength(code) <= 786432 && Buffer.byteLength(cssOut) <= 262144);
  return { inputs, code, css: cssOut };
}
