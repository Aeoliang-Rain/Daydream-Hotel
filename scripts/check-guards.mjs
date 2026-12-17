import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { join, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";
import { safeBox, sourceFile, starter } from "./box-policy.mjs";

const emoji = /\p{Extended_Pictographic}|\p{Regional_Indicator}|\p{Emoji_Modifier}|\u20E3|\uFE0F/u;
const color =
  /(?:^|[^\w])#(?:[a-f0-9]{3,4}|[a-f0-9]{6}|[a-f0-9]{8})(?![\w-])|\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color|color-mix|light-dark)\s*\(/i;
// CSS names and DOM style keys enter the same policy. Keep custom property
// spelling intact: --ink and --Ink are independent, case-sensitive definitions.
const logicalSides = {
  before: "block-start",
  after: "block-end",
  start: "inline-start",
  end: "inline-end",
};
function normalize(key) {
  if (key.startsWith("--")) return key;
  const name = key.includes("-")
    ? key
    : key.replace(/([A-Z]+)([A-Z][a-z])/g, "$1-$2").replace(/([a-z\d])([A-Z])/g, "$1-$2");
  return name
    .trim()
    .toLowerCase()
    .replace(/^-?(?:webkit|moz|ms|o|epub|khtml)-/, "")
    .replace(/^border-(before|after|start|end)(?=-|$)(?!-(?:start|end)-radius)/, (_, side) =>
      "border-".concat(logicalSides[side]),
    );
}
const dimension =
  /^(?:font(?:-(?:family|size(?:-delta|-adjust)?|weight|style|stretch|variant))?|line-height|border-(?:[\w-]+-)?radius|border-radius(?:-topright|-topleft|-bottomright|-bottomleft))$/;
const shadow = /^(?:box|text)-shadow$/;
const shorthand =
  /^(?:background(?:-image)?|border(?:-(?:top|right|bottom|left|(?:inline|block)(?:-start|-end)?|image(?:-source)?))?|outline|(?:(?:column|row)-)?rule|text-(?:decoration|emphasis|stroke|fill)|tap-highlight|caret|fill|stroke|(?:backdrop-)?filter|mask(?:-[\w-]+)?)$/;
const colorProperty = /(?:^|-)colors?$/;
const maskComponent =
  /^(?:alpha|luminance|match-source|add|subtract|intersect|exclude|(?:source|destination)-(?:over|in|out|atop)|xor|clear|copy|no-clip|(?:fill|stroke|view)-box|repeat-[xy]|space|round)$/i;
const emphasisComponent = /^(?:filled|open|dot|double-circle|triangle|sesame)$/i;
function controlled(key) {
  if (!key) return false;
  const prop = normalize(key);
  return (
    prop.startsWith("--") ||
    dimension.test(prop) ||
    shadow.test(prop) ||
    colorProperty.test(prop) ||
    shorthand.test(prop)
  );
}
// Resolve through the host's locked dependencies, never through a miniapp.
const fromWeb = createRequire(new URL("../apps/web/package.json", import.meta.url));
const { parse } = createRequire(fromWeb.resolve("vite"))("postcss");
const { tokens } = createRequire(fromWeb.resolve("@fluentui/react-components"))(
  "@fluentui/react-theme",
);
const fluent = new Set(Object.keys(tokens).map((name) => `--${name}`));
const host = new Map();
const theme = readFileSync(new URL("../packages/ui/src/theme.css", import.meta.url), "utf8");
parse(theme).walkDecls(/^--/, ({ prop, value }) => {
  const target = /^var\((--[\w-]+)\)$/.exec(value)?.[1];
  if (fluent.has(target)) host.set(prop, target);
});
// Derive short names only for tokens present in the locked Fluent theme.
for (const name of fluent) {
  const size = /^--fontSizeBase(\d+)$/.exec(name)?.[1];
  if (name.startsWith("--color")) {
    const alias = `--fui-${normalize(name.slice(2))}`;
    host.set(alias, name);
    host.set(alias.replace(/([a-z])(\d+)/g, "$1-$2"), name);
  }
  if (size) host.set(`--fui-font-size-${size}`, name);
}
const { Scanner } = createRequire(fromWeb.resolve("@tailwindcss/vite"))("@tailwindcss/oxide");
const tailwind = fromWeb("@tailwindcss/node");
const compilerOptions = {
  base: fileURLToPath(new URL("../apps/web/", import.meta.url)),
  onDependency() {},
};
const sheet = `@import "tailwindcss/theme.css";\n@import "tailwindcss/preflight.css";\n@import "tailwindcss/utilities.css";\n${theme}`;
const design = await tailwind.__unstable__loadDesignSystem(sheet, compilerOptions);
const paint =
  /^(?:transparent|currentcolor|accentcolor|accentcolortext|activetext|buttonborder|buttonface|buttontext|canvas|canvastext|field|fieldtext|graytext|highlight|highlighttext|linktext|mark|marktext|selecteditem|selecteditemtext|visitedtext)$/i;
const vector = /url\(\s*(["']?)#[a-z_][\w:.-]*\1\s*\)/gi;
const paintFunction = /\b(?:(?:repeating-)?(?:linear|radial|conic)-gradient|drop-shadow)\s*\(/i;
const component =
  /^(?:none|auto|hidden|dotted|dashed|solid|double|groove|ridge|inset|outset|thin|medium|thick|underline|overline|line-through|wavy|to|at|left|right|top|bottom|center|circle|ellipse|from|(?:closest|farthest)-(?:side|corner)|(?:repeating-)?(?:linear|radial|conic)-gradient|drop-shadow|no-repeat|repeat|cover|contain|scroll|fixed|(?:padding|content|border)-box|env|safe-area-inset-(?:top|bottom|left|right)|[+*-]|calc|clamp|min|max|[+-]?(?:\d+\.?\d*|\.\d+)(?:px|r?em|%|v[hw]|deg|turn|rad|grad)?)$/i;

function cssText(value) {
  return value
    .replace(/\r\n?|\f/g, "\n")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\\([a-f\d]{1,6})\s?|\\([^\r\n])/gi, (_, hex, char) =>
      hex ? String.fromCodePoint(Number.parseInt(hex, 16)) : char,
    );
}
function safeCssText(value, fail) {
  try {
    return cssText(value);
  } catch {
    fail("USE-TOKEN");
  }
}
function checkCssPropertyName(decoded, fail) {
  if (!decoded.startsWith("--") && !/^-?[A-Za-z][A-Za-z0-9-]*$/.test(decoded)) fail("USE-TOKEN");
}

export function assertNoExternalCssDirectives(raw, filename = "style.css") {
  let decoded;
  try {
    decoded = cssText(raw);
  } catch {
    throw Error(`[USE-TOKEN] ${filename}`);
  }
  for (const text of [raw, decoded]) {
    if (/@import/i.test(text)) throw Error(`[CSS-IMPORT] ${filename}`);
    if (/\burl\s*\(/i.test(text.replace(vector, ""))) throw Error(`[CSS-URL] ${filename}`);
  }
}

// Accept color-bearing shorthands by their non-color components. No color name
// (including future additions to CSS) is a valid substitute for a paint token.
function tokenStyle(key, value, valid) {
  if (/^(?:inherit|initial|unset)$/i.test(value)) return true;
  if (value.includes("@")) return false;
  const allowPaint = !dimension.test(key) && !shadow.test(key);
  const parts = substitute(value, (name) => valid(name, allowPaint), allowPaint);
  if (parts === undefined) return false;
  if (shadow.test(key)) return /^(?:none|@(?:\s*,\s*@)*)$/i.test(parts);
  if (/^(?:backdrop-)?filter$/.test(key)) {
    if (paintFunction.test(parts)) return false;
    return /^(?:none|(?:(?:blur|brightness|contrast|grayscale|hue-rotate|invert|opacity|saturate|sepia)\([^()]*\)\s*)+)$/i.test(
      parts,
    );
  }
  if (parts === "@") return true;
  if (key === "font") return /^(?:@\s+)*@(?:\s*\/\s*@)?\s+@$/.test(parts);
  if (dimension.test(key)) return false;
  if (/^(?:fill|stroke)$/.test(key) && parts.replace(vector, "@") === "@") return true;
  if (
    (/^(?:fill|stroke)$/.test(key) || colorProperty.test(key)) &&
    !/^(?:border|scrollbar).*colors?$/.test(key)
  )
    return (
      paint.test(parts) ||
      (parts === "none" && /^(?:fill|stroke)$/.test(key)) ||
      (/^auto$/i.test(parts) && /^(?:accent|caret)-color$/.test(key))
    );
  const words = parts.split(/[\s,()/]+/).filter(Boolean);
  return (
    words.length > 0 &&
    words.every(
      (word) =>
        word === "@" ||
        paint.test(word) ||
        component.test(word) ||
        (key.startsWith("mask") && maskComponent.test(word)) ||
        (key === "text-emphasis" && emphasisComponent.test(word)),
    )
  );
}
// Consume each complete var(), including every nested fallback. Never collapse
// a name to a token placeholder before its definition has been verified.
function substitute(value, valid, allowPaint, depth = 0) {
  if (depth > 64) return;
  const start = /\bvar\s*\(\s*(--[\w-]+)\s*/gi;
  let parts = "";
  let offset = 0;
  for (let match = start.exec(value); match; match = start.exec(value)) {
    if (!valid(match[1])) return;
    let end = start.lastIndex;
    if (value[end] === ",") {
      const begin = ++end;
      let level = 1;
      for (; end < value.length; end++) {
        if (value[end] === "(") level++;
        if (value[end] === ")" && --level === 0) break;
      }
      const fallback = value.slice(begin, end).trim();
      if (
        !(allowPaint && paint.test(fallback)) &&
        substitute(fallback, valid, allowPaint, depth + 1) !== "@"
      )
        return;
    }
    if (value[end] !== ")") return;
    parts += `${value.slice(offset, match.index)}@`;
    offset = end + 1;
    start.lastIndex = offset;
  }
  return parts + value.slice(offset);
}

function styles() {
  const definitions = new Map();
  const uses = [];
  function record(key, value, fail, generated = false) {
    const decodedKey = safeCssText(key, fail).trim();
    // The compiler owns these variables. A source write could change the
    // meaning of a different utility, even when it contains no var() itself.
    if (!generated && decodedKey.startsWith("--tw-")) fail("USE-TOKEN");
    const prop = normalize(decodedKey);
    const cssProp = decodedKey.toLowerCase();
    const raw =
      value === undefined
        ? undefined
        : safeCssText(value, fail)
            .replace(/\s*!important\s*$/i, "")
            .trim();
    if (decodedKey.startsWith("--")) {
      if (!definitions.has(decodedKey)) definitions.set(decodedKey, []);
      definitions.get(decodedKey).push({ raw, fail });
    } else if (controlled(prop) || controlled(cssProp) || (raw && paintFunction.test(raw))) {
      uses.push({ prop: controlled(prop) ? prop : normalize(cssProp), raw, fail });
    }
  }
  function register(rule, fail) {
    const key = safeCssText(rule.params, fail).trim();
    if (
      !/^--[\w-]+$/.test(key) ||
      fluent.has(key) ||
      host.has(key) ||
      /^--(?:fui|dh|tw)-/i.test(key)
    )
      fail("USE-TOKEN");
    // A missing initial value (even with syntax "*") cannot certify a use.
    // Inheritance never removes the initial branch on a different element.
    const descriptors = (name) =>
      (rule.nodes ?? []).filter(
        (node) =>
          node.type === "decl" && safeCssText(node.prop, fail).trim().toLowerCase() === name,
      );
    const initial = descriptors("initial-value");
    const inherits = descriptors("inherits");
    if (
      !initial.length ||
      !descriptors("syntax").length ||
      !inherits.length ||
      inherits.some(({ value }) => !/^(?:false|true)$/i.test(safeCssText(value, fail).trim()))
    )
      record(key, undefined, fail);
    for (const node of initial) record(key, node.value, fail);
  }
  const candidates = new Map();
  function collect(words, fail) {
    for (const word of words) {
      if (!word || candidates.has(word)) continue;
      candidates.set(word, fail);
      if (!word.includes("[") && !word.includes("(")) continue;
      // Parse variants, importance, underscores, typed values and var() shorthand
      // with the same grammar as the compiler, including literal-only candidates.
      for (const item of design.parseCandidate(word.replace(/^!/, ""))) {
        if (item.kind === "arbitrary") record(cssText(item.property), item.value, fail);
        if (item.kind !== "functional" || item.value?.kind !== "arbitrary") continue;
        const { dataType, value } = item.value;
        const root = item.root;
        if (root === "text") record(dataType === "length" ? "font-size" : "color", value, fail);
        else if (root === "font") record("font-family", value, fail);
        else if (root.startsWith("rounded")) record("border-radius", value, fail);
        else if (root === "shadow")
          record(dataType === "color" || paint.test(value) ? "color" : "box-shadow", value, fail);
        else if (
          /^(?:bg|border|outline|ring|fill|stroke|decoration|accent|caret|from|via|to)$/.test(
            root,
          ) &&
          (dataType === "color" || (!dataType && /^var\(/i.test(value)))
        )
          record("color", value, fail);
      }
    }
  }
  function expandGradientStops(value, depth = 0) {
    if (depth > 8) return undefined;
    const match = /var\(\s*--tw-gradient-via-stops\s*,/.exec(value);
    if (!match) return value;
    const open = value.indexOf("(", match.index);
    if (open === -1) return undefined;
    let level = 0;
    let close = -1;
    for (let i = open; i < value.length; i++) {
      if (value[i] === "(") level++;
      else if (value[i] === ")" && --level === 0) {
        close = i;
        break;
      }
    }
    if (close === -1) return undefined;
    const comma = match.index + match[0].length;
    const inner = expandGradientStops(value.slice(comma, close), depth + 1);
    if (inner === undefined) return undefined;
    return expandGradientStops(
      `${value.slice(0, match.index)}${inner}${value.slice(close + 1)}`,
      depth + 1,
    );
  }
  function utilityVariable(key, value, fail) {
    let v = value;
    const mix =
      /^color-mix\(in oklab, (.+) (?:\d+(?:\.\d+)?%|var\(--tw-(?:(?:inset|drop|text)-)?shadow-alpha\)), transparent\)$/.exec(
        v,
      );
    if (mix) v = mix[1];
    if (
      /^--tw-(?:(?:inset-)?shadow-color|ring(?:-offset)?-color|inset-ring-color|text-shadow-color|drop-shadow-color|gradient-(?:from|via|to))$/.test(
        key,
      )
    ) {
      record("color", v, fail, true);
      return;
    }
    if (key === "--tw-shadow" || key === "--tw-inset-shadow") {
      if (v === "0 0 #0000") return;
      record("box-shadow", v, fail, true);
      return;
    }
    if (key === "--tw-ring-shadow") {
      const match =
        /^var\(--tw-ring-inset,\s*\)\s+0\s+0\s+0\s+(?:calc\([\d.]+(?:px|r?em)?\s*\+\s*var\(--tw-ring-offset-width\)\)|[\d.]+(?:px|r?em)?)\s+var\(--tw-ring-color,\s*([^)]+)\)$/.exec(
          v,
        );
      if (!match) fail("USE-TOKEN");
      record("color", match[1].trim(), fail, true);
      return;
    }
    if (key === "--tw-inset-ring-shadow") {
      const match =
        /^inset\s+0\s+0\s+0\s+[\d.]+(?:px|r?em)?\s+var\(--tw-inset-ring-color,\s*([^)]+)\)$/.exec(
          v,
        );
      if (!match) fail("USE-TOKEN");
      record("color", match[1].trim(), fail, true);
      return;
    }
    if (key === "--tw-ring-offset-shadow") {
      if (
        !/^var\(--tw-ring-inset,\s*\)\s+0\s+0\s+0\s+var\(--tw-ring-offset-width\)\s+var\(--tw-ring-offset-color\)$/.test(
          v,
        )
      )
        fail("USE-TOKEN");
      return;
    }
    if (key === "--tw-gradient-stops" || key === "--tw-gradient-via-stops") {
      const expanded = expandGradientStops(v);
      if (
        expanded === undefined ||
        expanded.split(",").some((segment) => {
          if (!segment.trim()) return true;
          return segment
            .trim()
            .split(/\s+/)
            .some(
              (part) =>
                !/^var\(--tw-gradient-(?:via-stops|position|from|via|to|from-position|via-position|to-position)\)$/.test(
                  part,
                ),
            );
        })
      )
        fail("USE-TOKEN");
      return;
    }
    if (key === "--tw-gradient-position") {
      if (
        !/^(?:to\s+(?:top|bottom|left|right)(?:\s+(?:top|bottom|left|right))?|[+-]?\d+(?:\.\d+)?(?:deg|rad|grad|turn))(?:\s+in\s+(?:oklab|oklch|srgb|hsl|longer\s+hue|shorter\s+hue|increasing\s+hue|decreasing\s+hue))*$/i.test(
          v,
        )
      )
        fail("USE-TOKEN");
      return;
    }
    if (/^--tw-gradient-(?:from|via|to)-position$/.test(key)) {
      if (!/^\d+(?:\.\d+)?(?:%|px|r?em)$/.test(v)) fail("USE-TOKEN");
      return;
    }
    if (
      /^--tw-(?:backdrop-)?(?:blur|brightness|contrast|grayscale|hue-rotate|invert|opacity|saturate|sepia)$/.test(
        key,
      )
    ) {
      if (paintFunction.test(v) || color.test(v)) fail("USE-TOKEN");
      v = v.replace(/var\((--blur-[\w-]+)\)/g, (match, name) => {
        const length = design.theme.get([name]);
        return typeof length === "string" && /^\d+(?:\.\d+)?px$/.test(length) ? length : match;
      });
      record("filter", v, fail, true);
      return;
    }
    if (key === "--tw-drop-shadow-size" || key === "--tw-drop-shadow") {
      v = v.replace(/var\(--tw-drop-shadow-color,\s*(.+)\)\)$/, "$1)");
      record("filter", v, fail, true);
      return;
    }
    if (key === "--tw-font-weight") {
      record("font-weight", v, fail, true);
      return;
    }
    if (key === "--tw-leading") {
      if (/^var\(--leading-(?:tight|snug|normal|relaxed|loose)\)$/.test(v)) return;
      record("line-height", v, fail, true);
      return;
    }
    if (key === "--tw-tracking") {
      if (/^var\(--tracking-(?:tighter|tight|normal|wide|wider|widest)\)$/.test(v)) return;
      fail("USE-TOKEN");
    }
    if (/^--tw-(?:space|divide)-[xy]-reverse$/.test(key)) {
      if (!/^[01]$/.test(v)) fail("USE-TOKEN");
      return;
    }
    if (/^--tw-(?:border|outline)-style$/.test(key)) {
      if (!/^(?:solid|dashed|dotted|double|none|hidden)$/.test(v)) fail("USE-TOKEN");
      return;
    }
    if (key === "--tw-ring-inset") {
      if (!/^(?:inset|initial)$/.test(v)) fail("USE-TOKEN");
      return;
    }
    if (key === "--tw-ring-offset-width") {
      if (!/^\d+(?:\.\d+)?(?:px|r?em)$/.test(v)) fail("USE-TOKEN");
      return;
    }
    if (/^--tw-(?:shadow|inset-shadow|drop-shadow)-alpha$/.test(key)) {
      if (!/^\d+(?:\.\d+)?%$/.test(v)) fail("USE-TOKEN");
      return;
    }
    if (
      /^--tw-(?:ordinal|slashed-zero|numeric-figure|numeric-spacing|numeric-fraction)$/.test(key)
    ) {
      if (
        !/^(?:initial|ordinal|slashed-zero|lining-nums|oldstyle-nums|proportional-nums|tabular-nums|diagonal-fractions|stacked-fractions)$/.test(
          v,
        )
      )
        fail("USE-TOKEN");
      return;
    }
    if (/^--tw-(?:translate|scale|rotate|skew)(?:-[xyz])?$/.test(key)) {
      if (
        color.test(v) ||
        paintFunction.test(v) ||
        /\burl\s*\(/i.test(v) ||
        !/^[0-9a-zA-Z.%+\-*/(),\s]+$/.test(v) ||
        /\bvar\s*\(/i.test(v.replace(/var\(--spacing\)/g, ""))
      )
        fail("USE-TOKEN");
      return;
    }
    if (/^--tw-(?:duration|ease)$/.test(key)) {
      if (
        color.test(v) ||
        paintFunction.test(v) ||
        /\burl\s*\(/i.test(v) ||
        !/^(?:[\d.]+m?s|(?:linear|ease(?:-in|-out|-in-out)?|step-start|step-end|steps\([^()]*\)|cubic-bezier\([^()]*\))|var\(--(?:ease|default-transition-)[\w-]+\))$/.test(
          v,
        )
      )
        fail("USE-TOKEN");
      return;
    }
    fail("USE-TOKEN");
  }
  function utilities(root, fail, { trusted = true } = {}) {
    // Only compiler output comes here. User styles (including --tw-* writes)
    // are parsed separately and cannot opt into framework defaults.
    root.walkDecls(({ prop, value, parent }) => {
      if (trusted === true && parent.type === "atrule" && parent.name === "property") return;
      if (trusted === true && parent.selector === ":root, :host" && prop.startsWith("--")) return;
      let key = safeCssText(prop, fail).trim();
      checkCssPropertyName(key, fail);
      let v = safeCssText(value, fail).trim();
      if (trusted === false && key.startsWith("--tw-")) {
        utilityVariable(key, v, fail);
        return;
      }
      if (/^--tw-(?:inset-)?shadow$/.test(key) && v === "0 0 #0000") return;
      if (key === "border-radius" && v === "0") return;
      if (
        key === "line-height" &&
        /^(?:1|var\(--leading-(?:tight|snug|normal|relaxed|loose)\)|var\(--tw-leading, var\(--text-[\w-]+--line-height\)\))$/.test(
          v,
        )
      )
        return;
      // Validate the inputs of Tailwind's composite effects, not the neutral
      // defaults it installs for inactive parts of the same effect.
      if (
        key === "box-shadow" &&
        v ===
          "var(--tw-inset-shadow), var(--tw-inset-ring-shadow), var(--tw-ring-offset-shadow), var(--tw-ring-shadow), var(--tw-shadow)"
      )
        return;
      if (
        key === "background-image" &&
        /^(?:linear|radial|conic)-gradient\(var\(--tw-gradient-stops\)\)$/.test(v)
      )
        return;
      if (
        /^--tw-(?:(?:inset-)?(?:ring(?:-offset)?|shadow)-color|(?:text|drop)-shadow-color|gradient-(?:from|via|to))$/.test(
          key,
        )
      )
        key = "color";
      if (/^--tw-(?:inset-)?shadow$/.test(key)) key = "box-shadow";
      if (
        key === "--tw-drop-shadow-size" ||
        (key === "--tw-drop-shadow" && paintFunction.test(v))
      ) {
        key = "filter";
        // The colour override is checked separately. Inspect its default too.
        v = v.replace(/var\(--tw-drop-shadow-color,\s*(.+)\)\)$/, "$1)");
      }
      if (
        /^(?:-webkit-)?(?:backdrop-)?filter$/.test(key) &&
        /^(?:var\(--tw-(?:backdrop-)?(?:blur|brightness|contrast|grayscale|hue-rotate|invert|opacity|saturate|sepia|drop-shadow),\s*\)\s*)+$/.test(
          v,
        )
      )
        return;
      const mix =
        /^color-mix\(in oklab, (.+) (?:\d+(?:\.\d+)?%|var\(--tw-(?:(?:inset|drop|text)-)?shadow-alpha\)), transparent\)$/.exec(
          v,
        );
      if (mix) v = mix[1];
      record(key, v, fail, true);
    });
  }
  function verify() {
    // Every definition must pass, irrespective of cascade order or selector.
    // A pending entry is false so a cycle cannot authorize itself.
    // A system colour can resolve a paint, never a size or font.
    const tokens = new Map();
    const colors = new Map();
    function valid(name, allowPaint = false, depth = 0) {
      const verified = allowPaint ? colors : tokens;
      if (verified.has(name)) return verified.get(name);
      if (depth > 64) return false;
      verified.set(name, false);
      const next = (key) => valid(key, allowPaint, depth + 1);
      const values = definitions.get(name);
      const known = fluent.has(name) || (host.has(name) && next(host.get(name)));
      // A scoped assignment cannot make a built-in palette or scale safe on
      // other elements where the compiler's original default still applies.
      const themeDefault = design.theme.get([name]);
      const result =
        (known || (themeDefault === null && !!values)) &&
        (!values ||
          values.every(
            ({ raw }) =>
              raw &&
              !raw.includes("@") &&
              ((allowPaint && paint.test(raw)) || substitute(raw, next, allowPaint) === "@"),
          ));
      verified.set(name, result);
      return result;
    }
    for (const [name, values] of definitions)
      if ((fluent.has(name) || host.has(name)) && !valid(name, /^--color/.test(name)))
        values[0].fail("USE-TOKEN");
    for (const { prop, raw, fail } of uses)
      if (!raw || !tokenStyle(prop, raw, valid)) fail("USE-TOKEN");
  }
  function check() {
    const words = [...candidates.keys()];
    // Compile each candidate synchronously for check-only callers. Use the
    // normalized prefix here without adding invented classes to the bundle.
    const compiled = design.candidatesToCss(words.map((word) => word.replace(/^!(?=.+:)/, "")));
    for (const [i, css] of compiled.entries())
      if (css) utilities(parse(css), candidates.get(words[i]));
    verify();
  }
  async function build() {
    // Keep each project's compiler independent. build() accumulates candidates.
    const compiler = await tailwind.compile(sheet, compilerOptions);
    const defaults = new Set(parse(compiler.build([])).nodes.map((node) => node.toString()));
    const css = compiler.build([...candidates.keys()]);
    const root = parse(css);
    for (const node of [...root.nodes])
      if (
        defaults.has(node.toString()) ||
        (node.type === "atrule" && node.name === "layer" && node.params === "properties")
      )
        node.remove();
    utilities(root, () => {
      throw Error("[USE-TOKEN] generated CSS");
    });
    verify();
    return css;
  }
  return { record, register, collect, check, build, utilities, verify };
}

export const SAFE_AREA_CSS =
  ":root{--dh-safe-top:env(safe-area-inset-top,0px);--dh-safe-right:env(safe-area-inset-right,0px);--dh-capsule-safe-top:calc(var(--dh-safe-top) + 52px);--dh-capsule-safe-right:calc(var(--dh-safe-right) + 148px)}";
const twNeutralValues = new Set(
  [
    "0",
    "0px",
    "0deg",
    "0%",
    "1",
    "50%",
    "100%",
    "0 0 #0000",
    "0 0 0 0 #0000",
    "initial",
    "none",
    "solid",
    "normal",
    "border-box",
    "running",
    "1.5",
    "in oklab",
    "currentcolor",
    "transparent",
    "#0000",
    "false",
    "true",
    "100ms",
    "0s",
    "auto",
    "0 0",
    "1 1",
    "repeat",
    "content-box",
    "padding-box",
  ].map((value) => value.toLowerCase()),
);
function isSafeTwNeutral(prop, raw) {
  if (typeof raw !== "string") return false;
  const normalized = raw.trim().toLowerCase();
  if (twNeutralValues.has(normalized)) return true;
  if (prop === "--tw-ring-offset-color" && normalized === "#fff") return true;
  return false;
}
let lockedDefaults;
function getLockedDefaults() {
  lockedDefaults ??= (async () => {
    const compiler = await tailwind.compile(sheet, compilerOptions);
    return {
      defaultNodes: new Set(parse(compiler.build([])).nodes.map((node) => node.toString())),
      safeAreaString: parse(SAFE_AREA_CSS).nodes[0].toString(),
    };
  })();
  return lockedDefaults;
}
export async function guardCompiledCss(css, filename = "style.css") {
  const fail = (code) => {
    throw Error(`[${code}] ${filename}`);
  };
  if (emoji.test(css)) fail("ZERO-EMOJI");
  let decodedCss;
  try {
    decodedCss = cssText(css);
  } catch {
    fail("USE-TOKEN");
  }
  if (emoji.test(decodedCss)) fail("ZERO-EMOJI");
  assertNoExternalCssDirectives(css, filename);
  let root;
  try {
    root = parse(css, { from: undefined });
  } catch {
    fail("USE-TOKEN");
  }
  const { defaultNodes, safeAreaString } = await getLockedDefaults();
  const policy = styles();
  const selectorCandidates = (node) => {
    const names = new Set();
    const add = (selector) => {
      if (typeof selector !== "string") return;
      for (const match of selector.matchAll(/\.((?:\\(?:[a-f\d]{1,6}\s?|[^\r\n])|[\w-])+)/gi)) {
        const name = cssText(match[1]);
        if (name) names.add(name);
      }
    };
    if (node.type === "rule") add(node.selector);
    if (typeof node.walkRules === "function") node.walkRules((rule) => add(rule.selector));
    return names;
  };
  const extractedCandidates = new Set();
  for (const node of root.nodes ?? []) {
    const serialized = node.toString();
    if (defaultNodes.has(serialized) || serialized === safeAreaString) continue;
    for (const candidate of selectorCandidates(node)) extractedCandidates.add(candidate);
  }
  const verifierCompiler =
    extractedCandidates.size > 0 ? await tailwind.compile(sheet, compilerOptions) : undefined;
  const rebuiltNodes = verifierCompiler
    ? new Set(
        parse(verifierCompiler.build([...extractedCandidates])).nodes.map((node) =>
          node.toString(),
        ),
      )
    : new Set();
  let rebuildFallbacks = 0;
  for (const node of root.nodes ?? []) {
    const serialized = node.toString();
    if (defaultNodes.has(serialized) || serialized === safeAreaString) continue;
    const atName = node.type === "atrule" ? safeCssText(node.name, fail).trim() : "";
    const atParams = node.type === "atrule" ? safeCssText(node.params, fail).trim() : "";
    if (node.type === "atrule" && /^property$/i.test(atName)) {
      const propName = atParams;
      if (propName.startsWith("--tw-")) {
        const children = node.nodes ?? [];
        const descriptors = (name) =>
          children.filter(
            (child) =>
              child.type === "decl" && safeCssText(child.prop, fail).trim().toLowerCase() === name,
          );
        const initial = descriptors("initial-value");
        const inherits = descriptors("inherits");
        const syntax = descriptors("syntax");
        if (
          !syntax.length ||
          !inherits.length ||
          inherits.some(
            (decl) => !/^(?:false|true)$/i.test(safeCssText(decl.value, fail).trim()),
          ) ||
          children.some(
            (child) =>
              child.type !== "decl" ||
              !["syntax", "inherits", "initial-value"].includes(
                safeCssText(child.prop, fail).trim().toLowerCase(),
              ),
          ) ||
          initial.some((decl) => !isSafeTwNeutral(propName, safeCssText(decl.value, fail)))
        )
          fail("USE-TOKEN");
      } else {
        policy.register(node, fail);
      }
      continue;
    }
    if (node.type === "atrule" && /^layer$/i.test(atName)) {
      const layer = atParams;
      if (/^properties$/i.test(layer)) {
        if (!node.nodes) continue;
        node.walkAtRules((rule) => {
          if (/^property$/i.test(safeCssText(rule.name, fail).trim())) policy.register(rule, fail);
        });
        node.walkDecls(({ prop, value }) => {
          const decodedProp = safeCssText(prop, fail).trim();
          const decodedVal = safeCssText(value, fail).trim();
          if (!decodedProp.startsWith("--tw-") || !isSafeTwNeutral(decodedProp, decodedVal))
            fail("USE-TOKEN");
        });
        continue;
      }
      if (/^theme$/i.test(layer)) {
        if (!node.nodes) continue;
        node.walkAtRules((rule) => {
          if (/^property$/i.test(safeCssText(rule.name, fail).trim())) policy.register(rule, fail);
        });
        node.walkDecls(({ prop, value, parent }) => {
          const decodedProp = safeCssText(prop, fail).trim();
          checkCssPropertyName(decodedProp, fail);
          const decodedVal = safeCssText(value, fail).trim();
          if (parent.selector === ":root, :host" && decodedProp.startsWith("--")) {
            if (design.theme.get([decodedProp]) === decodedVal) return;
          }
          policy.record(decodedProp, value, fail, false);
        });
        continue;
      }
      if (/^utilities$/i.test(layer)) {
        if (!node.nodes) continue;
        node.walkAtRules((rule) => {
          if (/^property$/i.test(safeCssText(rule.name, fail).trim())) policy.register(rule, fail);
        });
        policy.utilities(node, fail, { trusted: false });
        continue;
      }
      if (typeof node.walkAtRules === "function")
        node.walkAtRules((rule) => {
          if (/^property$/i.test(safeCssText(rule.name, fail).trim())) policy.register(rule, fail);
        });
      if (typeof node.walkDecls === "function")
        node.walkDecls(({ prop, value }) => {
          const decodedProp = safeCssText(prop, fail).trim();
          checkCssPropertyName(decodedProp, fail);
          policy.record(decodedProp, value, fail, false);
        });
      continue;
    }
    if (node.type === "rule" && node.selector === ":root, :host") {
      node.walkAtRules((rule) => {
        if (/^property$/i.test(safeCssText(rule.name, fail).trim())) policy.register(rule, fail);
      });
      node.walkDecls(({ prop, value }) => {
        const decodedProp = safeCssText(prop, fail).trim();
        checkCssPropertyName(decodedProp, fail);
        const decodedVal = safeCssText(value, fail).trim();
        if (decodedProp.startsWith("--") && design.theme.get([decodedProp]) === decodedVal) return;
        policy.record(decodedProp, value, fail, false);
      });
      continue;
    }
    if (typeof node.walkAtRules === "function")
      node.walkAtRules((rule) => {
        if (/^property$/i.test(safeCssText(rule.name, fail).trim())) policy.register(rule, fail);
      });
    let isCompiledTailwind = rebuiltNodes.has(serialized);
    if (!isCompiledTailwind && node.type === "atrule" && rebuildFallbacks < 64) {
      const nodeCandidates = selectorCandidates(node);
      if (nodeCandidates.size > 0) {
        rebuildFallbacks++;
        const rebuilt = parse(
          (await tailwind.compile(sheet, compilerOptions)).build([...nodeCandidates]),
        ).nodes.map((rebuiltNode) => rebuiltNode.toString());
        isCompiledTailwind = rebuilt.includes(serialized);
      }
    }
    if (isCompiledTailwind) policy.utilities(node, fail, { trusted: false });
    else if (typeof node.walkDecls === "function")
      node.walkDecls(({ prop, value }) => {
        const decodedProp = safeCssText(prop, fail).trim();
        checkCssPropertyName(decodedProp, fail);
        policy.record(decodedProp, value, fail, false);
      });
    else if (node.type === "decl") {
      const decodedProp = safeCssText(node.prop, fail).trim();
      checkCssPropertyName(decodedProp, fail);
      policy.record(decodedProp, node.value, fail, false);
    }
  }
  policy.verify();
}

function decode(value) {
  return value
    .replace(/\\u(?:\{([\da-f]{1,6})\}|([\da-f]{4}))|\\x([\da-f]{2})/gi, (_, a, b, c) =>
      String.fromCodePoint(Number.parseInt(a ?? b ?? c, 16)),
    )
    .replace(/&#(x[\da-f]+|\d+);/gi, (_, n) =>
      String.fromCodePoint(
        n[0].toLowerCase() === "x" ? Number.parseInt(n.slice(1), 16) : Number(n),
      ),
    );
}
function unwrap(input) {
  let node = input;
  while (
    node &&
    (ts.isParenthesizedExpression(node) ||
      ts.isJsxExpression(node) ||
      ts.isComputedPropertyName(node) ||
      ts.isAsExpression(node) ||
      ts.isSatisfiesExpression(node) ||
      ts.isTypeAssertionExpression(node) ||
      ts.isNonNullExpression(node))
  )
    node = node.expression;
  return node;
}

// Bind only this in-memory file. Use lexical symbols so nested blocks, parameters
// and imports with the same spelling cannot borrow another scope's initializer.
function expressions(ast) {
  let checker;
  const options = { noResolve: true, noLib: true, allowJs: true, types: [] };
  function symbolOf(node) {
    if (!checker) {
      const host = ts.createCompilerHost(options);
      host.getSourceFile = (file) => (file === ast.fileName ? ast : undefined);
      checker = ts.createProgram([ast.fileName], options, host).getTypeChecker();
    }
    if (ts.isExportSpecifier(node.parent))
      return checker.getExportSpecifierLocalTargetSymbol(node.parent);
    return ts.isShorthandPropertyAssignment(node.parent)
      ? checker.getShorthandAssignmentValueSymbol(node.parent)
      : checker.getSymbolAtLocation(node);
  }
  function tokenSource(node, moduleName) {
    const symbol = symbolOf(node);
    if (!symbol) return true;
    const declaration = symbol.declarations?.[0];
    return (
      declaration &&
      ts.isImportSpecifier(declaration) &&
      declaration.parent.parent.parent.moduleSpecifier.text === moduleName
    );
  }
  // A value is a bounded union of primitives, records and tuples. Unknown is
  // distinct from undefined (only the latter selects a destructuring default).
  // Symbols for browser objects and trusted palette entries never become text.
  const unknown = Symbol("unknown");
  const falsy = Symbol("falsy");
  const style = Symbol("style");
  const palette = Symbol("palette");
  const preset = Symbol("preset");
  const paintToken = Symbol("paintToken");
  const objectGlobal = Symbol("objectGlobal");
  const reflectGlobal = Symbol("reflectGlobal");
  const assignFn = Symbol("assignFn");
  const defineFn = Symbol("defineFn");
  const reflectApply = Symbol("reflectApply");
  const reflectSet = Symbol("reflectSet");
  const opaque = [unknown];
  const locals = new Map();
  const sites = new Map();
  const refs = new Map();
  const assignInits = new Map();
  const modified = new Set();
  const effects = [];
  const cache = new Map();
  const limit = 256;
  function union(values) {
    const result = [...new Set(values)];
    return result.length && result.length <= limit ? result : opaque;
  }
  const scalar = (v) => ["number", "string", "boolean"].includes(typeof v);
  const shape = (v) => v?.fields instanceof Map;
  const tuple = (node, items) => ({
    node,
    items,
    fields: new Map(items.map((item, i) => [String(i), item])),
  });
  function entry(object, key) {
    if (object === palette) return [preset];
    if (object === preset && /^(?:bg|fg)(?:Light|Dark)$/.test(key)) return [paintToken];
    if (object === objectGlobal) {
      if (key === "assign") return [assignFn];
      if (key === "defineProperty" || key === "defineProperties") return [defineFn];
      return opaque;
    }
    if (object === reflectGlobal) {
      if (key === "apply") return [reflectApply];
      if (key === "set") return [reflectSet];
      if (key === "defineProperty") return [defineFn];
      return opaque;
    }
    if (shape(object)) {
      if (modified.has(object.node)) return opaque;
      if (object.items && key === "length") return [object.items.length];
      return object.fields.get(key) ?? [undefined];
    }
    return key === "style" ? [style] : opaque;
  }
  function keys(node, env) {
    return ts.isIdentifier(node)
      ? [node.text]
      : values(node, env).map((v) => (scalar(v) ? String(v) : unknown));
  }
  function select(objects, names, at = false) {
    return union(
      objects.flatMap((object) =>
        names.flatMap((key) => {
          if (object?.items && !modified.has(object.node)) {
            if (!scalar(key) || (at && !Number.isInteger(Number(key)))) return object.items.flat();
            if (at) return object.items.at(Number(key)) ?? [undefined];
          }
          if (object === palette) return [preset];
          return scalar(key) && !at ? entry(object, String(key)) : opaque;
        }),
      ),
    );
  }

  // Each projection is relative to its parent. This keeps renaming, elisions,
  // defaults and rest bindings identical for declarations and parameters.
  function pattern(input, read, bind) {
    const name = unwrap(input);
    if (ts.isIdentifier(name)) {
      const symbol = symbolOf(name);
      if (symbol) bind(symbol, read);
      return;
    }
    if (ts.isBinaryExpression(name) && name.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      pattern(name.left, (env) => fallback(read(env), name.right, env), bind);
      return;
    }
    if (ts.isPropertyAccessExpression(name) || ts.isElementAccessExpression(name)) {
      effects.push(name);
      return;
    }
    const array = ts.isArrayBindingPattern(name) || ts.isArrayLiteralExpression(name);
    const entries = name.elements ?? name.properties;
    if (!entries) return;
    const excluded = [];
    for (const [index, part] of entries.entries()) {
      if (ts.isOmittedExpression(part)) continue;
      const rest = part.dotDotDotToken || ts.isSpreadElement(part) || ts.isSpreadAssignment(part);
      const field = ts.isBindingElement(part) ? (part.propertyName ?? part.name) : part.name;
      const child = ts.isPropertyAssignment(part)
        ? part.initializer
        : ts.isBindingElement(part) || ts.isShorthandPropertyAssignment(part)
          ? part.name
          : rest
            ? part.expression
            : part;
      const initial = ts.isBindingElement(part)
        ? part.initializer
        : part.objectAssignmentInitializer;
      const previous = excluded.slice();
      pattern(
        child,
        (env) => {
          const source = read(env);
          if (!rest)
            return fallback(select(source, array ? [index] : keys(field, env)), initial, env);
          const omit = previous.map((key) => keys(key, env));
          if (omit.some((options) => options.length !== 1 || options[0] === unknown)) return opaque;
          const skip = new Set(omit.flat());
          return union(
            source.map((obj) => {
              if (!shape(obj) || modified.has(obj.node)) return unknown;
              if (array) return obj.items ? tuple(part, obj.items.slice(index)) : unknown;
              return { node: part, fields: new Map([...obj.fields].filter(([k]) => !skip.has(k))) };
            }),
          );
        },
        bind,
      );
      if (!array && !rest) excluded.push(field);
    }
  }
  function fallback(options, initial, env) {
    if (!initial || !options.includes(undefined)) return options;
    return union([...options.filter((x) => x !== undefined), ...values(initial, env)]);
  }
  function bindLocal(symbol, read) {
    if (!locals.has(symbol)) locals.set(symbol, []);
    locals.get(symbol).push(read);
  }
  function localFunction(input, seen = new Set()) {
    const node = unwrap(input);
    if (!node || seen.has(node)) return;
    if (ts.isArrowFunction(node) || ts.isFunctionExpression(node) || ts.isFunctionDeclaration(node))
      return node;
    if (!ts.isIdentifier(node)) return;
    const decl = symbolOf(node)?.valueDeclaration;
    if (!decl) return;
    if (ts.isFunctionDeclaration(decl) && !locals.has(symbolOf(node))) return decl;
    if (ts.isVariableDeclaration(decl) && decl.parent.flags & ts.NodeFlags.Const) {
      if (seen.size >= 96) return;
      seen.add(node);
      return localFunction(decl.initializer, seen);
    }
  }
  function recordInit(target, rhs) {
    const id = unwrap(target);
    if (!id || !ts.isIdentifier(id)) return;
    const sym = symbolOf(id);
    if (!sym) return;
    if (!assignInits.has(sym)) assignInits.set(sym, []);
    assignInits.get(sym).push(rhs);
  }
  function index(node) {
    if (ts.isIdentifier(node)) {
      const p = node.parent;
      const isDeclOrMember =
        p &&
        ((p.name === node && !ts.isShorthandPropertyAssignment(p) && !ts.isExportSpecifier(p)) ||
          ts.isTypeReferenceNode(p) ||
          ts.isTypeQueryNode(p) ||
          ts.isQualifiedName(p) ||
          ts.isPropertySignature(p) ||
          ts.isImportSpecifier(p));
      if (!isDeclOrMember) {
        const sym = symbolOf(node);
        if (sym) {
          if (!refs.has(sym)) refs.set(sym, []);
          refs.get(sym).push(node);
        }
      }
    }
    if (ts.isVariableDeclaration(node) && node.initializer) {
      recordInit(node.name, node.initializer);
      pattern(node.name, (env) => values(node.initializer, env), bindLocal);
    }
    if (ts.isBinaryExpression(node) && ts.isAssignmentOperator(node.operatorToken.kind)) {
      const target = unwrap(node.left);
      const simple = [
        ts.SyntaxKind.EqualsToken,
        ts.SyntaxKind.BarBarEqualsToken,
        ts.SyntaxKind.QuestionQuestionEqualsToken,
        ts.SyntaxKind.AmpersandAmpersandEqualsToken,
      ].includes(node.operatorToken.kind);
      if (simple) recordInit(target, node.right);
      pattern(target, (env) => (simple ? values(node.right, env) : opaque), bindLocal);
    }
    if (ts.isCallExpression(node)) {
      const fn = localFunction(node.expression);
      if (fn) {
        if (!sites.has(fn)) sites.set(fn, []);
        sites.get(fn).push(node);
      }
      effects.push(node);
    }
    if (ts.isForOfStatement(node) || ts.isForInStatement(node)) {
      const init = node.initializer;
      if (ts.isVariableDeclarationList(init))
        for (const item of init.declarations) pattern(item.name, () => opaque, bindLocal);
      else pattern(init, () => opaque, bindLocal);
    }
    if (
      ts.isDeleteExpression(node) ||
      ts.isPostfixUnaryExpression(node) ||
      (ts.isPrefixUnaryExpression(node) &&
        [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(node.operator))
    )
      effects.push(node);
    ts.forEachChild(node, index);
  }
  function argumentsOf(args, env) {
    let result = [[]];
    for (const arg of args) {
      if (ts.isSpreadElement(arg)) {
        const arrays = values(arg.expression, env);
        if (
          arrays.some((obj) => !obj?.items || modified.has(obj.node)) ||
          arrays.length * result.length > limit
        )
          return;
        result = result.flatMap((items) => arrays.map((obj) => [...items, ...obj.items]));
      } else {
        const item = ts.isOmittedExpression(arg) ? [undefined] : values(arg, env);
        for (const items of result) items.push(item);
      }
    }
    return result;
  }
  function parameters(fn, args, outer) {
    const env = new Map(outer);
    for (const [i, param] of fn.parameters.entries()) {
      const actual = param.dotDotDotToken
        ? [tuple(param, args.slice(i))]
        : (args[i] ?? [undefined]);
      pattern(
        param.name,
        (ctx) => fallback(actual, param.initializer, ctx),
        (symbol, read) => env.set(symbol, read(env)),
      );
    }
    return env;
  }
  function returns(fn, env) {
    if (
      !fn.body ||
      fn.asteriskToken ||
      fn.modifiers?.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword)
    )
      return opaque;
    if (!ts.isBlock(fn.body)) return values(fn.body, env);
    const results = [];
    function walk(statement) {
      if (ts.isReturnStatement(statement)) {
        results.push(...values(statement.expression, env));
        return true;
      }
      if (ts.isIfStatement(statement)) {
        const left = walk(statement.thenStatement);
        const right = statement.elseStatement && walk(statement.elseStatement);
        return left && right;
      }
      if (ts.isBlock(statement)) {
        for (const child of statement.statements) if (walk(child)) return true;
      } else if (!ts.isVariableStatement(statement) && !ts.isFunctionDeclaration(statement))
        results.push(unknown);
      return false;
    }
    if (!walk(fn.body)) results.push(undefined);
    return union(results);
  }
  function properties(node, parts, env) {
    let options = [new Map()];
    for (const part of parts) {
      if (ts.isPropertyAssignment(part) || ts.isShorthandPropertyAssignment(part)) {
        const names = keys(part.name, env);
        if (
          names.includes(unknown) ||
          names.includes("__proto__") ||
          names.length * options.length > limit
        )
          return opaque;
        const data = values(ts.isPropertyAssignment(part) ? part.initializer : part.name, env);
        if (names.length === 1) {
          for (const fields of options) fields.set(names[0], data);
        } else {
          options = options.flatMap((fields) =>
            names.map((name) => new Map(fields).set(name, data)),
          );
        }
        continue;
      }
      if (!ts.isSpreadAssignment(part)) return opaque;
      const sources = values(part.expression, env);
      options = merge(options, sources);
      if (!options) return opaque;
    }
    return options.map((fields) => ({ node, fields }));
  }
  function merge(options, sources) {
    if (
      options.length * sources.length > limit ||
      sources.some(
        (obj) =>
          obj !== falsy && obj !== false && obj != null && (!shape(obj) || modified.has(obj.node)),
      )
    )
      return;
    return options.flatMap((fields) =>
      sources.map((obj) => new Map([...fields, ...(obj?.fields ?? [])])),
    );
  }
  function fromEntries(node, source) {
    if (!source?.items || modified.has(source.node)) return opaque;
    let options = [new Map()];
    for (const pairs of source.items) {
      const fields = [];
      for (const pair of pairs) {
        if (!pair?.items || pair.items.length < 2 || modified.has(pair.node)) return opaque;
        const [names, data] = pair.items;
        for (const key of names) {
          if (!scalar(key)) return opaque;
          fields.push({ fields: new Map([[String(key), data]]) });
        }
      }
      options = merge(options, fields);
      if (!options) return opaque;
    }
    return options.map((fields) => ({ node, fields }));
  }
  function objectMethod(node, env) {
    const callee = unwrap(node.expression);
    if (!ts.isPropertyAccessExpression(callee) && !ts.isElementAccessExpression(callee)) return;
    const owner = unwrap(callee.expression);
    if (ts.isIdentifier(owner) && owner.text === "Object" && !symbolOf(owner))
      return member(callee, env);
  }
  function evaluateCall(node, env) {
    const callee = unwrap(node.expression);
    const method = objectMethod(node, env);
    const fn = localFunction(callee);
    const at = member(callee, env) === "at";
    if (!method && !fn && !at) return opaque;
    const alternatives = argumentsOf(node.arguments, env);
    if (!alternatives) return opaque;
    return union(
      alternatives.flatMap((args) => {
        if (fn) return returns(fn, parameters(fn, args, env));
        if (at) return select(values(callee.expression, env), args[0] ?? [0], true);
        if (method === "freeze" && args.length === 1) return args[0];
        if (method === "fromEntries" && args.length === 1)
          return args[0].flatMap((source) => fromEntries(node, source));
        if (method === "assign" && args.length) {
          let options = [new Map()];
          for (const sources of args) {
            options = merge(options, sources);
            if (!options) return opaque;
          }
          return options.map((fields) => ({ node, fields }));
        }
        return opaque;
      }),
    );
  }
  function plus(a, b, template = false) {
    if (a.length * b.length > limit) return opaque;
    return union(
      a.flatMap((x) =>
        b.map((y) => {
          if (!scalar(x) || !scalar(y)) return unknown;
          const result = template ? String(x) + String(y) : x + y;
          return typeof result === "string" && result.length > 65536 ? unknown : result;
        }),
      ),
    );
  }
  function evaluate(node, env) {
    if (ts.isStringLiteralLike(node) || ts.isJsxText(node)) return [node.text];
    if (ts.isNumericLiteral(node)) return [Number(node.text)];
    if (node.kind === ts.SyntaxKind.NullKeyword) return [null];
    if (node.kind === ts.SyntaxKind.TrueKeyword) return [true];
    if (node.kind === ts.SyntaxKind.FalseKeyword) return [false];
    if (ts.isIdentifier(node)) {
      const symbol = symbolOf(node);
      if (!symbol) {
        if (node.text === "undefined") return [undefined];
        if (node.text === "Object") return [objectGlobal];
        if (node.text === "Reflect") return [reflectGlobal];
      }
      if (node.text === "ACCENT_PRESET_TOKENS" && tokenSource(node, "@daydream/contracts"))
        return [palette];
      const writes = locals.get(symbol);
      const local = env?.get(symbol);
      if (!writes && !local) return opaque;
      return union([...(local ?? []), ...(writes ?? []).flatMap((read) => read(env))]);
    }
    if (ts.isArrayLiteralExpression(node))
      return argumentsOf(node.elements, env)?.map((items) => tuple(node, items)) ?? opaque;
    if (ts.isObjectLiteralExpression(node)) return properties(node, node.properties, env);
    if (ts.isConditionalExpression(node))
      return union([...values(node.whenTrue, env), ...values(node.whenFalse, env)]);
    if (ts.isCallExpression(node)) return evaluateCall(node, env);
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      const root = unwrap(node.expression);
      const names = ts.isPropertyAccessExpression(node)
        ? [node.name.text]
        : values(node.argumentExpression, env);
      if (
        ts.isIdentifier(root) &&
        /^(?:tokens|theme)$/.test(root.text) &&
        tokenSource(root, "@fluentui/react-components")
      )
        return names.map((k) =>
          typeof k === "string" && fluent.has(`--${k}`) ? `var(--${k})` : unknown,
        );
      return select(values(root, env), names);
    }
    if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.MinusToken)
      return values(node.operand, env).map((v) => (typeof v === "number" ? -v : unknown));
    if (ts.isBinaryExpression(node)) {
      const op = node.operatorToken.kind;
      const b = values(node.right, env);
      if (op === ts.SyntaxKind.CommaToken || op === ts.SyntaxKind.EqualsToken) return b;
      const a = values(node.left, env);
      if (op === ts.SyntaxKind.PlusToken) return plus(a, b);
      if (op === ts.SyntaxKind.QuestionQuestionToken)
        return union([...a.filter((x) => x != null), ...b]);
      if (op === ts.SyntaxKind.BarBarToken) return union([...a.filter(Boolean), ...b]);
      // Preserve explicit falsy scalars (e.g. 0) and represent unknown falsy
      // guards with a distinct non-scalar symbol so indexing stays sound.
      if (op === ts.SyntaxKind.AmpersandAmpersandToken)
        return union([
          ...a.filter((x) => !x),
          ...(a.includes(unknown) || a.includes(falsy) ? [falsy] : []),
          ...b,
        ]);
    }
    if (ts.isTemplateExpression(node)) {
      let result = [node.head.text];
      for (const span of node.templateSpans)
        result = plus(plus(result, values(span.expression, env), true), [span.literal.text], true);
      return result;
    }
    return opaque;
  }
  const active = new Set();
  let budget = 0;
  function values(input, env) {
    const node = unwrap(input);
    if (!node) return opaque;
    if (!env && cache.has(node)) return cache.get(node);
    if (!active.size) budget = 0;
    if (active.has(node) || active.size >= 96 || ++budget > 16384) return opaque;
    active.add(node);
    try {
      const options = evaluate(node, env);
      if (!env) cache.set(node, options);
      return options;
    } finally {
      active.delete(node);
    }
  }
  function text(input, env) {
    const options = values(input, env);
    if (options.length === 1 && scalar(options[0])) return String(options[0]);
  }
  function member(input, env) {
    const node = unwrap(input);
    if (node && ts.isPropertyAccessExpression(node)) return node.name.text;
    if (node && ts.isElementAccessExpression(node)) return text(node.argumentExpression, env);
  }
  function hasExport(decl) {
    const owner = ts.isVariableDeclaration(decl) ? decl.parent?.parent : decl;
    return Boolean(
      owner?.modifiers?.some(
        (m) => m.kind === ts.SyntaxKind.ExportKeyword || m.kind === ts.SyntaxKind.DefaultKeyword,
      ),
    );
  }
  function symbolEscapes(sym, seen = new Set()) {
    if (!sym || seen.has(sym)) return true;
    seen.add(sym);
    const decl = sym.valueDeclaration;
    if (!decl || hasExport(decl)) return true;
    if (ts.isFunctionDeclaration(decl) && locals.has(sym)) return true;
    if (ts.isVariableDeclaration(decl) && !(decl.parent.flags & ts.NodeFlags.Const)) return true;
    for (const id of refs.get(sym) ?? []) {
      let root = id;
      while (root.parent && unwrap(root.parent) === id) root = root.parent;
      const parent = root.parent;
      if (ts.isCallExpression(parent) && parent.expression === root) continue;
      if (
        ts.isVariableDeclaration(parent) &&
        parent.initializer === root &&
        ts.isIdentifier(parent.name) &&
        parent.parent.flags & ts.NodeFlags.Const &&
        !symbolEscapes(symbolOf(parent.name), seen)
      )
        continue;
      return true;
    }
    return false;
  }
  function fnEscapes(fn) {
    if (ts.isFunctionDeclaration(fn)) return !fn.name || symbolEscapes(symbolOf(fn.name));
    if (fn.name && symbolEscapes(symbolOf(fn.name))) return true;
    let root = fn;
    while (root.parent && unwrap(root.parent) === fn) root = root.parent;
    const parent = root.parent;
    if (ts.isCallExpression(parent) && parent.expression === root) return false;
    if (
      ts.isVariableDeclaration(parent) &&
      parent.initializer === root &&
      ts.isIdentifier(parent.name) &&
      parent.parent.flags & ts.NodeFlags.Const
    )
      return symbolEscapes(symbolOf(parent.name));
    return true;
  }
  function isDomStyleMethod(input, seen = new Set()) {
    const node = unwrap(input);
    if (!node || seen.has(node) || seen.size >= 48) return false;
    seen.add(node);
    if (ts.isCallExpression(node)) {
      const m = member(node.expression);
      return m === "bind" && isDomStyleMethod(unwrap(node.expression)?.expression, seen);
    }
    if (ts.isIdentifier(node)) {
      const inits = assignInits.get(symbolOf(node));
      return Boolean(inits?.length && inits.every((rhs) => isDomStyleMethod(rhs, seen)));
    }
    const m = member(node);
    if (/^(?:setAttribute|setAttributeNS|setProperty|removeProperty)$/.test(m ?? "")) return true;
    if (/^(?:bind|call|apply)$/.test(m ?? "")) return isDomStyleMethod(node.expression, seen);
    return false;
  }
  function hasLocalObject(input, seen = new Set()) {
    const node = unwrap(input);
    if (!node || seen.has(node) || seen.size >= 64) return false;
    seen.add(node);
    if (ts.isObjectLiteralExpression(node) || ts.isArrayLiteralExpression(node)) return true;
    if (ts.isCallExpression(node)) {
      if (/^(?:assign|fromEntries|freeze)$/.test(objectMethod(node) ?? "")) return true;
      const callee = unwrap(node.expression);
      if (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee))
        if (hasLocalObject(callee.expression, seen)) return true;
      return Boolean(localFunction(callee));
    }
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node))
      return hasLocalObject(node.expression, seen);
    if (ts.isConditionalExpression(node))
      return hasLocalObject(node.whenTrue, seen) || hasLocalObject(node.whenFalse, seen);
    if (ts.isBinaryExpression(node))
      return hasLocalObject(node.left, seen) || hasLocalObject(node.right, seen);
    if (ts.isIdentifier(node)) {
      const inits = assignInits.get(symbolOf(node));
      if (inits?.some((rhs) => hasLocalObject(rhs, seen))) return true;
    }
    return false;
  }
  index(ast);
  // Also project actual arguments for writes inside locally called functions.
  // Global reads join all calls; escaped functions also include unknown.
  for (const [fn, calls] of sites) {
    const escapedFn = fnEscapes(fn);
    for (const [i, param] of fn.parameters.entries()) {
      pattern(
        param.name,
        (env) => {
          const actuals = calls.flatMap((call) => {
            const args = argumentsOf(call.arguments, env);
            if (!args) return opaque;
            return args.flatMap((list) =>
              fallback(
                param.dotDotDotToken ? [tuple(param, list.slice(i))] : (list[i] ?? [undefined]),
                param.initializer,
                env,
              ),
            );
          });
          return union(escapedFn ? [unknown, ...actuals] : actuals);
        },
        (symbol, read) => {
          // Parameter values in an invocation override the joined call sites.
          bindLocal(symbol, (env) => (env?.has(symbol) ? [] : read(env)));
        },
      );
    }
  }
  // Invalidate by allocation site, including writes through aliases, nested
  // paths and destructured bindings. Do not reuse reads from this first pass.
  const escaped = new Set();
  function markEscaped(obj) {
    if (!shape(obj) || escaped.has(obj)) return;
    escaped.add(obj);
    modified.add(obj.node);
    for (const field of obj.fields.values()) for (const item of field) markEscaped(item);
  }
  function invalidate(input) {
    for (const obj of values(input)) if (shape(obj)) modified.add(obj.node);
  }
  for (const node of effects) {
    if (ts.isCallExpression(node)) {
      const callee = unwrap(node.expression);
      const method = member(callee);
      const fnVals = values(callee);
      const isAssign = method === "assign" || fnVals.includes(assignFn);
      const isDefine =
        method === "defineProperty" || method === "defineProperties" || fnVals.includes(defineFn);
      const isReflectSet = method === "set" || fnVals.includes(reflectSet);
      const isReflectApply =
        (method === "apply" &&
          ts.isIdentifier(unwrap(callee.expression)) &&
          unwrap(callee.expression).text === "Reflect" &&
          !symbolOf(unwrap(callee.expression))) ||
        fnVals.includes(reflectApply);
      if (isAssign || isDefine || isReflectSet) {
        const first = node.arguments[0];
        if (first && ts.isSpreadElement(first)) {
          for (const obj of values(first.expression)) markEscaped(obj);
        } else {
          const dest = unwrap(first);
          if (dest && !(isAssign && ts.isObjectLiteralExpression(dest))) invalidate(dest);
        }
      }
      if (/^(?:copyWithin|fill|pop|push|reverse|shift|sort|splice|unshift)$/.test(method ?? ""))
        invalidate(callee.expression);
      const objMethod = objectMethod(node);
      const pureObj =
        /^(?:freeze|fromEntries|assign)$/.test(objMethod ?? "") || fnVals.includes(assignFn);
      const domCall =
        isDomStyleMethod(callee) || (isReflectApply && isDomStyleMethod(node.arguments[0]));
      const pureRead =
        /^(?:at|slice|concat|includes|indexOf|lastIndexOf|join|toString|valueOf|entries|keys|values|hasOwnProperty)$/.test(
          method ?? "",
        );
      const pureRender = /^(?:createElement|cloneElement|jsx|jsxs|jsxDEV)$/.test(
        (ts.isIdentifier(callee) ? callee.text : method) ?? "",
      );
      // A foreign call may change an argument, receiver, or nested record.
      // Do not trust its original shape if the value is later reused in a style.
      if (!localFunction(callee) && !pureObj && !domCall && !pureRender) {
        if (
          !pureRead &&
          (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee))
        ) {
          for (const obj of values(callee.expression)) markEscaped(obj);
        }
        if (method !== "at") {
          for (const arg of node.arguments)
            for (const obj of values(ts.isSpreadElement(arg) ? arg.expression : arg))
              markEscaped(obj);
        }
      }
      continue;
    }
    const target =
      ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)
        ? node
        : unwrap(node.operand ?? node.expression);
    if (ts.isPropertyAccessExpression(target) || ts.isElementAccessExpression(target))
      invalidate(target.expression);
    else if (ts.isIdentifier(target)) bindLocal(symbolOf(target), () => opaque);
  }
  cache.clear();
  return {
    values,
    text,
    member,
    symbolOf,
    localFunction,
    modified,
    shape,
    style,
    falsy,
    assignFn,
    defineFn,
    reflectApply,
    reflectSet,
    hasLocalObject,
    scalar,
    paintToken,
  };
}

export function guardSources(inputs) {
  const policy = styles();
  for (const [file, source] of inputs) inspect(file, source, policy);
  policy.check();
  return policy.build;
}

export function guardSource(file, source) {
  guardSources([[file, source]]);
}

function inspect(file, source, policy) {
  const name = relative(process.cwd(), file).split(sep).join("/");
  if (name === "packages/ui/src/moon.json") {
    const palette = JSON.parse(source);
    if (
      Object.keys(palette).sort().join() !== "dark,light" ||
      !Object.values(palette).every(
        (group) =>
          Object.keys(group).length === 22 &&
          Object.entries(group).every(
            ([key, value]) =>
              /^[a-zA-Z]+$/.test(key) && /^#[0-9A-F]{6}(?:[0-9A-F]{2})?$/.test(value),
          ),
      )
    )
      throw Error("Invalid theme tokens");
    return;
  }
  // The two master illustrations, logo and locally licensed design tokens are immutable inputs.
  const approvedArtwork = new Map([
    ["apps/web/v2/art/day.svg", "57cbfcf9336215437df333af4818c0035eaa2befe42199c55c3025c7a01a0da1"],
    [
      "apps/web/v2/art/night.svg",
      "82822e985909ac9d6d3dba5b27f899e1ba552db8c47e7b1b108dedac3ea04cbc",
    ],
    [
      "apps/web/v2/art/icon.svg",
      "26680a2260f68176d3d1bbe0ee196eee1866e4590df00287ff88afd7ced1491f",
    ],
    [
      "apps/web/v2/art/fonts/fonts.css",
      "d1857c20405927f8a9f915c6250ecb3b5a59ddac9bb409b0388ed982ea72bfe3",
    ],
    [
      "apps/web/v2/art/daydream.css",
      "e1815c56a7d2f14b502f07ecab151d8f56ab7547ad5c5de6e643c6d8d85a9099",
    ],
    [
      "apps/web/v2/art/fluent-v9.json",
      "29cf01b686b8081b63b902e8809001297f5380d970cf942738b5870403bfd027",
    ],
    [
      "apps/web/v2/art/daydream.json",
      "675f821aac1157182549ea250a3575bf54052066ad3fec91a65a0044033f482b",
    ],
    [
      "apps/web/v2/art/stage.css",
      "d1aa67caa014c17b150b61dcfa0da732426ddbcca653f6145fbe3e80c3734f87",
    ],
  ]);
  if (approvedArtwork.has(name)) {
    if (
      createHash("sha256").update(source.replace(/\r\n/g, "\n")).digest("hex") !==
      approvedArtwork.get(name)
    )
      throw Error("Unexpected brand artwork or theme tokens");
    return;
  }
  // Fixed artwork has its own palette. Any change to the vetted master requires review.
  if (name === "apps/web/public/icons/icon.svg") {
    if (
      createHash("sha256").update(source.replace(/\r\n/g, "\n")).digest("hex") !==
      "add4c89464bba15ada619b8b7b52f6196133979bc3139812c6c596cb8c6ab987"
    )
      throw Error("Unexpected application artwork");
    return;
  }
  const ui = !name.startsWith("apps/api/");
  const fail = (code) => {
    throw Error(`[${code}] ${name}`);
  };
  const checkStyle = (key, value) => policy.record(key, value, fail);
  if (ui && !file.endsWith(".css")) {
    const scanner = new Scanner({ sources: [] });
    policy.collect(
      scanner.scanFiles([{ content: source, extension: file.split(".").at(-1) }]),
      fail,
    );
  }
  function declarations(raw) {
    if (raw === undefined) fail("USE-TOKEN");
    let root;
    try {
      root = parse(cssText(decode(raw)), { from: undefined });
    } catch {
      fail("USE-TOKEN");
    }
    root.walkAtRules(/^property$/i, (rule) => policy.register(rule, fail));
    root.walkAtRules(/^apply$/i, (rule) => policy.collect(rule.params.split(/\s+/), fail));
    root.walkDecls(({ prop, value }) => checkStyle(prop, value));
  }
  function literal(raw, scan = true) {
    const value = decode(raw);
    if (emoji.test(value)) fail("ZERO-EMOJI");
    if (!ui) return;
    if (color.test(value.replace(vector, ""))) fail("USE-TOKEN");
    if (!scan) return;
    policy.collect(value.split(/\s+/), fail);
    if (/@property\b/i.test(cssText(value))) {
      const sheets = [...value.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/gi)];
      if (sheets.length) for (const [, sheet] of sheets) declarations(sheet);
      else declarations(value);
      return;
    }
    if (/\bfont(?:-family)?\s*:\s*["']/i.test(value)) fail("USE-TOKEN");
    const inline = cssText(value).replace(vector, "url(#paint)");
    for (const [, key, v] of inline.matchAll(/(?:^|[;{'"\s])([\w-]+)\s*:\s*([^;{}"']+)/g))
      checkStyle(key, v);
    if (paintFunction.test(value) && !value.includes(":")) checkStyle("background", value);
  }
  if (
    !name.startsWith("apps/api/") &&
    /VITE_GATE_HEADER_VALUE|INTERNAL_PROXY_SECRET|x-internal-proxy-secret/i.test(source)
  )
    fail("SECRET");
  if (emoji.test(source)) fail("ZERO-EMOJI");
  if (name.endsWith(".json")) {
    if (emoji.test(decode(source))) fail("ZERO-EMOJI");
    function visit(obj, key = "", inline = false) {
      if (typeof obj === "string") literal(obj);
      if ((key === "style" || key === "cssText") && typeof obj === "string") declarations(obj);
      if (inline ? controlled(key) : styleField(key))
        checkStyle(
          key,
          typeof obj === "string" || typeof obj === "number" ? String(obj) : undefined,
        );
      if (obj && typeof obj === "object")
        for (const [k, v] of Object.entries(obj)) {
          literal(k);
          visit(v, k, key === "style");
        }
    }
    visit(JSON.parse(source));
    return;
  }
  if (/\.(?:css|html|svg)$/.test(name)) {
    const css = cssText(decode(source));
    if (name.endsWith(".css")) {
      literal(css, false);
      declarations(source);
      return;
    }
    for (const [, styles] of css.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/gi))
      declarations(styles);
    literal(css.replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ""));
    for (const [, key, v] of css.matchAll(
      /\b(fill|stroke|(?:stop-|flood-|lighting-)?color|font(?:-size|-family|-weight)?)\s*=\s*["']([^"']+)["']/gi,
    ))
      checkStyle(key, v);
    return;
  }
  const ast = ts.createSourceFile(name, source, ts.ScriptTarget.Latest, true);
  if (ast.parseDiagnostics.length) fail("SYNTAX");
  const {
    values,
    text: staticText,
    member,
    symbolOf,
    localFunction,
    modified,
    shape,
    style,
    falsy,
    assignFn,
    defineFn,
    reflectApply,
    reflectSet,
    hasLocalObject,
    scalar,
    paintToken,
  } = expressions(ast);
  // A bare filter field in a query or mask in a data record is not a style.
  // At a write site use the complete policy, including these ambiguous names.
  function styleField(key) {
    if (!controlled(key) || /^(?:filter|mask)$/.test(key)) return false;
    // Semantic data such as favoriteColor is common outside CSS. Keep
    // suffix matching open-ended at style sinks, not on ordinary records.
    const prop = normalize(key);
    return (
      !prop.endsWith("-color") ||
      /^(?:accent|background|border|caret|column|flood|lighting|outline|row|scrollbar|stop|tap|text)-/.test(
        prop,
      )
    );
  }
  function styleValue(key, options, badge = false, strict = false) {
    if (!strict && !controlled(key)) return;
    for (const value of options) {
      if (value === paintToken && /^(?:color|background-color)$/.test(normalize(key))) continue;
      if (!scalar(value)) fail("USE-TOKEN");
      if (
        badge &&
        /^(?:brand|informative|important|danger|severe|subtle|success|warning)$/.test(value)
      )
        continue;
      checkStyle(key, String(value));
    }
  }
  function styleText(options) {
    for (const value of options) {
      if (typeof value !== "string") fail("USE-TOKEN");
      declarations(value);
    }
  }
  function write(key, options, strict = false) {
    if (!key) fail("USE-TOKEN");
    if (key === "cssText" || key === "style") styleText(options);
    else styleValue(key, options, false, strict);
  }
  function styleObject(options) {
    for (const obj of options) {
      if (obj === falsy || obj === false || obj === null || obj === undefined) continue;
      if (!shape(obj) || obj.items || modified.has(obj.node)) fail("USE-TOKEN");
      for (const [key, data] of obj.fields) write(key, data, true);
    }
  }
  function checkProps(expr) {
    if (!expr) return;
    for (const obj of values(expr)) {
      if (obj === falsy || obj === false || obj === null || obj === undefined) continue;
      if (shape(obj)) {
        if (modified.has(obj.node)) fail("USE-TOKEN");
        if (obj.fields.has("style")) styleObject(obj.fields.get("style"));
        for (const [key, data] of obj.fields) {
          if (key !== "style" && controlled(key)) styleValue(key, data);
        }
      } else if (hasLocalObject(expr)) {
        fail("USE-TOKEN");
      }
    }
  }
  const aliases = new Map();
  const bindings = new Map();
  const styleAliases = new Set();
  function isStyle(input) {
    const node = unwrap(input);
    return (
      node &&
      (member(node) === "style" ||
        (ts.isIdentifier(node) && styleAliases.has(symbolOf(node))) ||
        values(node).includes(style))
    );
  }
  function list(input, depth = 0) {
    const options = values(input);
    const array = options[0]?.node;
    if (
      depth > 32 ||
      options.length !== 1 ||
      !array ||
      !ts.isArrayLiteralExpression(array) ||
      modified.has(array)
    )
      fail("USE-TOKEN");
    return expand(array.elements, depth + 1);
  }
  function expand(args, depth = 0) {
    return args.flatMap((arg) => (ts.isSpreadElement(arg) ? list(arg.expression, depth) : [arg]));
  }
  function invoke(fn, args, receiver, depth = 0) {
    if (depth > 32) fail("USE-TOKEN");
    const { method, target } = fn;
    if (fn.bound) return invoke(target, [...fn.bound, ...args], fn.receiver, depth + 1);
    if (method === "bind") {
      if (!args.length) fail("USE-TOKEN");
      return { target, receiver: args[0], bound: args.slice(1) };
    }
    if (method === "call") return invoke(target, args.slice(1), args[0], depth + 1);
    if (method === "apply") return invoke(target, list(args[1]), args[0], depth + 1);
    if (method === "reflect") {
      const called = callable(args[0]);
      if (called) return invoke(called, list(args[2]), args[1], depth + 1);
      return;
    }
    const [key, value] = args;
    if (method === "assign") {
      if (isStyle(key)) for (const source of args.slice(1)) styleObject(values(source));
      return;
    }
    if (method === "define") {
      if (isStyle(key)) fail("USE-TOKEN");
      return;
    }
    if (method === "reflectSet") {
      const [target, propKey, propVal] = args;
      if (!target) return;
      const strict = isStyle(target);
      const props = values(propKey);
      for (const prop of props) {
        if (typeof prop !== "string") {
          if (strict) fail("USE-TOKEN");
          continue;
        }
        if (!strict && prop !== "style" && prop !== "cssText" && !styleField(prop)) continue;
        if (!propVal) fail("USE-TOKEN");
        write(prop, values(propVal), strict);
      }
      return;
    }
    if (method === "insertRule" || method === "replaceSync") {
      if (!key) fail("USE-TOKEN");
      styleText(values(key));
      return;
    }
    if (method === "setAttributeNS") {
      const [, attrKey, attrVal] = args;
      const props = values(attrKey);
      if (!receiver || props.some((prop) => typeof prop !== "string" || !prop)) fail("USE-TOKEN");
      if (!attrVal) fail("USE-TOKEN");
      for (const prop of props) write(prop.toLowerCase(), values(attrVal), false);
      return;
    }
    // The method name also covers prototype dispatch. Never let an opaque
    // receiver weaken validation of known CSSOM or DOM writes.
    const props = values(key);
    if (!receiver || props.some((prop) => typeof prop !== "string" || !prop)) fail("USE-TOKEN");
    if (method === "removeProperty") {
      if (args.length !== 1) fail("USE-TOKEN");
      return;
    }
    if (!value) fail("USE-TOKEN");
    for (const prop of props)
      write(
        method === "setAttribute" ? prop.toLowerCase() : prop,
        values(value),
        method === "setProperty",
      );
  }
  const calls = new Map();
  const resolving = new Set();
  function callable(input, depth = 0) {
    if (depth > 48) fail("USE-TOKEN");
    const node = unwrap(input);
    if (!node) return;
    const resolved = values(node);
    if (resolved.includes(assignFn)) return { method: "assign" };
    if (resolved.includes(defineFn)) return { method: "define" };
    if (resolved.includes(reflectApply)) return { method: "reflect" };
    if (resolved.includes(reflectSet)) return { method: "reflectSet" };
    if (ts.isIdentifier(node)) {
      const symbol = symbolOf(node);
      if (aliases.has(symbol) || resolving.has(symbol)) return aliases.get(symbol);
      const values = bindings.get(symbol);
      if (!values) return;
      resolving.add(symbol);
      for (const value of values) {
        const fn = callable(value, depth + 1);
        if (!fn) continue;
        if (aliases.has(symbol) && aliases.get(symbol) !== fn) fail("USE-TOKEN");
        aliases.set(symbol, fn);
      }
      resolving.delete(symbol);
      if (!aliases.has(symbol)) aliases.set(symbol, undefined);
      return aliases.get(symbol);
    }
    if (ts.isCallExpression(node)) return call(node);
    const method = member(node);
    if (!method) return;
    const owner = unwrap(node.expression);
    if (
      /^(?:setAttribute|setAttributeNS|setProperty|removeProperty|insertRule|replaceSync)$/.test(
        method,
      )
    )
      return { method };
    if (method === "assign" && owner.getText(ast) === "Object") return { method };
    if (method === "apply" && owner.getText(ast) === "Reflect") return { method: "reflect" };
    if (/^(?:call|apply|bind)$/.test(method)) {
      const target = callable(owner, depth + 1);
      if (target) return { method, target };
    }
  }
  function call(node) {
    if (calls.has(node)) return calls.get(node);
    calls.set(node, undefined);
    const callee = unwrap(node.expression);
    const fn = callable(callee);
    if (!fn) {
      if (ts.isElementAccessExpression(callee) && !member(callee)) {
        const methods = values(callee.argumentExpression);
        if (
          isStyle(callee.expression) ||
          methods.some(
            (key) =>
              typeof key === "string" &&
              /^(?:setAttribute|setAttributeNS|setProperty|assign|insertRule|replaceSync)$/.test(
                key,
              ),
          )
        )
          fail("USE-TOKEN");
      }
      if (
        !localFunction(callee) &&
        node.arguments.some((arg) => isStyle(ts.isSpreadElement(arg) ? arg.expression : arg))
      )
        fail("USE-TOKEN");
      return;
    }
    const result = invoke(fn, expand(node.arguments), callee.expression);
    calls.set(node, result);
    return result;
  }
  function bindLocal(name, value) {
    const symbol = symbolOf(name);
    if (!symbol) return;
    if (!bindings.has(symbol)) bindings.set(symbol, []);
    bindings.get(symbol).push(value);
    if (isStyle(value)) styleAliases.add(symbol);
  }
  // Index local bindings before checking calls. A callback can be declared
  // earlier in the file than the bound function it closes over.
  function indexBindings(node) {
    if (ts.isVariableDeclaration(node) && node.initializer) {
      if (ts.isIdentifier(node.name)) bindLocal(node.name, node.initializer);
      if (ts.isObjectBindingPattern(node.name)) {
        for (const entry of node.name.elements) {
          const key = entry.propertyName ?? entry.name;
          const method = ts.isIdentifier(key) ? key.text : staticText(key);
          if (
            /^(?:setAttribute|setAttributeNS|setProperty|removeProperty|insertRule|replaceSync)$/.test(
              method,
            )
          )
            aliases.set(symbolOf(entry.name), { method });
          if (method === "assign" && unwrap(node.initializer).getText(ast) === "Object")
            aliases.set(symbolOf(entry.name), { method });
          if (method === "style") styleAliases.add(symbolOf(entry.name));
        }
      }
    }
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(unwrap(node.left))
    )
      bindLocal(unwrap(node.left), node.right);
    ts.forEachChild(node, indexBindings);
  }
  function checkReference(node) {
    if (
      ts.isIdentifier(node) &&
      node.parent.name === node &&
      !ts.isShorthandPropertyAssignment(node.parent) &&
      !ts.isExportSpecifier(node.parent)
    )
      return;
    const fn = callable(node);
    if (!fn || /^(?:reflect|reflectSet|assign|define)$/.test(fn.method)) return;
    let root = node;
    while (unwrap(root.parent) === node) root = root.parent;
    const parent = root.parent;
    if (
      ts.isCallExpression(parent) &&
      (parent.expression === root ||
        (callable(parent.expression)?.method === "reflect" && parent.arguments[0] === root))
    )
      return;
    if (
      (ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent)) &&
      parent.expression === root &&
      /^(?:bind|call|apply)$/.test(member(parent))
    )
      return;
    function local(name) {
      if (!ts.isIdentifier(name)) return false;
      const decl = symbolOf(name)?.valueDeclaration;
      return (
        decl &&
        ts.isVariableDeclaration(decl) &&
        !decl.parent.parent.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)
      );
    }
    if (ts.isVariableDeclaration(parent) && local(parent.name) && parent.initializer === root)
      return;
    if (
      ts.isBinaryExpression(parent) &&
      parent.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      local(parent.left) &&
      (parent.right === root || parent.left === root)
    )
      return;
    // Unanalysed callbacks, returns and container writes could invoke this
    // function with arguments that are absent from the local syntax tree.
    fail("USE-TOKEN");
  }
  function visit(node) {
    if (
      ts.isStringLiteralLike(node) ||
      ts.isJsxText(node) ||
      ts.isTemplateExpression(node) ||
      ts.isBinaryExpression(node)
    ) {
      for (const value of values(node)) if (typeof value === "string") literal(value);
    }
    if (ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) {
      const segment = decode(node.text);
      if (emoji.test(segment)) fail("ZERO-EMOJI");
      if (ui) {
        if (color.test(segment.replace(vector, ""))) fail("USE-TOKEN");
        policy.collect(segment.split(/\s+/), fail);
      }
    }
    if (ui) {
      if (ts.isCallExpression(node)) {
        if (/^(?:window\.)?(?:alert|confirm|prompt)$/.test(node.expression.getText(ast)))
          fail("NATIVE-DIALOG");
        const callee = unwrap(node.expression);
        const fnName = ts.isIdentifier(callee) ? callee.text : member(callee);
        if (
          /^(?:createElement|cloneElement|jsx|jsxs|jsxDEV)$/.test(fnName ?? "") &&
          node.arguments[1]
        )
          checkProps(node.arguments[1]);
      }
      if (ts.isJsxSpreadAttribute(node)) checkProps(node.expression);
      if (ts.isPropertyAssignment(node) || ts.isJsxAttribute(node)) {
        const keyNames = ts.isIdentifier(node.name)
          ? [node.name.text]
          : ts.isComputedPropertyName(node.name)
            ? values(node.name)
                .filter((k) => scalar(k))
                .map(String)
            : staticText(node.name) !== undefined
              ? [staticText(node.name)]
              : [];
        for (const key of keyNames) {
          const semanticColor =
            ts.isJsxAttribute(node) &&
            key === "color" &&
            node.parent.parent.tagName.getText(ast) === "FluentBadge";
          // A self-mapping enum entry such as outline: "outline" is not a CSS value.
          const enumEntry =
            ts.isPropertyAssignment(node) &&
            ts.isStringLiteral(node.initializer) &&
            key === node.initializer.text;
          if (key === "style") styleObject(values(node.initializer));
          else if (key === "cssText") styleText(values(node.initializer));
          else if (
            !enumEntry &&
            (ts.isJsxAttribute(node) ? controlled(key) : styleField(key)) &&
            !(
              ts.isComputedPropertyName(node.name) &&
              (ts.isPropertyAccessExpression(unwrap(node.name)) ||
                ts.isElementAccessExpression(unwrap(node.name)))
            )
          )
            styleValue(key, values(node.initializer), semanticColor);
        }
      }
      if (ts.isShorthandPropertyAssignment(node)) {
        if (node.name.text === "style") styleObject(values(node.name));
        else if (node.name.text === "cssText") styleText(values(node.name));
        else if (styleField(node.name.text)) styleValue(node.name.text, values(node.name));
      }
      if (ts.isBinaryExpression(node) && ts.isAssignmentOperator(node.operatorToken.kind)) {
        const target = unwrap(node.left);
        if (ts.isPropertyAccessExpression(target) || ts.isElementAccessExpression(target)) {
          const strict = isStyle(target.expression);
          const keys = ts.isPropertyAccessExpression(target)
            ? [target.name.text]
            : values(target.argumentExpression);
          for (const key of keys) {
            if (typeof key !== "string") {
              if (strict) fail("USE-TOKEN");
              continue;
            }
            if (!strict && key !== "style" && key !== "cssText" && !styleField(key)) continue;
            if (node.operatorToken.kind !== ts.SyntaxKind.EqualsToken) fail("USE-TOKEN");
            write(key, values(node.right), strict);
          }
        }
      }
      if (
        ts.isIdentifier(node) ||
        ts.isPropertyAccessExpression(node) ||
        ts.isElementAccessExpression(node) ||
        ts.isCallExpression(node)
      )
        checkReference(node);
    }
    ts.forEachChild(node, visit);
  }
  if (ui) indexBindings(ast);
  visit(ast);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  starter();
  const args = process.argv.slice(2);
  const slug = args[0] === "--miniapp" ? args[1] : args[0];
  if (args[0] === "--miniapp" && !slug) throw Error("请指定小程序目录名");
  function walk(dir, files) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (["node_modules", "dist", ".turbo", "coverage"].includes(entry.name)) continue;
      const file = join(dir, entry.name);
      if (entry.isSymbolicLink()) throw Error("Unexpected source link");
      if (entry.isDirectory()) walk(file, files);
      else if (sourceFile(file) || /\.(?:[cm][jt]sx?|html|svg)$/.test(file))
        files.set(file, readFileSync(file, "utf8"));
    }
  }
  const all = !slug || slug === "--all";
  if (all) {
    for (const dir of ["apps", "packages", "plugins", "templates"]) {
      if (!existsSync(dir)) continue;
      const files = new Map();
      walk(dir, files);
      const projects = new Map();
      for (const [file, source] of files) {
        const project = file.split(sep).slice(0, 2).join(sep);
        if (!projects.has(project)) projects.set(project, []);
        projects.get(project).push([file, source]);
      }
      for (const inputs of projects.values()) {
        const buildStyles = guardSources(inputs);
        await buildStyles();
      }
    }
  }
  const names = all ? (existsSync("miniapps") ? readdirSync("miniapps") : []) : [slug];
  for (const name of names) {
    const files = safeBox(name).sources.map((file) => [file, readFileSync(file, "utf8")]);
    const buildStyles = guardSources(files);
    await buildStyles();
  }
  execFileSync(
    process.execPath,
    [fileURLToPath(new URL("./miniapp-cli.mjs", import.meta.url)), "guard", slug ?? "--all"],
    { stdio: "inherit" },
  );
  console.log("Source guards passed");
}
