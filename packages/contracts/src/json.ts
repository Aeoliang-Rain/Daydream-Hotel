/**
 * Strict JSON helpers shared by server config parsing and client transports.
 *
 * `JSON.parse` silently lets the last duplicate object key win. Security
 * relevant inputs (custom header configuration, platform probe responses,
 * auth/instance documents) must fail closed when any object level contains a
 * duplicate key. This module validates the raw JSON text before delegating to
 * `JSON.parse`, using a small recursive-descent scanner that decodes string
 * keys (including unicode escapes) so `"a"` and `"\u0061"` compare equal.
 */
export function parseJsonWithoutDuplicateKeys(text: string): unknown {
  const fail = (): never => {
    throw new Error("INVALID_JSON");
  };
  const length = text.length;
  let index = 0;
  const MAX_DEPTH = 64;

  const skipWhitespace = () => {
    while (index < length) {
      const code = text.charCodeAt(index);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) index += 1;
      else break;
    }
  };

  const parseString = (): string => {
    if (text[index] !== '"') return fail();
    index += 1;
    let result = "";
    while (index < length) {
      const code = text.charCodeAt(index);
      if (code === 0x22) {
        index += 1;
        return result;
      }
      if (code < 0x20) return fail();
      if (code === 0x5c) {
        index += 1;
        if (index >= length) return fail();
        const escaped = text[index];
        index += 1;
        switch (escaped) {
          case '"':
          case "\\":
          case "/":
            result += escaped;
            break;
          case "b":
            result += "\b";
            break;
          case "f":
            result += "\f";
            break;
          case "n":
            result += "\n";
            break;
          case "r":
            result += "\r";
            break;
          case "t":
            result += "\t";
            break;
          case "u": {
            const hex = text.slice(index, index + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) return fail();
            result += String.fromCharCode(Number.parseInt(hex, 16));
            index += 4;
            break;
          }
          default:
            return fail();
        }
        continue;
      }
      result += text[index];
      index += 1;
    }
    return fail();
  };

  const parseValue = (depth: number): undefined => {
    if (depth > MAX_DEPTH) return fail();
    skipWhitespace();
    if (index >= length) return fail();
    const ch = text[index];
    if (ch === '"') {
      parseString();
      return;
    }
    if (ch === "{") {
      index += 1;
      skipWhitespace();
      const keys = new Set<string>();
      if (text[index] === "}") {
        index += 1;
        return;
      }
      for (;;) {
        skipWhitespace();
        const key = parseString();
        if (keys.has(key)) {
          throw new Error("DUPLICATE_JSON_KEY");
        }
        keys.add(key);
        skipWhitespace();
        if (text[index] !== ":") return fail();
        index += 1;
        parseValue(depth + 1);
        skipWhitespace();
        if (text[index] === ",") {
          index += 1;
          continue;
        }
        if (text[index] === "}") {
          index += 1;
          return;
        }
        return fail();
      }
    }
    if (ch === "[") {
      index += 1;
      skipWhitespace();
      if (text[index] === "]") {
        index += 1;
        return;
      }
      for (;;) {
        parseValue(depth + 1);
        skipWhitespace();
        if (text[index] === ",") {
          index += 1;
          continue;
        }
        if (text[index] === "]") {
          index += 1;
          return;
        }
        return fail();
      }
    }
    if (text.startsWith("true", index)) {
      index += 4;
      return;
    }
    if (text.startsWith("false", index)) {
      index += 5;
      return;
    }
    if (text.startsWith("null", index)) {
      index += 4;
      return;
    }
    const match = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(index));
    if (!match) return fail();
    index += match[0].length;
    return;
  };

  parseValue(0);
  skipWhitespace();
  if (index !== length) return fail();
  return JSON.parse(text) as unknown;
}

/**
 * Normalizes an arbitrary parsed JSON value into the strict
 * `ServiceCustomHeaders` shape (three groups of `{name,value}` arrays). Any
 * unknown group, unknown item field, non-string value, or non-array group is
 * rejected. Header semantics (limits, trim, forbidden names, duplicates) are
 * validated separately by `validateCustomHeadersGroup`.
 */
export function parseServiceCustomHeadersShape(value: unknown): {
  platform: unknown[];
  auth: unknown[];
  git: unknown[];
} {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("INVALID_CUSTOM_HEADERS");
  }
  const record = value as Record<string, unknown>;
  const allowed = new Set(["platform", "auth", "git"]);
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) throw new Error("INVALID_CUSTOM_HEADERS");
  }
  const group = (name: string) => {
    if (!(name in record)) return [];
    const raw = record[name];
    if (!Array.isArray(raw)) throw new Error("INVALID_CUSTOM_HEADERS");
    for (const item of raw) {
      if (typeof item !== "object" || item === null || Array.isArray(item)) {
        throw new Error("INVALID_CUSTOM_HEADERS");
      }
      const entry = item as Record<string, unknown>;
      const keys = Object.keys(entry);
      if (keys.length !== 2 || !keys.includes("name") || !keys.includes("value")) {
        throw new Error("INVALID_CUSTOM_HEADERS");
      }
      if (typeof entry.name !== "string" || typeof entry.value !== "string") {
        throw new Error("INVALID_CUSTOM_HEADERS");
      }
    }
    return raw;
  };
  return { platform: group("platform"), auth: group("auth"), git: group("git") };
}
