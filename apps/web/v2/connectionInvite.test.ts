import { describe, expect, it } from "vitest";
import {
  type ConnectionPolicy,
  checkWebConnection,
  decodeInvite,
  encodeInvite,
  inviteFields,
  readConnection,
} from "./connectionInvite";

const product = "traveler";
const entry = "https://hotel.example";
const proxy = "https://proxy.example:8443";
const policy: ConnectionPolicy = {
  entry,
  proxies: [proxy],
  headers: ["x-hotel-product", "x-route-group"],
  cookies: ["ddh_route", "route_group"],
};
const draft = {
  entry,
  proxy,
  headers: {
    "X-Hotel-Product": product,
    "X-Route-Group": "blue",
    Cookie: "ddh_route=hotel; route_group=blue",
  },
};
const empty = { entry: "", proxy: "", headers: {} };
const fixed =
  "eyJ0eXBlIjoiZGRoLmNvbm5lY3Rpb24iLCJ2IjoxLCJlbnRyeSI6Imh0dHBzOi8vaG90ZWwuZXhhbXBsZSIsImhlYWRlcnMiOltbIlgtSG90ZWwtUHJvZHVjdCIsInRyYXZlbGVyIl0sWyJYLVJvdXRlLUdyb3VwIiwiYmx1ZSJdXSwicHJveHkiOiJodHRwczovL3Byb3h5LmV4YW1wbGU6ODQ0MyIsImNvb2tpZXMiOltbImRkaF9yb3V0ZSIsImhvdGVsIl0sWyJyb3V0ZV9ncm91cCIsImJsdWUiXV19";
const wire = (raw: unknown) =>
  btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify(raw))));
const packet = (fields: object) => wire({ type: "ddh.connection", v: 1, ...fields });
const invitation = (fields: object) => decodeInvite(packet(fields), product);

describe("connection invitation", () => {
  it("round trips a fixed, interoperable, ordered UTF-8 Base64 example", () => {
    expect(encodeInvite(inviteFields(draft, product), product)).toBe(fixed);
    expect(decodeInvite(fixed, product)).toEqual(draft);
    expect(decodeInvite(fixed, product, policy)).toEqual(draft);
    expect(invitation({ entry: "https://例子.测试/" }).entry).toBe(
      "https://xn--fsqu00a.xn--0zwm56d",
    );
  });

  it("omits each unselected field, including individual cookies, in every combination", () => {
    const fields = inviteFields(draft, product);
    expect(fields).toHaveLength(6);
    for (let mask = 1; mask < 64; mask++) {
      const selected = fields.filter((_, index) => (mask & (1 << index)) !== 0);
      const text = encodeInvite(selected, product);
      const raw = JSON.parse(atob(text));
      const decoded = decodeInvite(text, product);
      const included = (name: string) => selected.some((f) => f.name === name);
      expect(raw.entry).toBe(included("酒店入口") ? entry : undefined);
      expect(raw.proxy).toBe(included("代理地址") ? proxy : undefined);
      for (const kind of ["cookies", "headers"] as const) {
        const values = selected.filter((f) => f.kind === kind).map((f) => [f.name, f.value]);
        expect(raw[kind]).toEqual(values.length ? values : undefined);
      }
      expect(decoded.entry).toBe(included("酒店入口") ? entry : "");
      expect(decoded.proxy).toBe(included("代理地址") ? proxy : "");
      expect(decoded.headers.Cookie).toBe(
        raw.cookies?.map((p: string[]) => p.join("=")).join("; "),
      );
      expect(decoded.headers["X-Route-Group"]).toBe(included("X-Route-Group") ? "blue" : undefined);
    }
    expect(() => encodeInvite([], product)).toThrow("INVITE_EMPTY");
    expect(() => invitation({})).toThrow("INVITE_EMPTY");
  });

  it.each(["traveler", "studio", "admin"])("pins the optional product route to %s", (current) => {
    const text = packet({ headers: [["x-Hotel-product", current]] });
    const decoded = decodeInvite(text, current);
    expect(decoded.headers).toEqual({ "x-Hotel-product": current });
    const other = current === "traveler" ? "admin" : "traveler";
    expect(() => decodeInvite(text, other)).toThrow("CONNECTION_PRODUCT");
    expect(() => inviteFields(decoded, other)).toThrow("CONNECTION_PRODUCT");
    expect(() => encodeInvite(inviteFields(decoded, current), other)).toThrow("CONNECTION_PRODUCT");
    expect(decodeInvite(packet({ entry }), current)).toEqual({ ...empty, entry });
  });

  it("excludes private values and credentials even when public and private parameters coexist", () => {
    const fields = inviteFields(
      {
        entry,
        proxy: "https://user:private@proxy.example",
        headers: {
          "X-Api-Key": "private",
          "X-Route-Key": "private",
          "X-Route": "blue",
          "X-Route-Pool": "opaque".repeat(9),
          Cookie: "private_cookie=private; route_group=blue; session=private",
        },
      },
      product,
    );
    expect(fields.map((f) => f.name)).toEqual(["酒店入口", "X-Route", "route_group"]);
    const text = encodeInvite(fields, product);
    expect(atob(text)).not.toContain("private");
    expect(decodeInvite(text, product)).toEqual({
      entry,
      proxy: "",
      headers: { "X-Route": "blue", Cookie: "route_group=blue" },
    });
    expect(inviteFields({ ...empty, proxy: "http://127.0.0.1:8123" }, product)).toEqual([]);
    expect(() =>
      encodeInvite([{ kind: "headers", name: "X-Api-Key", value: "private" }], product),
    ).toThrow("CONNECTION_HEADERS");
  });

  it("supports declared public names without treating an arbitrary X- prefix as shareable", () => {
    const input = {
      entry,
      proxy: "",
      headers: {
        "X-Local-Route-Color": "green",
        "X-Public-Cluster": "east",
        "X-Internal": "private",
        "X-Public-SeSsIoN": "private",
        "X-Route-Access-Token": "private",
        "X-Public-api_kEy": "private",
        Cookie: "area_route=west; public_theme=blue; private_route=private; route_sId=private",
      },
    };
    const fields = inviteFields(input, product);
    expect(fields.map((field) => field.name)).toEqual([
      "酒店入口",
      "X-Local-Route-Color",
      "X-Public-Cluster",
      "area_route",
      "public_theme",
    ]);
    const text = encodeInvite(fields, product);
    expect(atob(text)).not.toContain("private");
    const decoded = decodeInvite(text, product);
    expect(decoded.headers.Cookie).toBe("area_route=west; public_theme=blue");
    expect(() => invitation({ headers: [["X-Public-Auth", "secret"]] })).toThrow();
    expect(() => invitation({ cookies: [["route_pass_word", "secret"]] })).toThrow();
    expect(() => invitation({ cookies: [["public_access", "secret"]] })).toThrow();
    expect(() => invitation({ cookies: [["p_w_public_D", "secret"]] })).toThrow();
    expect(() => invitation({ headers: [["X-Pass-Route-Word", "secret"]] })).toThrow();
    expect(() => invitation({ headers: [["X-Nonpublic", "secret"]] })).toThrow();
  });

  it("enforces the merged header limits on many separately named public fields", () => {
    const headers = Array.from({ length: 16 }, (_, index) => [`X-Route-${index}`, "a"]);
    const cookies = Array.from({ length: 24 }, (_, index) => [`route_${index}`, "a"]);
    expect(Object.keys(invitation({ headers }).headers)).toHaveLength(16);
    expect(invitation({ cookies }).headers.Cookie?.split("; ")).toHaveLength(24);
    expect(() => invitation({ headers, cookies })).toThrow("CONNECTION_HEADERS");
    const tooLong = Array.from({ length: 60 }, (_, index) => [`route_${index}`, "a".repeat(32)]);
    expect(() => invitation({ cookies: tooLong })).toThrow("CONNECTION_HEADERS");
  });

  it("accepts canonical padding and rejects malformed, unbounded or undecodable input", () => {
    const text = packet({ entry });
    const padded = btoa(atob(text) + " ".repeat((5 - (atob(text).length % 3)) % 3));
    expect(padded.endsWith("=")).toBe(true);
    expect(decodeInvite(padded, product)).toEqual({ ...empty, entry });
    const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const noncanonical = `${padded.slice(0, -2) + abc[abc.indexOf(padded.at(-2)!) + 1]}=`;
    for (const bad of [
      "",
      "!!!!",
      "====",
      "A",
      "//79",
      `${text}    `,
      `${text}\r\n`,
      noncanonical,
      padded.slice(0, -1),
      btoa("not JSON"),
      btoa(`\xef\xbb\xbf${atob(text)}`),
      btoa('{"type":"ddh.connection","v":1,"entry":"https://\xc3.example"}'),
    ]) {
      expect(() => decodeInvite(bad, product)).toThrow();
    }
    const limit = btoa(atob(text).padEnd(48 * 1024));
    expect(limit).toHaveLength(64 * 1024);
    expect(decodeInvite(limit, product).entry).toBe(entry);
    expect(() => decodeInvite(`${limit}AAAA`, product)).toThrow("CONNECTION_SIZE");
  });

  it("rejects duplicate JSON keys before collapsing escaped equivalents or nested members", () => {
    for (const members of [
      '"v":1,"v":1',
      '"v":1,"\\u0076":1',
      '"v":1,"entry":"https://a.example"',
      '"v":1,"en\\u0074ry":"https://a.example"',
      '"v":1,"proxy":{},"proxy":"https://b.example"',
    ]) {
      const text = btoa(`{"type":"ddh.connection","entry":"https://b.example",${members}}`);
      expect(() => decodeInvite(text, product)).toThrow("CONNECTION_DUPLICATE");
    }
    expect(() =>
      invitation({
        headers: [
          ["X-Route", "a"],
          ["x-route", "b"],
        ],
      }),
    ).toThrow("CONNECTION_DUPLICATE");
    expect(() =>
      invitation({
        cookies: [
          ["route", "a"],
          ["route", "b"],
        ],
      }),
    ).toThrow("CONNECTION_DUPLICATE");
  });

  it("rejects wrong types, unknown fields, nested pairs, empty lists and disguised reserved fields", () => {
    for (const bad of [
      { v: "1" },
      { v: 2 },
      { v: true },
      { type: "connection" },
      { type: null },
      { policy: true },
      { identity: "placeholder" },
      { password: "private" },
      { trust: [] },
      { ["__proto__"]: { proxy } },
      { entry: [entry] },
      { entry: null },
      { proxy: "" },
      { headers: {} },
      { headers: [] },
      { headers: null },
      { headers: ["X-Route", "a"] },
      { headers: [["X-Route", "a", "b"]] },
      { headers: [["X-Route", ["a"]]] },
      { headers: [["X-Route", 1]] },
      { headers: [["X-Route", "blue\r\n"]] },
      { headers: [["X-Identity-Account", "a"]] },
      { headers: [["X-fOrWaRdEd-For", "a"]] },
      { headers: [["X-Hotel-Visit", "a"]] },
      { headers: [["x-DAYDREAM-context", "a"]] },
      { headers: [["Cookie", "route=x"]] },
      { headers: [["X-API-Key", "a"]] },
      { headers: [["X-Route-Token", "a"]] },
      { headers: [["X-Route", "Bearer foo"]] },
      { cookies: [["__hOst-ddh-admin-session", "a"]] },
      { cookies: [["__Secure-id", "a"]] },
      { cookies: [["session", "a"]] },
      { cookies: [["route_group", "x; session=private"]] },
      { cookies: [["ddh_route", "x=y"]] },
      { cookies: [] },
      { cookies: true },
    ]) {
      expect(() => invitation({ entry, ...bad })).toThrow();
    }
    for (const root of [null, [], 1, true, "a"]) {
      expect(() => decodeInvite(wire(root), product)).toThrow();
    }
  });

  it("allows only HTTPS root URLs without credentials in invitations", () => {
    for (const invalid of [
      "",
      "http://127.0.0.1",
      "http://hotel.example",
      "https://hotel.example/path",
      "https://hotel.example/?",
      "https://hotel.example#",
      "https://hotel.example/../",
      "https://user:private@hotel.example",
      "https://user@hotel.example",
      "https://@hotel.example",
      "https://hotel.example\\",
      " https://hotel.example",
      "https://hotel.example:0",
      "https://",
    ]) {
      expect(() => invitation({ entry: invalid })).toThrow("CONNECTION_ENTRY");
      expect(() => invitation({ proxy: invalid })).toThrow("CONNECTION_PROXY");
    }
  });
});

describe("connection form and browser backend", () => {
  it("supports a bare URL, native proxy input, escaping, and strict manual JSON", () => {
    const read = (headers: string, proxy = "") =>
      readConnection({ entry, headers, proxy }, product);
    expect(read("")).toEqual({ ...empty, entry });
    expect(read("  ", "http://127.0.0.1:8080").proxy).toBe("http://127.0.0.1:8080");
    expect(read("{}", "https://user:private@proxy.example").proxy).toContain("@proxy.example");
    expect(
      read('{"X-Foo":"escaped \\" and \\\\ and :","cookie":"tenant=one=two"}').headers,
    ).toEqual({ "X-Foo": 'escaped " and \\ and :', Cookie: "tenant=one=two" });
    for (const headers of [
      "null",
      "[1]",
      '{"X-Foo":1}',
      '{"X-Foo":"a","X-Foo":"b"}',
      '{"X-Foo":"a","x-foo":"b"}',
      '{"x-foo":"x","x-f\\u006fo":"x"}',
      '{"cookie":"route=a","Cookie":"route=b"}',
      '{"Cookie":"__Host-ddh-admin-session=test"}',
      '{"Cookie":"route=a; route=b"}',
      '{"Cookie":"route=a; missing"}',
      '{"X-Foo":"a\\r\\nb"}',
      '{"X-Daydream":"a"}',
      '{"X-Hotel-Special":"a"}',
      '{"X-Native-Session":"a"}',
      '{"X-Identity-Account":"a"}',
      '{"X-Loopback-Port":"a"}',
      '{"Host":"a"}',
      '{"Authorization":"a"}',
    ]) {
      expect(() => read(headers)).toThrow();
    }
    expect(() => read("{}", "http://not-local.example")).toThrow("CONNECTION_PROXY");
    expect(() => read("{}", "https://proxy.example/?route=a")).toThrow("CONNECTION_PROXY");
  });

  it("counts Cookie as a single header and limits every value", () => {
    const headers = Object.fromEntries(Array.from({ length: 15 }, (_, i) => [`X-Label-${i}`, "a"]));
    const read = (fields: Record<string, string>) =>
      readConnection({ entry, proxy: "", headers: JSON.stringify(fields) }, product);
    expect(read({ ...headers, Cookie: "a=b; c=d" }).headers.Cookie).toBe("a=b; c=d");
    expect(() => read({ ...headers, Cookie: "a=b; c=d", "X-Final": "a" })).toThrow();
    expect(read({ "X-Test": "a".repeat(2048) }).headers["X-Test"]).toHaveLength(2048);
    expect(() => read({ "X-Test": "a".repeat(2049) })).toThrow();
    expect(() => read({ Cookie: `a=${"b".repeat(2047)}` })).toThrow();
  });

  it("rejects off-site entries and locked fields without silently dropping values", () => {
    const allowed = (p: ConnectionPolicy) => checkWebConnection(draft, p, product);
    expect(allowed(policy)).toEqual(draft);
    expect(() => allowed({ ...policy, entry: "https://other.example" })).toThrow(
      "CONNECTION_ENTRY",
    );
    expect(() => allowed({ ...policy, proxies: [] })).toThrow("CONNECTION_PROXY");
    expect(() => allowed({ ...policy, headers: [] })).toThrow("CONNECTION_HEADERS");
    expect(() => allowed({ ...policy, cookies: ["DDH_ROUTE", "route_group"] })).toThrow(
      "CONNECTION_COOKIES",
    );
    for (const restricted of [
      { ...policy, entry: "https://elsewhere.example" },
      { ...policy, proxies: [] },
      { ...policy, headers: [] },
      { ...policy, cookies: [] },
    ]) {
      expect(() => decodeInvite(fixed, product, restricted)).toThrow();
    }
    const partial = packet({ cookies: [["ddh_route", "hotel"]] });
    expect(decodeInvite(partial, product, policy)).toEqual({
      ...empty,
      entry,
      headers: { Cookie: "ddh_route=hotel" },
    });
    for (const invalid of [
      { ...draft, proxy: null },
      { ...draft, headers: null },
      { ...draft, headers: [] },
      { ...draft, context: "old" },
      { ...draft, policy },
      null,
      false,
      Object.create(draft),
    ]) {
      expect(() => checkWebConnection(invalid, policy, product)).toThrow();
    }
  });
});
