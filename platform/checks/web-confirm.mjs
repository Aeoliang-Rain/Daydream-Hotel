// Drive the same two top-level form requests that a browser makes. Use raw
// HTTP because fetch sets Sec-Fetch-Mode to cors for programmatic requests.
import assert from "node:assert/strict";
import { request } from "node:http";

const navigation = { "sec-fetch-dest": "document", "sec-fetch-mode": "navigate" };

function cookies(reply) {
  return reply.headers.getSetCookie?.() ?? reply.headers["set-cookie"] ?? [];
}

function cookie(reply, product, suffix) {
  const name = "ddh-" + product + "-" + suffix + "=";
  const result = cookies(reply).find(
    (item) => item.startsWith(name) || item.startsWith("__Host-" + name),
  );
  assert(result, "Expected an HttpOnly " + suffix + " cookie");
  assert.match(result, /; HttpOnly;/);
  assert.match(result.split(";")[0], /=[A-Za-z0-9_-]{43}$/);
  if (result.startsWith("__Host-")) assert.match(result, /; Secure/);
  return result.split(";")[0];
}

function send(base, path, jar, form, extra) {
  const url = new URL("/client/" + path, base);
  assert.equal(url.hostname, "127.0.0.1");
  assert.equal(url.protocol, "http:");
  return new Promise((resolve, reject) => {
    const req = request(
      url,
      {
        method: form ? "POST" : "GET",
        headers: {
          ...navigation,
          cookie: jar,
          ...(form && {
            origin: "null",
            "sec-fetch-user": "?1",
            "content-type": "application/x-www-form-urlencoded",
          }),
          ...extra,
        },
      },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (s) => {
          text += s;
        });
        res.on("end", () => resolve({ headers: res.headers, status: res.statusCode, text }));
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    req.setTimeout(30000, () => req.destroy(Error("Local confirmation timed out")));
    req.end(form?.toString());
  });
}

function parseForm(page) {
  assert.equal(page.status, 200, page.text.slice(0, 120));
  const csp = page.headers["content-security-policy"];
  assert.match(csp, /sandbox allow-forms/);
  assert.match(csp, /script-src 'none'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.equal(page.headers["cache-control"], "no-store");
  const csrf = page.text.match(/type="hidden" name="csrf" value="([A-Za-z0-9_-]{43})"/)?.[1];
  assert(csrf, "Missing local confirmation token");
  return new URLSearchParams({ csrf });
}

export async function confirmWeb(
  base,
  callback,
  {
    product = "traveler",
    prefix = "/",
    decision = "allow",
    enabled,
    permit = [],
    retention,
    extra = {},
    completed = () => {},
  } = {},
) {
  assert.equal(callback.status, 303);
  assert.equal(
    callback.headers.get?.("location") ?? callback.headers.location,
    prefix + "client/confirmation",
  );
  assert(!cookies(callback).some((item) => item.includes("-session=")));
  const jar = cookie(callback, product, "confirmation");
  // Fetching a form as a script does not grant access to its token.
  assert.equal(
    (
      await send(base, "confirmation", jar, null, {
        ...extra,
        "sec-fetch-mode": "cors",
        "sec-fetch-dest": "empty",
      })
    ).status,
    403,
  );
  const page = await send(base, "confirmation", jar, null, extra);
  const form = parseForm(page);
  for (const [, name, checked] of page.text.matchAll(
    /type="checkbox" name="([^"]+)" value="1"( checked)?>/g,
  )) {
    if (name.startsWith("enable.")) {
      if (enabled === undefined || enabled.includes(name.slice(7))) form.set(name, "1");
    } else if (checked || (name.startsWith("permit.") && permit.includes(name.slice(7)))) {
      form.set(name, "1");
    }
  }
  for (const name of permit) assert.equal(form.get("permit." + name), "1");
  if (retention) {
    for (const [key, value] of Object.entries(retention)) {
      assert(page.text.includes('name="' + key + '"'));
      if (value) form.set(key, "1");
      else form.delete(key);
    }
  }
  form.set("decision", decision);
  const activation = await send(base, "confirm", jar, form, extra);
  assert.equal(activation.status, 303, activation.text.slice(0, 140));
  assert.equal(activation.headers.location, prefix + (decision === "cancel" ? "?cancelled" : ""));
  assert.equal((await send(base, "confirm", jar, form, extra)).status, 401);
  completed(activation);
  if (decision === "cancel") {
    assert(!cookies(activation).some((item) => item.includes("-session=")));
    return "";
  }
  return cookie(activation, product, "session") + "; " + cookie(activation, product, "visit");
}

export async function reviewLocal(base, session, revoked, options = {}) {
  const { product = "traveler", extra = {} } = options;
  const page = await send(base, "permissions", session, null, extra);
  const form = parseForm(page);
  form.set("decision", revoked ? "revoke" : "cancel");
  for (const name of revoked ?? []) {
    assert(page.text.includes('name="' + name + '"'));
    form.set(name, "1");
  }
  const jar = cookie(page, product, "confirmation");
  const response = await send(base, "permissions", jar, form, extra);
  assert.equal(response.status, 200);
  assert.equal((await send(base, "permissions", jar, form, extra)).status, 401);
}
