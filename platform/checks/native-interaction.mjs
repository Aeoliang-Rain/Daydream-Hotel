// Exercise the public native operations without a browser or a second
// network connection to the identity or community origin.
import assert from "node:assert/strict";

export const media = "application/octet-stream";

export function frame(metadata, body = "") {
  return Buffer.concat([Buffer.from(JSON.stringify(metadata) + "\n"), Buffer.from(body)]);
}

export function splitFrame(bytes) {
  const end = bytes.indexOf(10);
  assert(end > 0, "missing response metadata");
  const metadata = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, end)));
  const headers = new Headers();
  for (const pair of metadata.headers) {
    assert(Array.isArray(pair) && pair.length === 2 && pair.every((s) => typeof s === "string"));
    headers.append(...pair);
  }
  return { ...metadata, headers, body: bytes.subarray(end + 1) };
}

export async function unpack(response) {
  assert.equal(response.status, 200, "native operation rejected with HTTP " + response.status);
  assert.equal(response.headers.get("content-type"), media);
  for (const name of ["location", "set-cookie", "x-hotel-cloud-receipt", "x-hotel-interaction"]) {
    assert(!response.headers.has(name), "inner header escaped the native operation");
  }
  const value = splitFrame(Buffer.from(await response.arrayBuffer()));
  assert(Number.isInteger(value.status) && value.status >= 200 && value.status < 600);
  const text = value.body.toString();
  return { ...value, text, json: () => JSON.parse(text) };
}

export function operation(origin, credentials, path, { method = "GET", headers = {}, body } = {}) {
  return {
    method: "POST",
    headers: { origin, "x-daydream": "4", "content-type": media, ...credentials },
    body: frame({ method, path, headers: Object.entries(headers) }, body),
  };
}

export function callback(origin, cookie, proof, params) {
  return {
    method: "POST",
    headers: {
      origin, cookie, "x-daydream": "4", "x-hotel-interaction": proof,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: params.toString(),
    redirect: "manual",
  };
}
