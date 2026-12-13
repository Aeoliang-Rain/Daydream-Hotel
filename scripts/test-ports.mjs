import assert from "node:assert/strict";

// Non-overlapping ranges in a single test network. Port zero delegates to the OS.
export function testPort(offset) {
  const base = process.env.DAYDREAM_TEST_PORT_BASE;
  if (base === undefined) return 0;
  assert(/^[1-9]\d{0,4}$/.test(base) && Number(base) + 999 <= 65535, "Invalid port base");
  assert(Number.isInteger(offset) && offset >= 0 && offset < 1000);
  return Number(base) + offset;
}
