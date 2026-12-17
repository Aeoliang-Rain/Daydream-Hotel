import assert from "node:assert/strict";
import { once } from "node:events";

// Non-overlapping ranges in a single test network. Port zero delegates to the OS.
export function testPort(offset) {
  const base = process.env.DAYDREAM_TEST_PORT_BASE;
  if (base === undefined) return 0;
  assert(/^[1-9]\d{0,4}$/.test(base) && Number(base) + 999 <= 65535, "Invalid port base");
  assert(Number.isInteger(offset) && offset >= 0 && offset < 1000);
  return Number(base) + offset;
}

// 10–14 are reserved for the identity stack, 20–29 for startup probes,
// 30–39 for the gateway. Browser HTTP probes share 50–59 (even slots only).
// Native OIDC callback pairs bind before deriving the redirect at 100–109 and 400–409.
export async function listenProbe(server, offset) {
  assert([20, 21, 30, 31, 50, 52, 100, 400].includes(offset));
  const end = offset - (offset % 10) + 10;
  for (let slot = offset; ; slot += 2) {
    const requested = testPort(slot);
    server.listen(requested, "127.0.0.1");
    try {
      await once(server, "listening");
      return server.address().port;
    } catch (error) {
      if (error.code !== "EADDRINUSE" || !requested || slot + 2 >= end) throw error;
    }
  }
}
