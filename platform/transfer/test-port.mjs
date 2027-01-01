import { randomInt } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:net";

export function testPort() {
  return probeLoopback(23000, 32000);
}

// Keep recovery restarts clear of ports selected for the stable channel.
export function recoveryPort() {
  return probeLoopback(20000, 23000);
}

// Some hosts allocate ephemeral ports (e.g. 6566) rejected by WHATWG fetch.
// Probe a loopback port outside the restricted ranges, never a fixed port.
async function probeLoopback(min, max) {
  for (let n = 0; n < 16; n++) {
    const socket = createServer();
    socket.listen(randomInt(min, max), "127.0.0.1");
    try {
      await once(socket, "listening");
      const port = socket.address().port;
      socket.close();
      await once(socket, "close");
      return port;
    } catch (e) {
      if (e.code !== "EADDRINUSE" && e.code !== "EACCES") throw e;
    }
  }
  throw Error("no disposable loopback port");
}
