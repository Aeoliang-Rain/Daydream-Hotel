// Process-local DNS for the ephemeral gateway, without editing the host resolver.
import dns from "node:dns";
import { syncBuiltinESMExports } from "node:module";
const lookup = dns.lookup;
const names = new Set([
  "app.example.test",
  "git.example.test",
  "auth.example.test",
  "rauthy-revocation-verifier",
]);
dns.lookup = (host, ...args) => lookup(names.has(host) ? "127.0.0.1" : host, ...args);
syncBuiltinESMExports();
