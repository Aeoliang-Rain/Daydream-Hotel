#!/usr/bin/env node
// One in-process credential, no shell expansion, hotel URL or credential arguments.
import { readFileSync } from "node:fs";
import { studioAgent } from "../dist/agent.js";
const [port, caller, mode] = process.argv.slice(2);
const mcp = mode === "--mcp";
if (process.argv.length !== (mcp ? 5 : 4) || !/^[1-9]\d{0,4}$/.test(port) || Number(port) > 65535) {
  console.error("daydream-studio <port> <tool-name> [--mcp]");
  process.exit(2);
}
const agent = studioAgent(Number(port), caller);
const load = (file) => JSON.parse(readFileSync(new URL(file, import.meta.url), "utf8"));
const { version } = load("../package.json");
const api = load("../automation.openapi.json").paths["/agent/v1/studio-build"].post;
const commands = api.requestBody.content["application/json"].schema.oneOf;
const description = {
  pair: "Ask the creator to compare the displayed code and approve a scope in Windows Studio.",
  capabilities:
    "Check one signed candidate, current login, source policy, host, instance and quota.",
  compile: "Compile one explicitly approved local source bundle. Consumes that approval.",
  publish:
    "Request a compatible publication after review. Requires separate human confirmation in Studio. Never automatically retry.",
  revoke: "Revoke this tool's local approval and discard the in-memory credential.",
};
const tools = commands.map(({ properties: { op, caller: _caller, ...properties }, required }) => ({
  name: `studio_${op.const}`,
  description: description[op.const],
  inputSchema: {
    type: "object",
    properties,
    required: required.filter((key) => Object.hasOwn(properties, key)),
    additionalProperties: false,
  },
}));
const object = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
function valid(x, schema) {
  if (Object.hasOwn(schema, "const")) return x === schema.const;
  if (schema.anyOf) return schema.anyOf.some((part) => valid(x, part));
  if (schema.type === "null") return x === null;
  if (schema.type === "string") {
    return (
      typeof x === "string" &&
      (!schema.minLength || x.length >= schema.minLength) &&
      (!schema.maxLength || x.length <= schema.maxLength) &&
      (schema.format !== "uuid" || /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(x)) &&
      (!schema.pattern || RegExp(schema.pattern).test(x))
    );
  }
  if (schema.type === "object") {
    return (
      object(x) &&
      (schema.required ?? []).every((k) => Object.hasOwn(x, k)) &&
      Object.keys(x).every((k) =>
        Object.hasOwn(schema.properties ?? {}, k)
          ? valid(x[k], schema.properties[k])
          : schema.additionalProperties !== false,
      )
    );
  }
  return !schema.type;
}
async function execute(name, args) {
  const tool = tools.find((t) => t.name === name);
  if (!tool || !valid(args, tool.inputSchema)) throw Error("INVALID_COMMAND");
  switch (name) {
    case "studio_pair":
      return agent.pair();
    case "studio_capabilities":
      return agent.capabilities(args.dream, args.digest);
    case "studio_compile":
      return agent.compile(args.source, args.trial);
    case "studio_publish":
      return agent.publish(args.dream, args.digest, args.base);
    case "studio_revoke":
      return agent.revoke();
    default:
      throw Error("INVALID_COMMAND");
  }
}
const safe = (error) => ({
  error: /^[A-Z_]{1,64}$/.test(error?.message) ? error.message : "INVALID_COMMAND",
  status: error?.status ?? 0,
});
const output = (value) => process.stdout.write(`${JSON.stringify(value)}\n`);
let phase = 0;
async function serve(msg) {
  const id = msg?.id ?? null;
  const send = (data) => output({ jsonrpc: "2.0", id, ...data });
  const fail = (code, message) => send({ error: { code, message } });
  if (
    !object(msg) ||
    msg.jsonrpc !== "2.0" ||
    typeof msg.method !== "string" ||
    (id !== null && typeof id !== "string" && !Number.isSafeInteger(id))
  )
    return fail(-32600, "Invalid request");
  const { method, params } = msg;
  if (id === null) {
    if (method === "notifications/initialized" && phase === 1) phase = 2;
    return;
  }
  if (method === "ping") return send({ result: {} });
  if (method === "initialize" && phase === 0) {
    if (typeof params?.protocolVersion !== "string")
      return fail(-32602, "Invalid protocol version");
    phase = 1;
    return send({
      result: {
        protocolVersion: "2025-06-18",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "daydream-studio", version },
      },
    });
  }
  if (phase !== 2) return fail(-32600, "Initialize first");
  if (method === "tools/list") return send({ result: { tools } });
  if (method !== "tools/call") return fail(-32601, "Method not found");
  if (!tools.some((t) => t.name === params?.name)) return fail(-32602, "Unknown tool");
  try {
    const value = await execute(params.name, params.arguments ?? {});
    send({ result: { content: [{ type: "text", text: JSON.stringify(value) }] } });
  } catch (error) {
    send({
      result: { isError: true, content: [{ type: "text", text: JSON.stringify(safe(error)) }] },
    });
  }
}
async function line(text) {
  try {
    const message = JSON.parse(text);
    if (mcp) return await serve(message);
    if (!object(message) || typeof message.op !== "string") throw Error("INVALID_COMMAND");
    const { op, ...args } = message;
    output(await execute(`studio_${op}`, args));
  } catch (error) {
    output(
      mcp
        ? { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }
        : safe(error),
    );
  }
}
let pending = "";
process.stdin.setEncoding("utf8");
for await (const chunk of process.stdin) {
  const parts = (pending + chunk).split("\n");
  pending = parts.pop();
  if (pending.length > 2 * 1024 * 1024) process.exit(2);
  for (const part of parts) {
    if (part.length > 2 * 1024 * 1024) process.exit(2);
    if (part.trim()) await line(part);
  }
}
if (pending.trim()) await line(pending);
