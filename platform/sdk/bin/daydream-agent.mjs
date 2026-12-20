#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { localAgent } from "../dist/agent.js";

const [raw, caller, mode] = process.argv.slice(2);
const mcp = mode === "--mcp";
if (process.argv.length !== (mcp ? 5 : 4) || !/^[1-9]\d{0,4}$/.test(raw)) {
  console.error("daydream-agent <port> <tool-name> [--mcp]");
  process.exit(2);
}
const agent = localAgent(Number(raw), caller);
const version = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf8"),
).version;
const output = (message) => process.stdout.write(`${JSON.stringify(message)}\n`);
const idType = { type: "string", format: "uuid" };
const schema = (properties = {}, required = Object.keys(properties)) => ({
  type: "object",
  properties,
  required,
  additionalProperties: false,
});
const tools = [
  [
    "pair",
    "Request pairing. Ask the traveler to compare the code in Settings. Only they can approve.",
    schema(),
  ],
  [
    "discover",
    "List only actions and public view operations currently granted to this tool.",
    schema(),
  ],
  [
    "invoke",
    "Call one approved action, scoped object query or public view operation. For an object send exactly the selection from discover. Wait for the traveler to review any privacy prompt. Use a new request UUID. Never automatically replay an uncertain result. requestMicrophone accepts only {}. It checks system restrictions and asks for manual action in the foreground. It cannot start recording or return audio. Never retry a declined request.",
    schema(
      {
        request: idType,
        dream: idType,
        kind: {
          type: "string",
          enum: [
            "invoke",
            "open",
            "read",
            "control",
            "visual",
            "point",
            "object",
            "requestMicrophone",
          ],
        },
        input: { type: "object" },
        name: { type: "string" },
        version: { type: "integer", minimum: 1 },
      },
      ["request", "dream", "kind", "input"],
    ),
  ],
  ["status", "Check a request UUID without repeating an operation.", schema({ request: idType })],
  [
    "cancel",
    "Stop the active request for this tool. Already committed changes cannot be undone.",
    schema(),
  ],
  ["revoke", "End this tool's grant and invalidate pending requests.", schema()],
].map(([name, description, inputSchema]) => ({ name: `dream_${name}`, description, inputSchema }));
function execute(name, args) {
  const tool = tools.find((t) => t.name === name);
  if (
    !tool ||
    !args ||
    typeof args !== "object" ||
    Array.isArray(args) ||
    Object.keys(args).some((k) => !Object.hasOwn(tool.inputSchema.properties, k)) ||
    tool.inputSchema.required.some((k) => !Object.hasOwn(args, k))
  )
    throw Error("INVALID_COMMAND");
  switch (name) {
    case "dream_pair":
      return agent.pair();
    case "dream_discover":
      return agent.discover();
    case "dream_invoke":
      return agent.invoke(args);
    case "dream_status":
      return agent.status(args.request);
    case "dream_cancel":
      return agent.cancel();
    case "dream_revoke":
      return agent.revoke();
  }
}
const safeError = (e) => ({
  error: /^[A-Z_]{1,64}$/.test(e?.message) ? e.message : "INVALID_COMMAND",
  status: e?.status ?? 0,
});
let phase = 0;
let running;
const versions = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
async function rpc(message) {
  const id = message?.id ?? null;
  const response = { jsonrpc: "2.0", id };
  const fail = (code, message) => output({ ...response, error: { code, message } });
  const send = (result) => output({ ...response, result });
  if (
    message?.jsonrpc !== "2.0" ||
    typeof message.method !== "string" ||
    (id !== null && typeof id !== "string" && !Number.isSafeInteger(id))
  )
    return fail(-32600, "Invalid Request");
  const { method, params } = message;
  if (id === null) {
    if (method === "notifications/initialized" && phase === 1) phase = 2;
    if (
      method === "notifications/cancelled" &&
      running !== undefined &&
      params?.requestId === running
    )
      await agent.cancel().catch(() => {});
    return;
  }
  if (method === "ping") return send({});
  if (method === "initialize" && phase === 0) {
    if (typeof params?.protocolVersion !== "string") return fail(-32602, "Invalid protocolVersion");
    phase = 1;
    return send({
      protocolVersion: versions.includes(params.protocolVersion)
        ? params.protocolVersion
        : versions[0],
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: "daydream-agent", version },
    });
  }
  if (phase !== 2) return fail(-32600, "Initialize first");
  if (method === "tools/list") return send({ tools });
  if (method !== "tools/call") return fail(-32601, "Method not found");
  if (!tools.some((t) => t.name === params?.name)) return fail(-32602, "Unknown tool");
  const invoke = params.name === "dream_invoke";
  if (invoke && running !== undefined) return fail(-32600, "An operation is pending");
  if (invoke) running = id;
  try {
    const result = await execute(params.name, params.arguments ?? {});
    send({ content: [{ type: "text", text: JSON.stringify(result) }] });
  } catch (error) {
    send({ isError: true, content: [{ type: "text", text: JSON.stringify(safeError(error)) }] });
  } finally {
    if (invoke) running = undefined;
  }
}
async function dispatch(line) {
  let message;
  try {
    message = JSON.parse(line);
  } catch {
    return output(
      mcp
        ? { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }
        : { error: "INVALID_JSON" },
    );
  }
  if (mcp) return rpc(message);
  try {
    const { op, ...args } = message;
    output({ op, request: args.request, result: await execute(`dream_${op}`, args) });
  } catch (error) {
    output(safeError(error));
  }
}
if (!mcp) {
  try {
    output(await agent.pair());
  } catch (error) {
    output(safeError(error));
    process.exitCode = 1;
  }
}
if (!process.exitCode) {
  let line = "";
  const pending = new Set();
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) {
    line += chunk;
    while (true) {
      const i = line.indexOf("\n");
      if (i === -1) break;
      if (i > 24000) process.exit(2);
      const input = line.slice(0, i).trim();
      line = line.slice(i + 1);
      if (!input) continue;
      if (pending.size >= 8) await Promise.race(pending);
      const job = dispatch(input).finally(() => pending.delete(job));
      pending.add(job);
    }
    if (line.length > 24000) process.exit(2);
  }
  if (line.trim()) await dispatch(line);
  await Promise.allSettled(pending);
}
