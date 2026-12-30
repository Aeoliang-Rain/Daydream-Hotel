// Only for controlled integration projects. This exercises the authenticated
// client runtime; the test runner never fabricates or signs invocation tickets.
import { businessSession } from "../sdk/dist/business-session.js";
import { createHash } from "node:crypto";
import { localPolicySource } from "../sdk/dist/local-business.js";

export function notebookRoutes(resource = "notebook") {
  const route = (intent, operation) => ({
    intent,
    operation: "records.request",
    input: { resource, operation },
    display: "all",
  });
  return [
    route("book.read", { kind: "kvGet", key: { $: "key" } }),
    route("book.keys", { kind: "kvList" }),
    route("book.save", {
      kind: "commit",
      actions: [{ kind: "kvSet", key: { $: "key" }, value: { $: "value" }, overwrite: true }],
    }),
    route("book.erase", {
      kind: "commit",
      actions: [{ kind: "kvDelete", key: { $: "key" }, revision: { $: "revision" } }],
    }),
  ];
}

export function businessLayer(program, routes = notebookRoutes(), requires = {}) {
  const body = Buffer.from(localPolicySource({ routes }, program));
  return {
    role: "local",
    kind: "js",
    version: "0.1.0",
    interface: 1,
    requires,
    body: body.toString("base64url"),
    sha256: createHash("sha256").update(body).digest("hex"),
  };
}

export async function attachBusiness(rpc, identity, opened, frontend = "main") {
  const { session, owner } = opened.local;
  const context = { ...identity, session, epoch: opened.epoch };
  const { channel } = await rpc("local", { ...context, method: "attach", owner, frontend });
  const local = businessSession(rpc, context, { session, channel });
  return async (name, input = {}) => {
    const { ticket, module, call } = await local.dispatch({ name, version: 1, input });
    return {
      ticket,
      module,
      call,
      localSession: session,
      localChannel: channel,
      present: (value) => local.present(ticket, value),
      cancel: () => local.cancel(ticket),
    };
  };
}
