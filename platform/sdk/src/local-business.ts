import type { Invocation, Program } from "./program.js";
import { bytes, checkFields } from "./program.js";

export function roomId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(value) &&
    value !== "00000000-0000-0000-0000-000000000000"
  );
}

export function outboxFields(value: unknown, ...names: string[]): value is Record<string, unknown> {
  return (
    !!value &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length === names.length &&
    names.every((key) => Object.hasOwn(value, key))
  );
}

export function validOutboxInput(
  name: "messages.pending" | "messages.discard",
  args: Record<string, unknown>,
) {
  return (
    roomId(args.ref) &&
    (name === "messages.pending"
      ? outboxFields(args, "ref")
      : outboxFields(args, "ref", "id") && roomId(args.id))
  );
}

/** Signed, side-effect-free JS rule. The only variable part of the compiler's
 * JS template is canonical JSON. Neither a signer nor a backend evaluates
 * arbitrary module text. A reference {$:"title"} takes an intent argument.
 * Service, resource, operation and device choices belong to the module. */
export type BusinessRoute = {
  intent: string;
  operation: string;
  source?: string;
  version?: number;
  input: Record<string, unknown>;
  display: "all" | string[];
};
export type BusinessIntent = {
  intent: string;
  operation: string;
  source: string;
  scope: string;
  purpose: string;
};
export type EventFields = BusinessRoute["display"];
export type BusinessRequest = { module: string; call: Invocation; events?: EventFields };
export type BusinessDispatch = BusinessRequest & { ticket: string };
export type LocalExecutor = (module: string, payload: Record<string, unknown>) => Promise<unknown>;
type Dict = Record<string, unknown>;
const object = (v: unknown): v is Dict => !!v && typeof v === "object" && !Array.isArray(v);
const identifier = (v: unknown): v is string =>
  typeof v === "string" &&
  v.length > 0 &&
  v.length <= 64 &&
  v
    .split(".")
    .every((s) => /^[A-Za-z][A-Za-z0-9_-]*$/.test(s) && !["constructor", "prototype"].includes(s));
function requireRule(yes: unknown, error = "INVALID_LOCAL_POLICY"): asserts yes {
  if (!yes) throw Error(error);
}
function validIntent(v: unknown, p: Pick<Program, "actions">): v is string {
  return (
    identifier(v) &&
    !/^(?:app|background|capture|clipboard|compute|content|dream|env|location|members|net|notifications|records|secure)\./.test(
      v,
    ) &&
    !p.actions.some((a) => a.name === v)
  );
}
function canonical(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonical);
  return object(v)
    ? Object.fromEntries(
        Object.keys(v)
          .sort()
          .map((k) => [k, canonical(v[k])]),
      )
    : v;
}
function template(node: unknown, input?: Dict, depth = 0, budget = { remaining: 65536 }): unknown {
  requireRule(depth <= 12);
  if (Array.isArray(node)) {
    requireRule(node.length <= 64);
    return node.map((v) => template(v, input, depth + 1, budget));
  }
  if (!object(node)) {
    requireRule(
      node === null ||
        typeof node === "boolean" ||
        (typeof node === "string" && node.length <= 2048) ||
        Number.isSafeInteger(node),
    );
    return node;
  }
  const keys = Object.keys(node);
  if (Object.hasOwn(node, "$")) {
    const key = node.$;
    requireRule(keys.length === 1 && identifier(key));
    if (!input) return;
    requireRule(Object.hasOwn(input, key), "INVALID_INPUT");
    budget.remaining -= new TextEncoder().encode(JSON.stringify(input[key])).length;
    requireRule(budget.remaining >= 0, "INPUT_LIMIT");
    return input[key];
  }
  requireRule(keys.length <= 64 && keys.every(identifier));
  return Object.fromEntries(keys.map((k) => [k, template(node[k], input, depth + 1, budget)]));
}
function isDisplay(v: unknown): v is EventFields {
  return (
    v === "all" ||
    (Array.isArray(v) && v.length <= 32 && v.every(identifier) && new Set(v).size === v.length)
  );
}
/** Applies an executed local module's field choice to a single device event.
 * The driver owns validation, permissions and precision for every sample. */
export function projectFields(view: EventFields, value: unknown): unknown {
  if (view === "all") return value;
  requireRule(isDisplay(view) && object(value), "INVALID_OUTPUT");
  return Object.fromEntries(
    Object.entries(value).filter(([k]) => k === "error" || view.includes(k)),
  );
}
const begin = "var Dream = Hotel.local(";
const end = ");";
export function localPolicySource(
  policy: unknown,
  program: Pick<Program, "resources" | "actions">,
) {
  requireRule(
    object(policy) &&
      Object.keys(policy).length === 1 &&
      Array.isArray(policy.routes) &&
      policy.routes.length > 0 &&
      policy.routes.length <= 64,
  );
  const seen = new Set<string>();
  for (const route of policy.routes) {
    requireRule(
      object(route) &&
        Object.keys(route).every((k) =>
          ["intent", "operation", "input", "display", "source", "version"].includes(k),
        ) &&
        validIntent(route.intent, program) &&
        identifier(route.operation) &&
        (route.source === undefined || identifier(route.source)) &&
        (route.version === undefined ||
          (typeof route.version === "number" &&
            Number.isSafeInteger(route.version) &&
            route.version > 0 &&
            route.version <= 4294967295)) &&
        object(route.input) &&
        isDisplay(route.display),
    );
    const key = JSON.stringify([route.source, route.intent]);
    requireRule(!seen.has(key));
    seen.add(key);
    template(route.input);
    if (route.operation === "records.request") {
      const resource = route.input.resource;
      requireRule(
        identifier(resource) &&
          program.resources.some((r) => r.id === resource && r.access === "owner") &&
          object(route.input.operation) &&
          identifier(route.input.operation.kind ?? route.input.operation.command) &&
          !(
            Object.hasOwn(route.input.operation, "kind") &&
            Object.hasOwn(route.input.operation, "command")
          ),
      );
    }
    if (route.operation === "clipboard.upload")
      requireRule(
        identifier(route.input.resource) &&
          (route.input.format === "image" || route.input.format === "file"),
      );
    if (["capture.start", "capture.process", "capture.status"].includes(route.operation))
      requireRule(identifier(route.input.device));
    if (["net.request", "net.open", "net.status"].includes(route.operation))
      requireRule(identifier(route.input.service));
    if (
      ["notifications.status", "notifications.send", "notifications.schedule"].includes(
        route.operation,
      )
    )
      requireRule(identifier(route.input.category));
  }
  const source = begin + JSON.stringify(canonical(policy)) + end;
  requireRule(new TextEncoder().encode(source).length <= 65536);
  return source;
}
function jsRoutes(p: Program, id: string): BusinessRoute[] {
  const layer = p.layers[id];
  requireRule(
    layer?.role === "local" &&
      layer.kind === "js" &&
      layer.interface === 1 &&
      !layer.intents &&
      !layer.services?.length &&
      !p.actions.some((a) => a.layer === id),
  );
  const source = new TextDecoder("utf-8", { fatal: true }).decode(bytes(layer));
  requireRule(source.startsWith(begin) && source.endsWith(end));
  const policy = JSON.parse(source.slice(begin.length, -end.length));
  requireRule(localPolicySource(policy, p) === source);
  return policy.routes;
}
function intentRoutes(p: Program, id: string): (BusinessIntent | BusinessRoute)[] {
  const layer = p.layers[id];
  requireRule(layer?.role === "local");
  if (layer.kind === "js") return jsRoutes(p, id);
  const routes = layer.intents ?? [];
  requireRule(Array.isArray(routes) && routes.length <= 64);
  for (const r of routes) {
    requireRule(
      r &&
        Object.keys(r).length === 5 &&
        validIntent(r.intent, p) &&
        identifier(r.source) &&
        identifier(r.operation) &&
        (r.scope === "" || identifier(r.scope)) &&
        typeof r.purpose === "string" &&
        r.purpose.trim() === r.purpose &&
        [...r.purpose].length >= 4 &&
        [...r.purpose].length <= 160 &&
        !/[\p{Cc}\p{Cf}]/u.test(r.purpose),
    );
  }
  return routes;
}
/** Reject ambiguous entry points. Selection is only scheduling. The executed
 * reply must separately pass action, interface, input and scope checks. */
export function verifyLocalBusinesses(p: Program) {
  const { temporaryState, localState, offline } = p.requirements;
  if (temporaryState !== undefined) {
    requireRule(
      typeof temporaryState === "boolean" &&
        (!temporaryState ||
          (!!localState &&
            offline === "online" &&
            p.resources.some(
              (r) =>
                r.id === localState &&
                r.location === "local" &&
                r.access === "owner" &&
                r.kind === "database",
            ) &&
            p.resources.every(
              (r) =>
                r.location !== "local" ||
                (r.id === localState && !r.encrypted && r.classification === "ordinary"),
            ))),
      "INVALID_LOCAL_STATE",
    );
  }
  const seen = new Set<string>();
  for (const [id, layer] of Object.entries(p.layers)) {
    if (layer.role !== "local") {
      requireRule(layer.intents === undefined);
      continue;
    }
    for (const rule of intentRoutes(p, id)) {
      let found = false;
      for (const [source, front] of Object.entries(p.layers)) {
        if (
          front.role !== "frontend" ||
          front.requires[id] !== layer.interface ||
          (rule.source && rule.source !== source)
        )
          continue;
        const key = JSON.stringify([source, rule.intent]);
        requireRule(!seen.has(key));
        seen.add(key);
        found = true;
      }
      requireRule(found);
    }
  }
}
function select(p: Program, source: string, intent: Invocation) {
  const front = p.layers[source];
  requireRule(
    front?.role === "frontend" &&
      object(intent) &&
      validIntent(intent.name, p) &&
      intent.version === 1 &&
      object(intent.input) &&
      Object.keys(intent).length === 3 &&
      new TextEncoder().encode(JSON.stringify(intent)).length <= 32768,
    "OPERATION_DENIED",
  );
  const found: { module: string; rule: BusinessRoute | BusinessIntent }[] = [];
  for (const [module, version] of Object.entries(front.requires)) {
    const layer = p.layers[module];
    if (layer?.role !== "local" || layer.interface !== version) continue;
    for (const rule of intentRoutes(p, module)) {
      if (rule.intent === intent.name && (!rule.source || rule.source === source))
        found.push({ module, rule });
    }
  }
  if (!found.length) throw Error("LOCAL_BACKEND_REQUIRED");
  if (found.length !== 1) throw Error("OPERATION_DENIED");
  return found[0]!;
}
function scopeFor(operation: string, input: Dict) {
  switch (operation.split(".")[0]) {
    case "records":
      return input.resource;
    case "capture":
      return input.device ?? "";
    case "net":
      return input.service ?? "";
    case "notifications":
      return input.category ?? "";
    case "clipboard":
      return input.format ?? "";
    case "location":
      return input.mode ?? "";
    case "background":
      return input.module ?? "";
    default:
      return "";
  }
}
function secureAllowed(flags: readonly string[], name: string, args: Dict) {
  const read = flags.includes("read");
  const send = flags.includes("send");
  const members = flags.includes("members");
  const media = flags.includes("media");
  switch (name) {
    case "mls.device":
    case "mls.summary":
    case "mls.ensureKeyPackages":
    case "mls.exportSnapshotKey":
      return read || send;
    case "mls.fetch":
    case "mls.decrypt":
    case "mls.syncCommits":
    case "mls.syncWelcomes":
    case "history.status":
    case "messages.read":
    case "messages.list":
      return read;
    case "history.requestRecovery":
      return read && Object.keys(args).length === 0;
    case "mls.post":
    case "mls.createGroup":
    case "mls.selfUpdate":
    case "mls.encrypt":
    case "messages.send":
    case "messages.retry":
    case "messages.retract":
      return send;
    case "messages.pending":
    case "messages.discard":
      return send && validOutboxInput(name, args);
    case "mls.shareHistory":
      return read && send && members;
    case "mls.addMember":
    case "mls.removeMember":
      return send && members;
    case "devices.status":
    case "devices.requestVerification":
    case "sessions.close":
    case "sessions.watch":
      return read || send || media || members;
    case "sessions.open":
      return args.access === "read" ? read : args.access === "send" && send;
    case "members.self":
    case "members.invite":
    case "members.remove":
      return members;
    case "attachments.open":
    case "attachments.prepare":
      return media;
    default:
      return false;
  }
}
function declared(p: Program, source: string, module: string, call: Invocation) {
  const f = p.layers[source]!;
  const local = p.layers[module]!;
  const { name, version, input } = call;
  const a = p.actions.find((row) => row.name === name && row.version === version);
  if (a) {
    const target = p.layers[a.layer];
    return (
      target?.role === "cloud" &&
      local.requires[a.layer] === target.interface &&
      f.allow?.includes(name) &&
      a.audience.includes("ui") &&
      checkFields(a.input, input)
    );
  }
  if (version !== 1) return false;
  switch (name.split(".")[0]) {
    case "capture":
      return (
        (name === "capture.stop" && p.capture?.some((r) => r.layer === source)) ||
        (["capture.process", "capture.start", "capture.status"].includes(name) &&
          p.capture?.some(
            (r) =>
              r.layer === source &&
              r.device === input.device &&
              (input.background !== true || r.background) &&
              (name !== "capture.process" || r.processor?.layer === module),
          ))
      );
    case "clipboard":
      return name === "clipboard.upload"
        ? p.clipboard?.some((r) => r.layer === source && r.read.some((f) => f === input.format)) &&
            p.resources.some(
              (r) =>
                r.id === input.resource &&
                r.kind === "folder" &&
                r.access === "owner" &&
                r.location === "cloud" &&
                !r.encrypted,
            )
        : ["clipboard.read", "clipboard.write", "clipboard.status", "clipboard.release"].includes(
            name,
          ) && p.clipboard?.some((r) => r.layer === source);
    case "members":
      return (
        name === "members.me" ||
        (["members.pick", "members.list"].includes(name) &&
          p.members?.some((r) => r.layer === source))
      );
    case "location":
      return (
        ["location.once", "location.watch", "location.status", "location.stop"].includes(name) &&
        p.location?.some((r) => r.layer === source)
      );
    case "dream":
      return !!f.imports?.length && ["dream.discover", "dream.invoke", "dream.file"].includes(name);
    case "secure":
      return secureAllowed(local.secure ?? [], name.slice("secure.".length), input);
    case "records":
      return (
        name === "records.request" &&
        p.resources.some((r) => r.id === input.resource && r.access === "owner") &&
        object(input.operation) &&
        identifier(input.operation.kind ?? input.operation.command) &&
        !(Object.hasOwn(input.operation, "kind") && Object.hasOwn(input.operation, "command"))
      );
    case "background":
      return (
        [
          "background.start",
          "background.stop",
          "background.lifecycle",
          "background.status",
          "background.limits",
        ].includes(name) &&
        p.background?.some(
          (r) =>
            r.source === source &&
            r.module === module &&
            (input.module === undefined || input.module === module),
        )
      );
    case "net":
      return (
        ["net.request", "net.status", "net.read", "net.write", "net.close"].includes(name) &&
        p.connections?.some(
          (r) =>
            r.layers.includes(source) && (input.service === undefined || r.id === input.service),
        )
      );
    case "notifications":
      return (
        [
          "notifications.status",
          "notifications.send",
          "notifications.schedule",
          "notifications.cancel",
          "notifications.listScheduled",
        ].includes(name) &&
        p.notifications?.some(
          (r) =>
            r.layers.includes(source) && (input.category === undefined || r.id === input.category),
        )
      );
    default:
      return name === "env.getLimits" || name === "content.request";
  }
}
export async function resolveBusiness(
  p: Program,
  source: string,
  intent: Invocation,
  execute: LocalExecutor,
): Promise<BusinessRequest> {
  const { module, rule } = select(p, source, intent);
  const reply =
    "input" in rule
      ? {
          call: {
            name: rule.operation,
            version: rule.version ?? 1,
            input: template(rule.input, intent.input),
          },
        }
      : await execute(module, { phase: "dispatch", source, intent });
  const continuous = rule.operation === "capture.start" || rule.operation === "location.watch";
  const eventReply = continuous && !("display" in rule);
  requireRule(
    object(reply) &&
      Object.keys(reply).length === (eventReply ? 2 : 1) &&
      object(reply.call) &&
      Object.keys(reply.call).length === 3 &&
      reply.call.name === rule.operation &&
      Number.isSafeInteger(reply.call.version) &&
      object(reply.call.input),
    "OPERATION_DENIED",
  );
  const call = reply.call as Invocation;
  requireRule(
    (!("scope" in rule) || rule.scope === scopeFor(call.name, call.input)) &&
      declared(p, source, module, call) &&
      new TextEncoder().encode(JSON.stringify(call)).length <= 65536,
    "MODULE_UNDECLARED",
  );
  if (continuous) {
    const events = "display" in rule ? rule.display : reply.events;
    requireRule(isDisplay(events), "OPERATION_DENIED");
    return { module, call, events };
  }
  return { module, call };
}
export async function presentBusiness(
  p: Program,
  source: string,
  intent: Invocation,
  prior: BusinessRequest,
  value: unknown,
  execute: LocalExecutor,
): Promise<unknown> {
  const { module, rule } = select(p, source, intent);
  requireRule(module === prior.module && rule.operation === prior.call.name, "OPERATION_DENIED");
  if ("display" in rule) return projectFields(rule.display, value);
  const reply = await execute(module, {
    phase: "present",
    source,
    intent,
    call: prior.call,
    value,
  });
  requireRule(
    object(reply) && Object.keys(reply).length === 1 && Object.hasOwn(reply, "value"),
    "INVALID_OUTPUT",
  );
  return reply.value;
}
