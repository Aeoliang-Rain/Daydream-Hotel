import type { Program } from "./program.js";

export type ModuleService = {
  source: string;
  action: string;
  operation: string;
  scope: string;
  purpose: string;
};

// The same permissions must still be satisfied by the parent frontend.
// Do not infer approval from a valid declaration.
function supported(p: Program, moduleId: string, rule: ModuleService) {
  const { source, operation: name, scope } = rule;
  const front = p.layers[source];
  if (front?.role !== "frontend") return false;
  const localLayer = p.layers[moduleId];
  const secureFlags =
    localLayer?.role === "local" &&
    front.requires[moduleId] === localLayer.interface &&
    localLayer.secure?.length
      ? localLayer.secure
      : undefined;
  switch (name) {
    case "net.request":
    case "net.status":
      return p.connections?.some(
        (x) =>
          x.id === scope &&
          x.layers.includes(source) &&
          (name === "net.status" || x.protocol === "request"),
      );
    case "records.request":
      return p.resources.some((r) => r.id === scope && r.access === "owner");
    case "members.me":
    case "env.getLimits":
      return !scope;
    case "members.list":
    case "members.pick":
      return (
        !scope &&
        p.members?.some(
          (r) => r.layer === source && (name === "members.pick" ? r.select : r.directory),
        )
      );
    case "location.status":
    case "location.once":
      return !scope && p.location?.some((r) => r.layer === source && r.modes.includes("once"));
    case "dream.discover":
      return front.imports?.includes(scope);
    case "dream.file":
    case "dream.invoke":
      return !!scope && !!front.imports?.length;
    case "clipboard.status":
    case "clipboard.write":
    case "clipboard.read":
      return (
        (scope === "text" || scope === "rich") &&
        p.clipboard?.some(
          (r) =>
            r.layer === source &&
            ((name !== "clipboard.read" && r.write.includes(scope)) ||
              (name !== "clipboard.write" && r.read.includes(scope))),
        )
      );
    case "notifications.status":
    case "notifications.send":
    case "notifications.schedule":
    case "notifications.cancel":
    case "notifications.listScheduled":
      return p.notifications?.some((r) => r.id === scope && r.layers.includes(source));
    case "secure.sessions.open":
      return (scope === "read" || scope === "send") && secureFlags?.includes(scope);
    case "secure.sessions.close":
    case "secure.sessions.watch":
    case "secure.devices.status":
    case "secure.devices.requestVerification":
      return !scope && secureFlags?.some((v) => v === "read" || v === "send");
    case "secure.messages.read":
    case "secure.messages.list":
    case "secure.history.status":
    case "secure.history.requestRecovery":
      return !scope && secureFlags?.includes("read");
    case "secure.messages.send":
    case "secure.messages.pending":
    case "secure.messages.retry":
    case "secure.messages.discard":
    case "secure.messages.retract":
      return !scope && secureFlags?.includes("send");
    case "secure.members.self":
    case "secure.members.invite":
    case "secure.members.remove":
      return !scope && secureFlags?.includes("members");
    case "secure.attachments.prepare":
    case "secure.attachments.open":
      return !scope && secureFlags?.includes("media");
    default:
      return false;
  }
}

export function validModuleServices(p: Program) {
  let count = 0;
  for (const [id, layer] of Object.entries(p.layers)) {
    if (layer.services === undefined) continue;
    if (
      p.requirements.localState !== undefined ||
      layer.role !== "local" ||
      !Array.isArray(layer.services) ||
      !layer.services.length
    )
      return false;
    const seen = new Set<string>();
    for (const rule of layer.services) {
      if (
        ++count > 64 ||
        !rule ||
        Object.keys(rule).length !== 5 ||
        !["action", "source", "purpose", "operation", "scope"].every(
          (k) => Object.hasOwn(rule, k) && typeof rule[k as keyof ModuleService] === "string",
        )
      )
        return false;
      const { source, action, operation, scope, purpose } = rule;
      const key = JSON.stringify([source, action, operation, scope]);
      const front = p.layers[source];
      if (
        seen.has(key) ||
        purpose !== purpose.trim() ||
        [...purpose].length < 4 ||
        [...purpose].length > 160 ||
        /[\p{Cc}\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/u.test(purpose) ||
        !/^[a-zA-Z0-9._-]{0,96}$/.test(scope) ||
        !supported(p, id, rule) ||
        !front?.allow?.includes(action) ||
        front.requires[id] !== layer.interface ||
        !p.actions.some(
          (a) =>
            a.layer === id &&
            a.name === action &&
            a.risk === "low" &&
            a.permission === "compute" &&
            a.audience.length === 1 &&
            a.audience[0] === "ui",
        )
      )
        return false;
      seen.add(key);
    }
  }
  return true;
}
