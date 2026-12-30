/** The browser hotel backend owns this state and invokes this check before
 * performing a local operation or signing an authenticated cloud request.
 * Keep the wire protocol aligned with platform/business_commands.rs. */
import { MlsAuthority } from "./business-mls.js";
import type { RoomAuthority } from "./business-room.js";
import type { BusinessRequest } from "./local-business.js";
import type { Program } from "./program.js";
type Fields = Record<string, unknown>;
const object = (v: unknown): v is Fields => !!v && typeof v === "object" && !Array.isArray(v);
const row = (v: unknown): Fields => (object(v) ? v : {});
const uuid = (v: unknown) =>
  typeof v === "string" && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(v);
const probes = ["captureProbe", "locationProbe", "clipboardProbe", "memberProbe"];
const has = (o: Fields, k: string) => Object.hasOwn(o, k);
const one = (v: unknown, ...keys: string[]) => typeof v === "string" && keys.includes(v);
function need(ok: unknown): asserts ok {
  if (!ok) throw Error("OPERATION_DENIED");
}
function text(v: unknown): string {
  need(typeof v === "string" && v.length > 0);
  return v;
}
function normalized(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(normalized);
  return object(v)
    ? Object.fromEntries(
        Object.keys(v)
          .sort()
          .map((k) => [k, normalized(v[k])]),
      )
    : v;
}
function same(a: unknown, b: unknown) {
  return JSON.stringify(normalized(a)) === JSON.stringify(normalized(b));
}
function effect(op: Fields, expected: Fields) {
  if (same(op, expected)) return true;
  const { request, ...args } = op;
  return (
    expected.kind === "commit" && !has(expected, "request") && uuid(request) && same(args, expected)
  );
}
export function protectedCommand(command: string, d: Fields): boolean {
  switch (command) {
    case "local":
      return (
        d.method === "resource" ||
        (d.method === "compute" && d.operation === "compute.load" && has(d, "processing"))
      );
    case "peer":
      return one(d.op, "choices", "discover", "file", "prepare", "invoke", "finish");
    case "check":
      return probes.some((k) => has(d, k)) || d.limits === true;
    case "records":
    case "callFunction":
    case "studioContent":
    case "privacyRead":
    case "syncCachedRead":
      return true;
    case "syncPull":
      return has(d, "dreamCall");
    case "network":
      return (
        one(d.op, "status", "acquire", "claim", "deliver") ||
        (d.op === "pulse" && has(d, "bytes") && d.bytes !== 0)
      );
    case "netIO":
      return one(d.operation, "open", "read", "write");
    case "notifications":
      return one(d.op, "send", "consent", "cancel", "listScheduled");
    case "backgroundRun":
      return one(row(d.backgroundProbe).op, "review", "start");
    case "sealed":
      return row(d.sealed).action !== "close" || has(row(d.sealed), "ref");
    default:
      return command.startsWith("mls");
  }
}
/** One map per live ticket. Device continuations have their own checked,
 * single-use capability and do not consume another business transaction. */
export function checkCommand(
  p: Program,
  source: string,
  request: BusinessRequest,
  command: string,
  d: Fields,
  steps: Map<string, string>,
  membership?: MlsAuthority,
  room?: RoomAuthority,
) {
  const {
    module,
    call: { name, version, input },
  } = request;
  if (command === "privacyRead" || command === "syncPull" || command === "syncCachedRead")
    d.issuingModule = module;
  const once = (stage: string, value = "") => {
    need(!steps.has(stage) && steps.size < 256);
    steps.set(stage, value);
  };
  const repeat = (stage: string, max: number) => {
    const n = Number(steps.get(stage) ?? 0);
    need(n < max);
    steps.set(stage, String(n + 1));
  };
  const privacy = (stage: string) => {
    need(uuid(d.request));
    const id = JSON.stringify(normalized([d.request, d.run, d.resource, d.operation]));
    if (has(d, "prompt")) {
      need(steps.get(stage) === id);
      return repeat("poll", 180);
    }
    once(stage, id);
  };
  switch (command) {
    case "callFunction":
      need(
        d.name === name &&
          d.source === source &&
          d.actionVersion === version &&
          same(d.input, input) &&
          uuid(d.request) &&
          p.actions.some((a) => a.name === name && a.cloud),
      );
      return once(command);
    case "local":
    case "records":
    case "privacyRead":
    case "syncCachedRead":
    case "syncPull": {
      if (command === "local" && d.method === "compute") {
        const cap = row(d.processing);
        need(
          name === "capture.process" &&
            cap.device === input.device &&
            cap.background === input.background &&
            d.operation === "compute.load" &&
            row(d.input).mode === "session" &&
            (!has(row(d.input), "module") || row(d.input).module === module) &&
            steps.has("capture"),
        );
        return once("processor");
      }
      const op = row(d.operation);
      if (name === "clipboard.upload") {
        need(
          one(command, "privacyRead", "records") &&
            d.resource === input.resource &&
            steps.has("clipboard") &&
            uuid(op.request),
        );
        const verb = text(op.command);
        if (verb === "fileBegin") {
          need(
            op.name === `clipboard-${text(input.format)}` &&
              Number.isSafeInteger(op.bytes) &&
              Number(op.bytes) > 0,
          );
          if (!has(d, "prompt")) once("upload", text(op.request));
        } else {
          need(
            one(verb, "filePart", "fileCommit", "fileAbort") &&
              op.request === steps.get("upload") &&
              uuid(op.id),
          );
          if (!steps.has("uploadId")) once("uploadId", text(op.id));
          need(steps.get("uploadId") === op.id);
        }
        const stage = `${verb}:${op.part}`;
        return command === "privacyRead" ? privacy(stage) : once(stage);
      }
      if (command === "privacyRead" && name !== "records.request") {
        const a = p.actions.find((a) => a.name === name && a.version === version);
        need(
          a?.cloud?.operation === "readOwn" &&
            a.cloud.resource === d.resource &&
            same(op, { kind: "readOwn", name, actionVersion: version }),
        );
        return privacy("readOwn");
      }
      need(name === "records.request" && d.resource === input.resource);
      const r = p.resources.find((r) => r.id === d.resource && r.access === "owner");
      need(r);
      const expected = row(input.operation);
      const kind = text(expected.kind ?? expected.command);
      if (command === "local") {
        need(r.location === "local" && d.method === "resource" && op.object === expected.object);
        if (r.encrypted && kind === "put" && op.kind === "put")
          need(op.parent === expected.parent && has(op, "value"));
        else if (r.encrypted && kind === "pick" && op.kind === "pick")
          need((expected.revision ?? null) === (op.parent ?? null));
        else if (
          r.encrypted &&
          ((one(kind, "pick", "preview") && one(op.kind, "part", "cancel")) ||
            (kind === "pick" && op.kind === "finish"))
        ) {
          need(steps.has("resource") && uuid(op.transfer));
          return once(`file/${text(op.kind)}:${op.offset}`);
        } else need(same(op, expected));
        return once("resource", text(d.request));
      }
      need(r.location === "cloud");
      if (command === "syncPull") {
        need(kind === "syncPull" && uuid(d.pullId));
        if (steps.has("pull")) need(steps.get("pull") === d.pullId);
        else once("pull", text(d.pullId));
        return repeat("pages", 4096);
      }
      if (command === "syncCachedRead") {
        need(kind === "syncCachedRead" && d.localDigest === p.layers[module]?.sha256);
        if (has(d, "cacheRequest")) {
          need(
            expected.authorize !== false &&
              typeof d.cacheRequest === "string" &&
              steps.get("cacheRequest") === d.cacheRequest,
          );
          return once("cacheOpened");
        }
        return once("cacheInitial");
      }
      if (command === "records") {
        need(!r.encrypted && effect(op, expected));
        return once("records");
      }
      if (kind === "syncCachedRead") {
        need(expected.authorize !== false && same(op, { kind: "authorizeCacheRead" }));
        if (!has(d, "prompt")) once("cacheRequest", text(d.request));
        return privacy("cacheApproval");
      }
      if (r.encrypted) {
        const action = text(op.command);
        if (action.startsWith("vault"))
          need(op.item === expected.object && op.ownerMember === expected.ownerMember);
        switch (action) {
          case "vaultPrepare":
            need(
              (kind === "put" && op.parent === expected.parent) ||
                (kind === "pick" && (op.parent ?? null) === (expected.revision ?? null)),
            );
            break;
          case "vaultPut":
            need(one(kind, "put", "pick"));
            break;
          case "vaultGet":
            need(
              (one(kind, "get", "preview", "share") && op.revision === expected.revision) ||
                (kind === "membership" && !has(op, "revision")),
            );
            break;
          case "vaultManage":
            need(
              kind === "membership" &&
                op.member === expected.member &&
                op.history === expected.history &&
                same(op.historyWindow, expected.historyWindow),
            );
            break;
          case "vaultTargets":
          case "vaultRelease":
            need(
              kind === "share" &&
                op.revision === expected.revision &&
                op.member === expected.member,
            );
            break;
          case "vaultDelete":
            need(kind === "remove" && op.revision === expected.revision);
            break;
          case "fileBegin":
          case "filePart":
          case "fileCommit":
          case "fileAbort":
            need(kind === "pick" && r.kind === "folder");
            break;
          default:
            throw Error("OPERATION_DENIED");
        }
        return privacy(`${action}:${op.part}`);
      }
      if (kind === "fileShare" && op.command === "filePolicy") {
        need(op.id === expected.id);
        return privacy("filePolicy");
      }
      need(effect(op, expected));
      return privacy("read");
    }
    case "check": {
      need(
        [...probes, "delegationProbe"].filter((k) => has(d, k)).length +
          Number(d.limits === true) ===
          1,
      );
      if (d.limits === true) {
        need(name === "env.getLimits");
        return once("limits");
      }
      if (one(name, "capture.status", "location.status", "clipboard.status"))
        need(!has(d, "startDevice"));
      if (has(d, "captureProbe")) {
        const cap = row(d.captureProbe);
        need(
          cap.source === source &&
            cap.device === input.device &&
            cap.background === input.background &&
            (name === "capture.process"
              ? cap.processor === module
              : name === "capture.status"
                ? p.capture?.some(
                    (r) =>
                      r.layer === source &&
                      r.device === cap.device &&
                      (r.processor ? cap.processor === r.processor.layer : !has(cap, "processor")),
                  )
                : name === "capture.start" && !has(cap, "processor")),
        );
        return once("capture");
      }
      if (has(d, "locationProbe")) {
        const geo = row(d.locationProbe);
        need(
          geo.source === source &&
            one(name, "location.once", "location.watch", "location.status") &&
            geo.mode === input.mode &&
            geo.precision === input.precision,
        );
        return once("location");
      }
      if (has(d, "clipboardProbe")) {
        const clip = row(d.clipboardProbe);
        need(
          clip.source === source &&
            clip.format === input.format &&
            one(clip.direction, "read", "write") &&
            (name === `clipboard.${text(clip.direction)}` ||
              (name === "clipboard.status" && clip.direction === input.direction) ||
              (name === "clipboard.upload" && clip.direction === "read")),
        );
        return once("clipboard");
      }
      const member = row(d.memberProbe);
      need(member.source === source);
      if (name === "members.me" && member.op === "me") return once(name);
      if (name === "members.list" && member.op === "list") {
        need(member.after === input.after);
        return once(name);
      }
      if (name === "members.pick" && member.op === "picker") return repeat("picker", 128);
      need(name === "members.pick" && member.op === "choose" && steps.has("picker"));
      return once("choose");
    }
    case "peer": {
      need(row(d.from).layer === source);
      const op = text(d.op);
      if (name === "dream.discover") {
        if (op === "choices") {
          need(d.target === input.target && d.name === input.name);
          return once(op);
        }
        need(op === "discover" && steps.has("choices"));
        return once(`peer/${text(d.id)}`);
      }
      need(one(name, "dream.invoke", "dream.file") && d.id === input.id);
      if (op === "discover" || (name === "dream.file" && op === "file")) return once(op);
      need(name === "dream.invoke");
      if (op === "finish") need(steps.has("invoke"));
      else
        need(
          one(op, "prepare", "invoke") && same(d.input, input.input) && same(d.file, input.file),
        );
      return once(op);
    }
    case "studioContent":
      need(
        name === "content.request" &&
          d.type === input.type &&
          d.asset === input.asset &&
          d.offset === input.offset &&
          (d.thumbnail === true) === (input.thumbnail === true),
      );
      return once(command);
    case "network":
    case "netIO": {
      const op = text(command === "network" ? d.op : d.operation);
      need(d.source === source);
      need(Reflect.deleteProperty(d, "requestTag"));
      if (
        command === "network" &&
        name === "net.request" &&
        one(op, "acquire", "claim", "deliver")
      ) {
        if (!steps.has("requestTag")) once("requestTag", crypto.randomUUID());
        d.requestTag = steps.get("requestTag");
      }
      if (one(op, "open", "status", "acquire", "claim")) {
        need(
          (name === "net.request" || (name === "net.status" && op === "status")) &&
            d.service === input.service &&
            d.provider === input.provider &&
            (op !== "open" || (d.text ?? "") === (input.text ?? "")),
        );
        return once(op);
      }
      if (op === "deliver") {
        need(
          (name === "net.request" &&
            steps.has("claim") &&
            d.service === input.service &&
            d.provider === input.provider) ||
            (name === "net.read" && d.channel === input.channel),
        );
        return repeat("deliver", 256);
      }
      if (op === "read" && name === "net.request" && steps.has("open")) return repeat(op, 256);
      need(
        name === `net.${op}` &&
          d.channel === input.channel &&
          (op !== "write" ||
            (d.text === input.text && (d.finish === true) === (input.finish === true))),
      );
      return once(op);
    }
    case "notifications": {
      need(d.source === source && d.category === input.category);
      if (name === "notifications.send")
        need(
          one(d.op, "send", "consent") &&
            d.member === input.member &&
            d.kind === (has(input, "member") ? "remote" : "instant"),
        );
      else if (name === "notifications.schedule") {
        need(
          one(d.op, "send", "consent") &&
            d.kind === "scheduled" &&
            (has(input, "at")
              ? d.at === input.at
              : Number.isSafeInteger(input.delay) &&
                Number.isSafeInteger(d.at) &&
                Math.abs(Number(d.at) - Math.floor(Date.now() / 1000) - Number(input.delay)) <= 90),
        );
      } else
        need(
          (name === "notifications.cancel" && d.op === "cancel" && d.id === input.id) ||
            (name === "notifications.listScheduled" && d.op === "listScheduled"),
        );
      return once(d.op === "consent" ? "notification-consent" : command);
    }
    case "backgroundRun": {
      const probe = row(d.backgroundProbe);
      need(
        name === "background.start" &&
          probe.source === source &&
          probe.module === module &&
          ["module", "action", "mode", "version"].every((k) => probe[k] === input[k]),
      );
      return once(text(probe.op));
    }
    default: {
      need(d.source === module && name.startsWith("secure."));
      if (command.startsWith("mls")) {
        need(!has(d, "sealed"));
        const m = row(d.mls);

        const operation = name.slice("secure.mls.".length);
        const allowed: Record<string, string[]> = {
          ensureKeyPackages: ["mlsPublishKeyPackages"],
          createGroup: ["mlsCreateGroup", "mlsPublishKeyPackages"],
          addMember: ["mlsClaimKeyPackage", "mlsSubmitCommit", "mlsFetchCommits"],
          removeMember: ["mlsSubmitCommit", "mlsFetchCommits"],
          selfUpdate: ["mlsSubmitCommit", "mlsFetchCommits"],
          syncWelcomes: [
            "mlsFetchWelcomes",
            "mlsAckWelcome",
            "mlsPublishKeyPackages",
            "mlsFetchCommits",
            "mlsGroupStatus",
          ],
          syncCommits: ["mlsFetchCommits", "mlsGroupStatus"],
          post: ["mlsPostMessage", "mlsGroupStatus", "mlsFetchCommits", "mlsSubmitCommit"],
          summary: ["mlsGroupStatus", "mlsFetchCommits"],
          encrypt: ["mlsGroupStatus", "mlsFetchCommits", "mlsSubmitCommit"],
          fetch: [
            "mlsFetchMessages",
            "mlsPublishKeyPackages",
            "mlsFetchWelcomes",
            "mlsAckWelcome",
            "mlsGroupStatus",
            "mlsFetchCommits",
          ],
          shareHistory: [
            "mlsPrepareHistory",
            "mlsPostMessage",
            "mlsGroupStatus",
            "mlsFetchCommits",
            "mlsCreateGroup",
            "mlsClaimKeyPackage",
            "mlsSubmitCommit",
            "mlsPublishKeyPackages",
          ],
        };
        need(
          name.startsWith("secure.mls.") &&
            has(allowed, operation) &&
            allowed[operation]?.includes(command),
        );
        if (one(command, "mlsPostMessage", "mlsFetchMessages", "mlsPrepareHistory")) {
          need(m.groupId === input.groupId && m.route === input.route);
          if (operation === "fetch") need((m.after ?? 0) === (input.after ?? 0));
          if (operation === "shareHistory")
            need(
              m.sourceId === input.sourceId &&
                m.targetDeviceId === input.targetDeviceId &&
                (command === "mlsPrepareHistory" || steps.has("mlsPrepareHistory")),
            );
          if (operation === "post")
            need(
              !has(m, "sourceId") &&
                !has(m, "targetDeviceId") &&
                m.transportGroup === input.groupId,
            );
        } else if (command === "mlsClaimKeyPackage") {
          need(
            m.targetDevice ===
              (operation === "shareHistory" ? input.targetDeviceId : input.targetDevice),
          );
        } else if (
          !one(operation, "shareHistory", "fetch", "syncWelcomes") &&
          has(input, "groupId") &&
          !one(command, "mlsFetchWelcomes", "mlsAckWelcome", "mlsPublishKeyPackages")
        )
          need(m.groupId === input.groupId);
        need(room && !steps.has("mlsPostMessage"));
        room.explicit.command(operation, command, input, m);
        const authority = membership ?? new MlsAuthority();
        const automatic = authority.command(
          operation,
          command,
          input,
          m,
          !!p.layers[module]?.secure?.includes("members"),
        );
        if (!automatic) {
          if (one(command, "mlsSubmitCommit", "mlsClaimKeyPackage")) repeat(command, 5);
          else if (one(command, "mlsFetchCommits", "mlsAckWelcome", "mlsGroupStatus"))
            repeat(command, 64);
          else once(command);
        }
        return room.explicit.issued(command);
      }
      need(room);
      if (command === "roomDevice") return room.device(request, d);
      need(command === "sealed");
      return room.command(request, d);
    }
  }
}
