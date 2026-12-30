import { checkCommand, protectedCommand } from "../../../../platform/sdk/src/business-commands";
import { MlsAuthority } from "../../../../platform/sdk/src/business-mls";
import { RoomAuthority, RoomGrants } from "../../../../platform/sdk/src/business-room";
import {
  type BusinessRequest,
  presentBusiness,
  resolveBusiness,
} from "../../../../platform/sdk/src/local-business";
import type { Invocation } from "../../../../platform/sdk/src/program";
import type { Engine } from "./engine";
import {
  type Dict,
  type Profile,
  active,
  dict,
  encode,
  ensure,
  hash,
  integer,
  isDict,
  same,
  str,
  utf8,
  uuid,
} from "./shared";

type Transaction = {
  ticket: string;
  request: BusinessRequest;
  intent?: Invocation;
  task?: string;
  issued: number;
  steps: Map<string, string>;
  active: boolean;
  membership?: MlsAuthority;
  room?: RoomAuthority;
};
type Sensor = { key: string; spec: Dict; issued: number; preapproved?: string };
const probes = ["locationProbe", "captureProbe", "clipboardProbe"];
const disabled = "LOCAL_PERMISSION_DENIED";
const lifetime = 100_000;

function sensor(d: Dict) {
  const entries = probes.filter((key) => Object.hasOwn(d, key));
  if (!entries.length) return;
  ensure(
    entries.length === 1 &&
      d.validationOnly === true &&
      !Object.hasOwn(d, "memberProbe") &&
      !Object.hasOwn(d, "delegationProbe") &&
      d.limits !== true,
  );
  const key = entries[0]!;
  const spec = { ...dict(d[key]) };
  if (key === "clipboardProbe") {
    if (spec.bytes !== undefined) integer(spec.bytes);
    ensure(Reflect.deleteProperty(spec, "bytes"));
  }
  return { key, spec };
}
function autoPermission(key: string, spec: Dict) {
  if (key === "clipboardProbe" && spec.direction === "write") return "clipboardWrite";
  if (key === "captureProbe" && spec.background === false) {
    if (spec.device === "camera") return "foregroundCamera";
    if (spec.device === "microphone") return "foregroundMicrophone";
  }
  if (key === "locationProbe" && spec.precision === "coarse") {
    if (spec.mode === "once") return "singleLocation";
    if (spec.mode === "foreground") return "continuousLocation";
  }
}
export function automatic(profile: Profile, permission: string) {
  const choice = profile.loginChoices;
  return (
    !choice?.pending &&
    Array.isArray(choice?.localAllowed) &&
    choice.localAllowed.includes(permission) &&
    !choice.localDenied?.includes(permission) &&
    (choice.expires === undefined ||
      (Number.isSafeInteger(choice.expires) && choice.expires > Date.now() / 1000))
  );
}
export function controlled(command: string, d: Dict) {
  return (
    protectedCommand(command, d) ||
    (command === "check" &&
      ["deviceSession", "nextDevice", "startDevice", "endDevice"].some((key) =>
        Object.hasOwn(d, key),
      ))
  );
}

export type Permit = {
  module: string;
  guard: () => void;
  lostReceipt: () => void;
  conflict: (result: Dict) => void;
  finish: (result: unknown, remote?: boolean) => void;
};
export function messageTextHash(request: BusinessRequest) {
  const { name, input } = request.call;
  if (name === "secure.messages.send") return hash(utf8.encode(str(input.text)));
  if (name === "secure.mls.decrypt" && typeof input.ciphertextB64 === "string")
    return hash(utf8.encode(input.ciphertextB64));
  if (
    (name === "secure.mls.post" || name === "secure.mls.encrypt") &&
    typeof input.text === "string"
  ) {
    const body = hash(utf8.encode(input.text));
    if (name === "secure.mls.post") return body;
    const aad = typeof input.aad === "string" ? input.aad : "";
    return Promise.all([body, hash(utf8.encode(aad))]).then((parts) => parts.join(":"));
  }
}

export class Tickets {
  private readonly rooms = new RoomGrants();
  private readonly records = new Map<string, Transaction>();
  private readonly sensors = new Map<string, Sensor>();
  private readonly used = new Set<string>();
  private readonly intents = new Set<string>();
  private timer?: ReturnType<typeof setTimeout>;
  constructor(
    private readonly engine: Engine,
    private readonly profile: Profile,
    private readonly closeDevice: (device: unknown) => void,
    private readonly taskLive: (task: string) => boolean,
  ) {}
  private compile(signal: AbortSignal) {
    return async (module: string, payload: Dict) => {
      this.engine.charge();
      return (await this.engine.invoke(module, payload, signal)).output;
    };
  }
  private prune() {
    clearTimeout(this.timer);
    const now = performance.now();
    for (const [key, t] of this.records)
      if (now - t.issued >= 90000 || (t.task && !this.taskLive(t.task))) this.records.delete(key);
    let remaining = lifetime;
    for (const [key, s] of this.sensors) {
      if (now - s.issued >= lifetime) {
        this.sensors.delete(key);
        if (s.key === "captureProbe") this.closeDevice(s.spec.device);
      } else remaining = Math.min(remaining, s.issued + lifetime - now);
    }
    if (this.sensors.size || this.records.size)
      this.timer = setTimeout(() => this.prune(), Math.max(remaining, 1));
  }
  withdraw(permissions: string[]) {
    for (const [id, s] of this.sensors) {
      if (s.preapproved && permissions.includes(s.preapproved)) {
        this.sensors.delete(id);
        if (s.key === "captureProbe") this.closeDevice(s.spec.device);
      }
    }
  }
  clear() {
    clearTimeout(this.timer);
    this.records.clear();
    this.rooms.clear();
    this.used.clear();
    this.intents.clear();
    this.sensors.clear();
  }
  private store(request: BusinessRequest, intent?: Invocation, task?: string, textHash?: string) {
    this.prune();
    ensure(this.records.size < 16, "BUSY");
    const ticket = crypto.randomUUID();
    this.records.set(ticket, {
      ticket,
      request,
      intent,
      task,
      issued: performance.now(),
      steps: new Map(),
      room: request.call.name.startsWith("secure.")
        ? new RoomAuthority(this.rooms, textHash)
        : undefined,
      active: true,
    });
    this.prune();
    return ticket;
  }
  service(task: string, request: BusinessRequest, textHash?: string) {
    ensure(this.taskLive(task), "TASK_CLOSED");
    this.end(task);
    return this.store(request, undefined, task, textHash);
  }
  serviceReply(task: string, request: BusinessRequest, response: unknown) {
    this.prune();
    const t = Array.from(this.records.values()).find((entry) => entry.task === task);
    ensure(t?.active && same(t.request, request), "CALL_EXPIRED");
    // A matched response is single-use even when its presentation is rejected.
    this.records.delete(t.ticket);
    return t.room ? t.room.presentation(t.request, response) : response;
  }
  end(task: string) {
    for (const [key, t] of this.records) if (t.task === task) this.records.delete(key);
  }
  async dispatch(d: Dict, source: string, signal: AbortSignal, guard: () => void) {
    const id = uuid(d.request);
    ensure(this.intents.size < 8192, "REATTACH_REQUIRED");
    ensure(!this.intents.has(id), "REPLAY");
    this.intents.add(id);
    this.engine.charge();
    const intent = dict(d.intent) as Invocation;
    ensure(encode(intent).length <= 32768, "INPUT_LIMIT");
    const request = await resolveBusiness(
      this.engine.program,
      source,
      intent,
      this.compile(signal),
    );
    const textHash = await messageTextHash(request);
    guard();
    return { ...request, ticket: this.store(request, intent, undefined, textHash) };
  }
  async present(d: Dict, source: string, signal: AbortSignal, guard: () => void) {
    this.prune();
    const id = uuid(d.ticket);
    const t = this.records.get(id);
    ensure(t?.active && t.intent);
    this.records.delete(id);
    if (d.method === "cancel") return { cancelled: true };
    ensure(Object.hasOwn(d, "value") && encode(d.value).length <= 65536, "RESULT_LIMIT");
    const response = t.room ? t.room.presentation(t.request, d.value) : d.value;
    const value = await presentBusiness(
      this.engine.program,
      source,
      t.intent,
      t.request,
      response,
      this.compile(signal),
    );
    guard();
    return { value };
  }
  processor(spec: Dict) {
    this.prune();
    ensure(
      Array.from(this.sensors.values()).some((s) => s.key === "captureProbe" && same(s.spec, spec)),
      disabled,
    );
  }
  authorize(
    command: string,
    d: Dict,
    source: string,
    signal: AbortSignal,
    valid: () => void,
  ): Permit {
    this.prune();
    const probe = command === "check" ? sensor(d) : undefined;
    let transaction: Transaction | undefined;
    let next: string | undefined;
    let previous: Sensor | undefined;
    if (d.deviceSession !== undefined) {
      const key = uuid(d.deviceSession);
      previous = this.sensors.get(key);
      this.sensors.delete(key);
      ensure(
        previous &&
          probe &&
          previous.key === probe.key &&
          same(previous.spec, probe.spec) &&
          d.dreamCall === undefined &&
          d.startDevice === undefined,
        disabled,
      );
      if (d.endDevice === true) {
        ensure(d.nextDevice === undefined, disabled);
        if (previous.key === "captureProbe") this.closeDevice(previous.spec.device);
      } else next = uuid(d.nextDevice);
    } else {
      ensure(d.nextDevice === undefined && d.endDevice === undefined);
      transaction = this.records.get(uuid(d.dreamCall));
      ensure(transaction?.active);
      if (command.startsWith("mls")) {
        const m = dict(d.mls);
        ensure(!this.rooms.known(m.groupId) && !this.rooms.known(m.transportGroup));
        transaction.membership ??= new MlsAuthority();
      }
      checkCommand(
        this.engine.program,
        source,
        transaction.request,
        command,
        d,
        transaction.steps,
        transaction.membership,
        transaction.room,
      );
      if (d.startDevice !== undefined) {
        ensure(probe && this.sensors.size < 16);
        next = uuid(d.startDevice);
      }
    }
    if (next) {
      ensure(!this.used.has(next) && this.used.size < 8192, disabled);
      this.used.add(next);
    }
    const guard = () => {
      active(signal);
      valid();
      if (transaction) {
        this.prune();
        ensure(this.records.get(transaction.ticket) === transaction, "CALL_EXPIRED");
      }
      if (previous) ensure(performance.now() - previous.issued < lifetime, disabled);
    };
    guard();
    const finish = (value: unknown, remote = false) => {
      guard();
      if (command === "sealed" && transaction?.room) {
        ensure(remote);
        transaction.room.accepted(transaction.request, d, value);
      }
      if (remote && command.startsWith("mls") && transaction?.membership) {
        ensure(!transaction.steps.has("mlsPostMessage") || command === "mlsPostMessage");
        const flags = this.engine.program.layers[transaction.request.module]?.secure;
        transaction.membership.accepted(
          transaction.request,
          command,
          d,
          value,
          !!flags?.includes("members"),
        );
        const envelope = dict(value);
        ensure(
          (envelope.state === "CURRENT" || envelope.state === "UPDATE_AVAILABLE") &&
            envelope.epoch === d.epoch,
        );
        transaction.room?.explicit.result(
          transaction.request,
          command,
          dict(d.mls),
          dict(envelope.result),
        );
      }
      if (!probe) return;
      const result = dict(dict(value).result);
      const permission = autoPermission(probe.key, probe.spec);
      result.automaticDevice =
        result.allowed === true &&
        result.automaticDevice === true &&
        !!permission &&
        (!previous || previous.preapproved === permission) &&
        automatic(this.profile, permission);
      if (next && result.allowed === true) {
        // A renewal may already be in flight when withdraw() runs. It cannot
        // turn an automatic stream into a manually approved one.
        if (previous?.preapproved && !result.automaticDevice) {
          if (probe.key === "captureProbe") this.closeDevice(probe.spec.device);
          throw Error(disabled);
        }
        this.sensors.set(next, {
          ...probe,
          issued: performance.now(),
          preapproved: result.automaticDevice ? permission : undefined,
        });
        this.prune();
      } else if (previous?.key === "captureProbe") this.closeDevice(previous.spec.device);
    };
    const lostReceipt = () => {
      guard();
      if (command === "sealed" && transaction?.room)
        transaction.room.lostReceipt(transaction.request, d);
    };
    const conflict = (result: Dict) => {
      guard();
      ensure(command === "mlsSubmitCommit" && transaction?.room && transaction.membership);
      const receipt = transaction.room.explicit.conflictReceipt(dict(d.mls), result);
      // A conflict can also prove that this exact proposal already won.
      if (receipt) finish({ state: "CURRENT", epoch: d.epoch, result: receipt }, true);
    };
    return { module: transaction?.request.module ?? "", guard, finish, lostReceipt, conflict };
  }
}
