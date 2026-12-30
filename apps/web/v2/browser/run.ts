import {
  type Action,
  type Program,
  type Resource,
  checkFields,
  verifyProgram,
} from "../../../../platform/sdk/src/program";
import { Engine, Tasks } from "./engine";
import { LocalObjects, type ReadPermissions } from "./objects";
import { capabilities } from "./offline";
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
  uuid,
} from "./shared";
import { Tickets, controlled, messageTextHash } from "./tickets";
import type { Vault } from "./vault";

type State = { revision: number; state: Dict };
type History = { fingerprint: string; reply: Dict };
type Lease = { release: () => void };
const denied = "WEB_CAPABILITY_DISABLED";
const closed = "SESSION_CLOSED";
const invalid = "INVALID_PACKAGE";
function programAccess(profile: Profile, p: Program) {
  const has = (cap: string) => profile.webCapabilities.includes(cap);
  ensure(profile.product === "traveler" && has("dreams"), denied);
  ensure(p.requirements.platforms.includes("web"), "UNSUPPORTED_PLATFORM");
  const locals = Object.entries(p.layers).filter(([, l]) => l.role === "local");
  ensure(!locals.length || has("localCompute"), denied);
  const wasm = locals.filter(([, l]) => l.kind === "wasm");
  ensure(wasm.length <= 10, "SESSION_LIMIT");
  const local = p.resources.filter((r) => r.location === "local" && r.access === "owner");
  ensure(!local.length || has("localState"), denied);
  ensure(!capabilities(p).includes("read") || has("records"), denied);
  ensure(!local.some((r) => r.verification), "VAULT_UNAVAILABLE");
  ensure(!local.some((r) => r.classification === "private") || has("privacy"), denied);
  ensure(!p.actions.some((a) => a.permission === "media.control") || has("mediaPlayback"), denied);
  const state = p.requirements.localState;
  if (state)
    ensure(
      wasm.length === 1 &&
        local.some((r) => r.id === state && r.kind === "database" && !r.encrypted),
      invalid,
    );
  return wasm.map(([id]) => id);
}
export async function prepareProgram(profile: Profile, d: Dict, reply: Dict, signal: AbortSignal) {
  const program = dict(reply.result, invalid) as unknown as Program;
  ensure(
    d.sdk === 5 &&
      d.protocolVersion === 5 &&
      d.manifestVersion === 1 &&
      d.version === program.version,
    invalid,
  );
  await verifyProgram(program, str(d.digest));
  const wasm = programAccess(profile, program);
  const engine = new Engine(program, `${profile.instance}:${profile.id}`);
  for (const layer of wasm) await engine.invoke(layer, undefined, signal, 3000);
  active(signal);
  return engine;
}

export class Run {
  readonly session = crypto.randomUUID();
  readonly owner = crypto.randomUUID();
  private readonly lifetime = new AbortController();
  private front = new AbortController();
  readonly program: Program;
  readonly dream: string;
  readonly digest: string;
  readonly epoch: number;
  readonly hostSdkVersion: string;
  private readonly localState?: Resource;
  private readonly tasks: Tasks;
  private readonly tickets: Tickets;
  private readonly objects: LocalObjects;
  private readonly modules = new Map<string, State>();
  private readonly history = new Map<string, History>();
  private readonly completed = new Set<string>();
  private checked = performance.now();
  private queued = 0;
  private queue = Promise.resolve();
  source = "";
  channel = "";
  networkRun = "";
  constructor(
    private readonly engine: Engine,
    private readonly profile: Profile,
    private readonly vault: Vault,
    private readonly permissions: ReadPermissions,
    data: Dict,
    reply: Dict,
    readonly lease: Lease,
  ) {
    this.program = engine.program;
    this.dream = uuid(data.dream);
    this.digest = str(data.digest);
    this.epoch = integer(reply.epoch);
    this.hostSdkVersion = str(data.hostSdkVersion);
    this.tasks = new Tasks(engine, reply.computeLimits);
    this.tickets = new Tickets(
      engine,
      profile,
      (device) => this.tasks.revokeCapture(device),
      (task) => this.tasks.live(task),
    );
    this.objects = new LocalObjects(vault, permissions);
    this.localState = this.program.resources.find(
      (x) => x.id === this.program.requirements.localState,
    );
  }
  identity() {
    return {
      dream: this.dream,
      digest: this.digest,
      epoch: this.epoch,
      version: this.program.version,
      manifestVersion: 1,
      sdk: 5,
      protocolVersion: 5,
      hostSdkVersion: this.hostSdkVersion,
    };
  }
  private scope() {
    return {
      ...this.identity(),
      program: this.program,
      source: this.source,
      channel: this.channel,
    };
  }
  match(d: Dict) {
    ensure(
      !this.lifetime.signal.aborted &&
        d.dream === this.dream &&
        d.digest === this.digest &&
        d.epoch === this.epoch,
      closed,
    );
  }
  valid() {
    ensure(!this.lifetime.signal.aborted, closed);
    ensure(performance.now() - this.checked < 90000, "RECHECK_REQUIRED");
  }
  update(reply: Dict) {
    ensure(reply.epoch === this.epoch, "DATA_GENERATION_CHANGED");
    if (Object.hasOwn(reply, "computeLimits")) this.tasks.sync(reply.computeLimits);
    this.checked = performance.now();
  }
  private detach() {
    this.front.abort();
    this.front = new AbortController();
    this.permissions.end(this.channel);
    this.source = "";
    this.channel = "";
    this.networkRun = "";
    this.tasks.clear();
    this.tickets.clear();
    this.objects.clear();
    this.history.clear();
    this.completed.clear();
  }
  withdraw(permissions: string[]) {
    this.tickets.withdraw(permissions);
  }
  close(keepLease = false) {
    if (this.lifetime.signal.aborted) return;
    this.lifetime.abort();
    this.detach();
    this.modules.clear();
    if (!keepLease) this.lease.release();
  }
  private actions() {
    const front = this.program.layers[this.source];
    ensure(front?.role === "frontend", closed);
    return this.program.actions.filter((a) => {
      const module = this.program.layers[a.layer];
      return (
        module?.role === "local" &&
        module.kind === "wasm" &&
        a.audience.includes("ui") &&
        front.requires[a.layer] === module.interface &&
        front.allow?.includes(a.name) &&
        a.risk === "low" &&
        ((a.permission === "compute" && ["none", "write"].includes(a.sideEffect)) ||
          (a.permission === "media.control" && a.sideEffect === "device"))
      );
    });
  }
  authorize(command: string, d: Dict, signal: AbortSignal) {
    const id = command === "peer" ? dict(d.from) : d;
    this.match(id);
    ensure(
      this.source &&
        this.channel &&
        (!id.hostSdkVersion || id.hostSdkVersion === this.hostSdkVersion),
      closed,
    );
    ensure(
      command === "local" || id.version === undefined || id.version === this.program.version,
      closed,
    );
    if (
      command === "network" ||
      command === "netIO" ||
      d.localSession !== undefined ||
      d.localChannel !== undefined
    )
      ensure(d.localSession === this.session && d.localChannel === this.channel, closed);
    const channel = this.channel;
    return this.tickets.authorize(command, d, this.source, signal, () => {
      ensure(channel === this.channel, closed);
      this.valid();
    });
  }
  async local(
    d: Dict,
    parent: AbortSignal,
    revalidate: (probe: Dict, signal: AbortSignal) => Promise<Dict>,
  ) {
    this.match(d);
    ensure(d.session === this.session, closed);
    if (d.method === "detach") {
      ensure(d.channel === this.channel && this.channel, closed);
      this.detach();
      return {};
    }
    if (d.method === "attach")
      ensure(d.owner === this.owner && this.program.layers[str(d.frontend)]?.role === "frontend");
    else ensure(d.channel === this.channel && this.channel, closed);
    ensure(this.queued < 12, "BUSY");
    this.queued++;
    const prior = this.queue;
    let done!: () => void;
    this.queue = new Promise<void>((resolve) => {
      done = resolve;
    });
    try {
      await prior;
      this.match(d);
      active(parent);
      if (d.method !== "attach") ensure(d.channel === this.channel && this.channel, closed);
      const before = this.front;
      const signal = AbortSignal.any([parent, before.signal, this.lifetime.signal]);
      if (d.method !== "cancel") {
        const renewed = await revalidate({ ...this.identity(), validationOnly: true }, signal);
        active(signal);
        this.update(renewed);
      }
      if (d.method === "attach") {
        this.detach();
        this.source = str(d.frontend);
        this.channel = crypto.randomUUID();
        this.networkRun = crypto.randomUUID();
        const revision =
          this.modules.size === 1 ? (this.modules.values().next().value?.revision ?? 0) : 0;
        return { channel: this.channel, revision, actions: this.actions() };
      }
      const guard = () => {
        active(signal);
        this.valid();
      };
      guard();
      const permit = controlled("local", d) ? this.authorize("local", d, signal) : undefined;
      const answer = await this.execute(d, signal, permit?.guard ?? guard, permit?.module);
      guard();
      permit?.finish(answer);
      return answer;
    } finally {
      this.queued--;
      done();
    }
  }
  private async execute(
    d: Dict,
    signal: AbortSignal,
    guard: () => void,
    module?: string,
  ): Promise<unknown> {
    switch (d.method) {
      case "dispatch":
        return this.tickets.dispatch(d, this.source, signal, guard);
      case "cancel":
      case "present":
        return this.tickets.present(d, this.source, signal, guard);
      case "resource":
        return this.objects.access(this.scope(), str(module), d, signal, guard);
      case "compute": {
        const actions = this.actions();
        const processor = this.tasks.processor(d, this.source, actions);
        if (processor) this.tickets.processor(processor);
        const answer = await this.tasks.handle(d, this.source, actions, signal, {
          approve: async (task, request) => {
            const textHash = await messageTextHash(request);
            guard();
            return this.tickets.service(task, request, textHash);
          },
          reply: (task, request, response) => this.tickets.serviceReply(task, request, response),
          end: (task) => this.tickets.end(task),
        });
        guard();
        if (processor) this.tickets.processor(processor);
        return answer;
      }
      case "invoke": {
        const action = this.actions().find((a) => a.name === d.name && a.version === d.version);
        ensure(action);
        return this.invoke(action, d, signal, guard, false);
      }
      default:
        throw Error("INVALID_COMMAND");
    }
  }
  async delegated(action: Action, request: Dict, signal: AbortSignal, guard: () => void) {
    this.valid();
    ensure(
      this.localState?.classification !== "private" &&
        action.audience.includes("dream") &&
        action.permission === "compute" &&
        this.program.actions.includes(action),
    );
    return this.invoke(
      action,
      request,
      signal,
      () => {
        active(signal);
        this.valid();
        guard();
      },
      true,
    );
  }
  private async invoke(
    a: Action,
    d: Dict,
    signal: AbortSignal,
    activeRun: () => void,
    delegated: boolean,
  ) {
    let guard = activeRun;
    const { name, version, layer } = a;
    const id = uuid(d.request);
    const input = dict(d.input);
    ensure(checkFields(a.input, input), "INVALID_INPUT");
    const wire = encode([name, version, input]);
    ensure(wire.length <= 16384, "INPUT_LIMIT");
    const fingerprint = await hash(wire);
    let key = "";
    if (this.localState) {
      const resource = this.localState;
      if (resource.classification === "private") {
        this.engine.charge();
        const decision = await this.engine.invoke(
          layer,
          {
            phase: "openState",
            source: this.source,
            resource: resource.id,
            action: { name, version, input },
          },
          signal,
          a.timeoutMs,
        );
        ensure(same(decision.output, { stateRead: resource.id }), "LOCAL_PRIVACY_REQUIRED");
        guard();
      }
      key = `journal:${await hash(encode([resource.classification, this.dream, resource.id]))}`;
      guard = await this.permissions.read(this.scope(), resource, layer, signal, guard);
    }
    guard();
    const old = this.history.get(id);
    if (old) {
      ensure(old.fingerprint === fingerprint && a.idempotent && !delegated, "REPLAY");
      const { media: _, ...cached } = old.reply;
      return { ...cached, replayed: true };
    }
    ensure(!this.completed.has(id), "REPLAY");
    ensure(this.completed.size < 8192, "REATTACH_REQUIRED");
    this.engine.charge(a);
    const compute = a.permission === "compute";
    if (compute) this.tasks.input(input);
    const state = (key ? await this.vault.get<State>(key) : this.modules.get(layer)) ?? {
      revision: 0,
      state: {},
    };
    ensure(
      isDict(state.state) && integer(state.revision, 0, Number.MAX_SAFE_INTEGER - 1) >= 0,
      "INVALID_LOCAL_DATA",
    );
    guard();
    const { output, used } = await this.engine.invoke(
      layer,
      { name, version, input, ...state },
      signal,
      compute ? this.tasks.timeout(a) : a.timeoutMs,
    );
    guard();
    if (compute) this.tasks.output(output);
    if (typeof output.error === "string") {
      ensure(a.errors.includes(output.error), "INVALID_OUTPUT");
      return { error: output.error, revision: state.revision };
    }
    ensure(
      checkFields(a.output, output.value) && !(a.sideEffect === "none" && "state" in output),
      "INVALID_OUTPUT",
    );
    const reply: Dict = { value: output.value, fuel: used, revision: state.revision };
    if ("media" in output) {
      ensure(
        a.permission === "media.control" && (output.media === "play" || output.media === "pause"),
      );
      reply.media = output.media;
    }
    if ("state" in output) {
      const next = { revision: state.revision + 1, state: dict(output.state, "STATE_LIMIT") };
      ensure(encode(next.state).length <= 32768, "STATE_LIMIT");
      const save = () => {
        guard();
        const current = this.modules.get(layer)?.revision ?? 0;
        if (!key) ensure(state.revision === current, "LOCAL_WRITE_CONFLICT");
      };
      if (key) {
        await this.vault.update<State>(
          key,
          (current) => {
            ensure((current?.revision ?? 0) === state.revision, "LOCAL_WRITE_CONFLICT");
            return next;
          },
          save,
        );
      } else {
        save();
        this.modules.set(layer, next);
      }
      reply.revision = next.revision;
    }
    guard();
    if (this.history.size >= 32) this.history.delete(this.history.keys().next().value!);
    this.completed.add(id);
    this.history.set(id, { fingerprint, reply });
    return reply;
  }
}

async function reserve(profile: Profile, dream: string) {
  const name = `ddh:running:${await hash(encode([profile.instance, profile.id, dream]))}`;
  return new Promise<Lease>((resolve, reject) => {
    void navigator.locks
      .request(name, { ifAvailable: true }, (lock) => {
        ensure(lock, "ALREADY_RUNNING");
        return new Promise<void>((release) => resolve({ release }));
      })
      .catch(reject);
  });
}

export class Runs {
  private readonly programs = new Map<string, Run>();
  private readonly opening = new Set<string>();
  constructor(
    private readonly account: Profile,
    private readonly vault: Vault,
    private readonly permissions: ReadPermissions,
  ) {}
  clear() {
    for (const run of this.programs.values()) run.close();
    this.programs.clear();
  }
  withdraw(permissions: string[]) {
    for (const run of this.programs.values()) run.withdraw(permissions);
  }
  end(dream: string) {
    this.programs.get(dream)?.close();
    this.programs.delete(dream);
  }
  find(data: Dict) {
    const run = this.programs.get(uuid(data.dream));
    run?.match(data);
    return run;
  }
  get(data: Dict) {
    const run = this.find(data);
    ensure(run, closed);
    return run;
  }
  authorize(command: string, d: Dict, signal: AbortSignal) {
    return this.get(command === "peer" ? dict(d.from) : d).authorize(command, d, signal);
  }
  checked(d: Dict, reply: Dict) {
    if (typeof d.dream !== "string") return;
    const prior = this.programs.get(d.dream);
    if (prior?.digest === d.digest && prior) {
      if (prior.epoch !== reply.epoch) {
        this.end(d.dream);
        throw Error("DATA_GENERATION_CHANGED");
      }
      prior.update(reply);
    }
  }
  release(d: Dict) {
    const dream = uuid(d.dream);
    const run = this.programs.get(dream);
    if (!run || d.session !== run.session) return false;
    this.end(dream);
    return true;
  }
  async open(d: Dict, signal: AbortSignal, request: () => Promise<Dict>) {
    const dream = uuid(d.dream);
    const prior = this.programs.get(dream);
    if (prior)
      ensure(
        same(d.restart, { session: prior.session, digest: prior.digest, epoch: prior.epoch }),
        "ALREADY_RUNNING",
      );
    else ensure(d.restart === undefined, closed);
    ensure(!this.opening.has(dream), "ALREADY_RUNNING");
    ensure(this.programs.size + this.opening.size < 32 || prior, "SESSION_LIMIT");
    this.opening.add(dream);
    try {
      // Reserve before the cloud open. Duplicate opens, including those in
      // another tab, must not increment visits or consume an authorization.
      const lease = prior?.lease ?? (await reserve(this.account, dream));
      try {
        active(signal);
        const reply = await request();
        const engine = await prepareProgram(this.account, d, reply, signal);
        const { requirements, resources } = engine.program;
        const local = resources.filter((r) => r.location === "local");
        if (!this.vault.persistent && local.some((r) => r.access === "owner")) {
          // A temporary login never falls back to a saved account's vault.
          // Only an explicitly transient ordinary ledger can run in memory.
          const row = local[0];
          ensure(
            this.account.loginChoices?.retention?.retainLocalData === false &&
              requirements.temporaryState === true &&
              requirements.offline === "online" &&
              local.length === 1 &&
              row &&
              row.id === requirements.localState &&
              row.kind === "database" &&
              row.classification === "ordinary" &&
              row.encrypted === false &&
              row.access === "owner",
            "LOCAL_STORAGE_UNAVAILABLE",
          );
        }
        active(signal);
        ensure(prior === this.programs.get(dream), closed);
        const run = new Run(engine, this.account, this.vault, this.permissions, d, reply, lease);
        prior?.close(true);
        this.programs.set(dream, run);
        return { ...reply, local: { session: run.session, owner: run.owner } };
      } catch (e) {
        if (!prior) lease.release();
        throw e;
      }
    } finally {
      this.opening.delete(dream);
    }
  }
  async local(
    d: Dict,
    parent: AbortSignal,
    revalidate: (probe: Dict, signal: AbortSignal) => Promise<Dict>,
  ) {
    const run = this.get(d);
    if (d.method === "release") {
      ensure(d.session === run.session && d.owner === run.owner, closed);
      this.end(run.dream);
      return {};
    }
    return run.local(d, parent, revalidate);
  }
}
