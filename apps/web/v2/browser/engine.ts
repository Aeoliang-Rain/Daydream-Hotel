import type { BusinessRequest } from "../../../../platform/sdk/src/local-business";
import {
  type Action,
  type Program,
  bytes,
  checkFields,
} from "../../../../platform/sdk/src/program";
import { fuel } from "./meter";
import {
  type Dict,
  active,
  dict,
  encode,
  ensure,
  integer,
  isDict,
  same,
  str,
  uuid,
} from "./shared";

// Only the controller talks to storage and hotel services. A disposable,
// network-disabled child worker receives the verified bytes and JSON input.
export class Engine {
  private rates = new Map<string, { at: number; count: number }>();
  constructor(
    readonly program: Program,
    private readonly scope: string,
  ) {}
  charge(action?: Action) {
    for (const [key, limit] of [
      ["", 180],
      ...(action ? [[action.name, integer(action.maxCalls, 1)]] : []),
    ] as [string, number][]) {
      const now = performance.now();
      let window = this.rates.get(key);
      if (!window || now - window.at >= 60000) {
        window = { at: now, count: 0 };
        this.rates.set(key, window);
      }
      ensure(++window.count <= limit, "RATE_LIMIT");
    }
  }
  async invoke(module: string, input: Dict | undefined, signal: AbortSignal, limit = 1000) {
    const descriptor = this.program.layers[module];
    ensure(descriptor?.role === "local" && descriptor.kind === "wasm", "INVALID_MODULE");
    if (input) ensure(encode(input).length <= 131072, "INPUT_LIMIT");
    const mib = integer(this.program.requirements.memoryMiB, 1, 16);
    const code = bytes(descriptor);
    const started = performance.now();
    const timeout = integer(limit, 1, 30000, "COMPUTE_LIMIT");
    const perform = () =>
      new Promise<{ output: Dict; used: number }>((resolve, reject) => {
        active(signal);
        const worker = new Worker(new URL("../StudioWorker.ts", import.meta.url), {
          type: "module",
        });
        const end = (reason?: string) => {
          clearTimeout(watchdog);
          signal.removeEventListener("abort", cancel);
          worker.terminate();
          if (reason) reject(Error(reason));
        };
        const cancel = () => end("CANCELLED");
        signal.addEventListener("abort", cancel, { once: true });
        const watchdog = setTimeout(
          () => end("EXECUTION_TIMEOUT"),
          Math.max(1, timeout - (performance.now() - started)),
        );
        worker.onerror = worker.onmessageerror = () => end("INVALID_MODULE");
        worker.onmessage = ({ data }) => {
          if (performance.now() - started > timeout) return end("EXECUTION_TIMEOUT");
          if (data.error === "COMPUTE_LIMIT") return end("COMPUTE_LIMIT");
          if (data.error || !isDict(data.value)) return end("INVALID_OUTPUT");
          const used = input === undefined ? 0 : data.fuel;
          if (!Number.isSafeInteger(used) || used < 0 || used > fuel) return end("COMPUTE_LIMIT");
          end();
          resolve({ output: data.value, used });
        };
        try {
          worker.postMessage({ code, mib, input, metered: true }, [code.buffer]);
        } catch {
          end("INVALID_MODULE");
        }
      });
    // Share two execution slots across tabs for this account. No unbounded queue.
    const claim = async (n: number): Promise<{ output: Dict; used: number }> =>
      await navigator.locks.request(
        `ddh:wasm:${this.scope}:${n}`,
        { ifAvailable: true },
        (lock) => {
          if (lock) return perform();
          ensure(n < 1, "BUSY");
          return claim(n + 1);
        },
      );
    return claim(0);
  }
}

function limits(value: unknown) {
  const cap = (key: string, max: number) =>
    value == null ? max : Math.min(max, integer(dict(value)[key] ?? 0));
  return {
    slots: cap("computeSlots", 8),
    memoryMiB: cap("computeMemoryMiB", 16),
    bufferBytes: cap("computeBuffer", 262144),
    timeMs: cap("computeTimeMs", 30000),
    idleMs: cap("computeIdleMs", 300000),
    inputBytes: cap("computeInput", 16384),
    outputBytes: cap("computeOutput", 65536),
    fuel,
    stepLimit: 8192,
  };
}

type ServiceRequest = {
  approved: boolean;
  ticket: string;
  command: Dict;
  call: { name: string; input: Dict; version: number };
};
type Services = {
  approve: (task: string, request: BusinessRequest) => Promise<string>;
  reply: (task: string, request: BusinessRequest, response: unknown) => unknown;
  end: (task: string) => void;
};
type Task = {
  module: string;
  state: Dict;
  processor?: Dict;
  mode: "stream" | "session";
  steps: number;
  touched: number;
  revision: number;
  used: number;
  elapsed: number;
  paused: boolean;
  pending?: Dict;
  request?: ServiceRequest;
};
function size(t: Task) {
  return (
    encode(t.state).length +
    (t.pending ? encode(t.pending).length : 0) +
    (t.request ? encode(t.request).length : 0)
  );
}
function summary(id: string, t: Task) {
  return {
    id,
    module: t.module,
    mode: t.mode,
    steps: t.steps,
    revision: t.revision,
    fuelUsed: t.used,
    elapsedMicros: Math.floor(t.elapsed * 1000),
    paused: t.paused,
    ready: !!t.pending,
    bytes: size(t),
  };
}

function scopeOf(op: string, input: Dict) {
  const name = op.split(".")[0];
  switch (name) {
    case "net":
      return input.service;
    case "notifications":
      return input.category;
    case "records":
      return input.resource;
    case "clipboard":
      return input.format;
    case "dream":
      return op === "dream.discover" ? input.name : input.id;
    case "secure":
      return op === "secure.sessions.open" ? input.access : "";
    default:
      return "";
  }
}

export class Tasks {
  private current = limits(undefined);
  private active = new Map<string, Task>();
  constructor(
    private readonly engine: Engine,
    initial: unknown,
  ) {
    this.sync(initial);
  }
  sync(value: unknown) {
    const fresh = limits(value);
    if (!same(fresh, this.current)) this.clear();
    this.current = fresh;
    this.prune();
  }
  clear() {
    this.active.clear();
  }
  live(id: string) {
    this.prune();
    return !!this.active.get(id)?.request?.approved;
  }
  revokeCapture(device: unknown) {
    for (const [id, t] of this.active) if (t.processor?.device === device) this.active.delete(id);
  }
  private prune() {
    for (const [id, t] of this.active)
      if (performance.now() - t.touched >= this.current.idleMs) this.active.delete(id);
  }
  private bytes() {
    return Array.from(this.active.values()).reduce((n, t) => n + size(t), 0);
  }
  private supported() {
    const b = this.current;
    return (
      b.memoryMiB >= this.engine.program.requirements.memoryMiB &&
      b.slots >= 1 &&
      b.bufferBytes >= 2 &&
      b.timeMs >= 1 &&
      b.idleMs >= 1 &&
      b.inputBytes >= 2 &&
      b.outputBytes >= 2
    );
  }
  input(data: unknown) {
    ensure(this.supported(), "COMPUTE_LIMIT");
    ensure(encode(data).length <= this.current.inputBytes, "INPUT_LIMIT");
  }
  output(value: Dict) {
    ensure(encode(value).length <= this.current.outputBytes, "RESULT_LIMIT");
  }
  timeout(a: Action) {
    return Math.min(this.current.timeMs, integer(a.timeoutMs, 1));
  }
  processor(v: Dict, source: string, actions: Action[]) {
    if (!Object.hasOwn(v, "processing")) return;
    const { device, background } = dict(v.processing);
    const spec = this.engine.program.capture?.find(
      (c) => c.layer === source && c.device === device,
    );
    ensure(typeof background === "boolean" && spec?.processor && (!background || spec.background));
    const { layer, action } = spec.processor;
    ensure(
      actions.some(
        (a) =>
          a.permission === "compute" && a.layer === layer && a.name === action && a.version === 1,
      ),
    );
    const args = dict(v.input);
    ensure(
      (v.operation === "compute.load" &&
        args.mode === "session" &&
        !Object.hasOwn(args, "module")) ||
        (v.operation === "compute.step" &&
          args.name === action &&
          args.version === 1 &&
          dict(args.input).sequence === args.step),
    );
    return { device, source, processor: layer, background };
  }
  async handle(
    v: Dict,
    source: string,
    actions: Action[],
    signal: AbortSignal,
    services: Services,
  ) {
    const input = dict(v.input);
    const op = str(v.operation);
    ensure(encode(input).length <= 18432, "INPUT_LIMIT");
    this.prune();
    const processor = this.processor(v, source, actions);
    const modules = new Set(actions.filter((a) => a.permission === "compute").map((a) => a.layer));
    const single = modules.size === 1 ? [...modules][0] : undefined;
    const program = this.engine.program;
    const available = this.supported() && modules.size > 0 && !program.requirements.localState;
    if (op === "compute.status" && !Object.hasOwn(input, "id")) {
      return {
        available,
        active: this.active.size,
        bytes: this.bytes(),
        limits: this.current,
        modules: [...modules].map((module) => ({
          module,
          digest: program.layers[module]!.sha256,
          services: program.layers[module]!.services?.filter((x) => x.source === source) ?? [],
        })),
        module: single ?? null,
        digest: single ? program.layers[single]!.sha256 : null,
      };
    }
    ensure(available, "COMPUTE_LIMIT");
    if (op === "compute.load") {
      const requested = processor?.processor ?? input.module ?? single;
      ensure(typeof requested === "string" && modules.has(requested));
      ensure(input.mode === "session" || input.mode === "stream", "INVALID_INPUT");
      ensure(
        this.bytes() + 2 <= this.current.bufferBytes && this.active.size < this.current.slots,
        "COMPUTE_LIMIT",
      );
      const id = crypto.randomUUID();
      const task: Task = {
        module: requested,
        mode: input.mode,
        processor,
        steps: 0,
        touched: performance.now(),
        revision: 0,
        used: 0,
        elapsed: 0,
        paused: false,
        state: {},
      };
      this.active.set(id, task);
      return summary(id, task);
    }
    if (op === "compute.run") return this.step(input, actions, source, signal);
    const id = uuid(input.id);
    const task = this.active.get(id);
    ensure(task, "TASK_CLOSED");
    if (op === "compute.release" || op === "compute.cancel") {
      this.active.delete(id);
      services.end(id);
      return { closed: true };
    }
    ensure(same(task.processor, processor));
    if (op === "compute.status") return summary(id, task);
    if (op === "compute.authorize") {
      const q = task.request;
      ensure(q && !q.approved && input.ticket === q.ticket);
      q.approved = true;
      q.ticket = crypto.randomUUID();
      task.touched = performance.now();
      try {
        const dreamCall = await services.approve(id, { module: task.module, call: q.call });
        active(signal);
        ensure(this.active.get(id) === task && task.request === q, "TASK_CLOSED");
        return { ticket: q.ticket, dreamCall };
      } catch (error) {
        if (task.request === q) {
          task.request = undefined;
          services.end(id);
        }
        throw error;
      }
    }
    if (op === "compute.reply") {
      const q = task.request;
      // A late reply may carry the same module and call as the current step.
      // Only its rotated challenge identifies the authorization it can finish.
      ensure(q?.approved && q.ticket === input.ticket);
      let response: unknown;
      try {
        ensure(Object.hasOwn(input, "response") && input.response !== undefined, "INVALID_INPUT");
        response = services.reply(id, { module: task.module, call: q.call }, input.response);
      } finally {
        task.request = undefined;
        services.end(id);
      }
      return this.step(q.command, actions, source, signal, task, response);
    }
    ensure(!task.request, "ACCESS_PENDING");
    if (op === "compute.step") return this.step(input, actions, source, signal, task);
    if (op === "compute.pause" || op === "compute.resume") {
      task.paused = op === "compute.pause";
      task.touched = performance.now();
      return summary(id, task);
    }
    ensure(op === "compute.read");
    ensure(!task.paused, "TASK_PAUSED");
    ensure(task.mode === "stream" && task.pending, "NOT_READY");
    ensure(input.step === task.steps, "STEP_CONFLICT");
    const answer = task.pending;
    task.pending = undefined;
    task.touched = performance.now();
    return answer;
  }
  private async step(
    input: Dict,
    actions: Action[],
    source: string,
    signal: AbortSignal,
    task?: Task,
    response?: unknown,
  ): Promise<Dict> {
    const a = actions.find(
      (x) => x.name === input.name && x.version === input.version && x.permission === "compute",
    );
    ensure(a && (!task || task.module === a.layer));
    ensure(checkFields(a.input, input.input), "INVALID_INPUT");
    this.input(input.input);
    if (task) {
      ensure(!task.paused, "TASK_PAUSED");
      ensure(!task.pending, "BACKPRESSURE");
      ensure(task.steps < this.current.stepLimit, "COMPUTE_LIMIT");
      ensure(input.step === task.steps, "STEP_CONFLICT");
    }
    const call: Dict = {
      name: a.name,
      version: a.version,
      input: input.input,
      state: task?.state ?? {},
      revision: task?.revision ?? 0,
    };
    if (response !== undefined) {
      ensure(
        encode(response).length + encode(input.input).length <= this.current.inputBytes,
        "INPUT_LIMIT",
      );
      call.serviceResult = response;
    }
    this.engine.charge(a);
    const started = performance.now();
    const { output, used } = await this.engine.invoke(a.layer, call, signal, this.timeout(a));
    active(signal);
    this.output(output);
    if (task) {
      ensure(task === this.active.get(str(input.id)), "TASK_CLOSED");
      task.elapsed += performance.now() - started;
      task.used += used;
    }
    if (output.service !== undefined) {
      ensure(task && !task.processor && response === undefined && Object.keys(output).length === 1);
      const raw = dict(output.service);
      const name = str(raw.name);
      const args = dict(raw.input);
      ensure(Object.keys(raw).length === 2);
      const layer = this.engine.program.layers[task.module]!;
      const scope = scopeOf(name, args);
      const declaration = layer.services?.find(
        (s) =>
          s.operation === name && s.source === source && s.scope === scope && s.action === a.name,
      );
      ensure(declaration, "MODULE_UNDECLARED");
      const ticket = crypto.randomUUID();
      const service = { name, input: args, version: 1 };
      const next = { ticket, command: input, call: service, approved: false };
      ensure(this.bytes() + encode(next).length <= this.current.bufferBytes, "COMPUTE_BUFFER");
      task.touched = performance.now();
      task.request = next;
      return {
        access: {
          id: input.id,
          ticket,
          module: task.module,
          digest: layer.sha256,
          declaration,
          call: service,
        },
      };
    }
    if (typeof output.error === "string") {
      ensure(a.errors.includes(output.error), "INVALID_OUTPUT");
      return { error: output.error };
    }
    ensure(checkFields(a.output, output.value) && !("media" in output), "INVALID_OUTPUT");
    if (Object.hasOwn(output, "state"))
      ensure(a.sideEffect !== "none" && isDict(output.state), "INVALID_OUTPUT");
    const revision = (task?.revision ?? 0) + Number("state" in output);
    const answer = { value: output.value, fuel: used, revision };
    if (!task) return answer;
    const state = isDict(output.state) ? output.state : task.state;
    const pending = task.mode === "stream" ? answer : undefined;
    const count = this.bytes() - size(task) + size({ ...task, state, pending });
    ensure(encode(state).length <= 32768 && count <= this.current.bufferBytes, "COMPUTE_BUFFER");
    Object.assign(task, {
      state,
      pending,
      revision,
      steps: task.steps + 1,
      touched: performance.now(),
    });
    return task.mode === "stream"
      ? summary(str(input.id), task)
      : { result: answer, task: summary(str(input.id), task) };
  }
}
