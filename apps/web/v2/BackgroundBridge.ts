import type {
  BackgroundActivity,
  BackgroundDeclaration,
  BackgroundLimits,
  LifecycleEvent,
} from "../../../platform/sdk/src/background";
import type { Invocation, Program } from "../../../platform/sdk/src/program";
type Dict = Record<string, unknown>;
export type Limits = Pick<BackgroundLimits, "intervalMs" | "seconds">;
type Lease = Limits & { review: string; id?: string };
export type HostBackgroundEvent =
  | { name: "app.lifecycle"; value: { event: LifecycleEvent } }
  | { name: "background.stopped"; value: BackgroundActivity };
export type Ask = { spec: BackgroundDeclaration; limit: Limits; keep: boolean };
type Task = {
  hosted: boolean;
  id: string;
  local: string;
  target: Dict;
  input: Dict;
  deadline: number;
  steps: number;
  limit: Limits;
};
export interface Driver {
  platform: BackgroundLimits["platform"];
  resident?: (
    op: "available" | "start" | "status" | "stop",
    args: Dict,
  ) => Promise<BackgroundActivity & { keep?: boolean }>;
  live: () => boolean;
  visible: () => boolean;
  query: (request: Dict) => Promise<Lease>;
  release: (id: string) => Promise<void>;
  compute: (method: string, input: Dict) => Promise<Dict>;
  confirmTask: (ask: Ask) => Promise<boolean>;
  notice: (event: HostBackgroundEvent) => void;
  register: (stop: () => void, id: string) => () => void;
}
const fault = (msg: string): never => {
  throw Error(msg);
};
function size(v: unknown) {
  return new TextEncoder().encode(JSON.stringify(v)).length;
}
function limit(x: Lease) {
  if (
    !Number.isInteger(x.intervalMs) ||
    x.intervalMs < 1000 ||
    x.intervalMs > 60000 ||
    (x.seconds !== null && (!Number.isInteger(x.seconds) || x.seconds <= 0 || x.seconds > 3600))
  )
    fault("BACKGROUND_LIMIT");
  return { intervalMs: x.intervalMs, seconds: x.seconds };
}
export function backgroundBridge(program: Program, source: string, host: Driver) {
  let active: Task | undefined;
  let seq = 0;
  let starting = false;
  let subscribed = false;
  let disposed = false;
  let visible = host.visible();
  let state: BackgroundActivity = { phase: "inactive", steps: 0 };
  let timer: ReturnType<typeof setTimeout> | undefined;
  let expiry: ReturnType<typeof setTimeout> | undefined;
  let unregister: (() => void) | undefined;
  const live = () => !disposed && host.live();
  const fire = (event: LifecycleEvent) => {
    if (subscribed && live()) host.notice({ name: "app.lifecycle", value: { event } });
  };
  const current = (task: Task) => active === task && live() && Date.now() < task.deadline;
  function stop(reason: string, notify = true) {
    seq++;
    const task = active;
    active = undefined;
    clearTimeout(timer);
    clearTimeout(expiry);
    unregister?.();
    unregister = undefined;
    if (!task) return;
    state = { phase: "stopped", reason, steps: task.steps };
    if (task.hosted) void host.resident?.("stop", { id: task.id }).catch(() => {});
    else void host.compute("compute.cancel", { id: task.local }).catch(() => {});
    void host.release(task.id).catch(() => {});
    if (subscribed && notify && live()) {
      host.notice({ name: "background.stopped", value: state });
      if (!visible) fire("pause");
    }
  }
  async function tick(task: Task) {
    try {
      if (!current(task)) return;
      const step = task.steps;
      const { id, target, input } = task;
      const grant = await host.query({ ...target, id, op: "step", step, bytes: size(input) });
      if (!current(task)) return;
      const output = await host.compute("compute.step", {
        id: task.local,
        step,
        name: target.action,
        version: target.version,
        input,
      });
      if (!current(task)) return;
      if (!output.result || output.error || output.access) fault("OPERATION_DENIED");
      const settled = await host.query({
        ...target,
        id,
        op: "finish",
        step,
        bytes: size(output.result),
      });
      if (!current(task)) return;
      task.limit = limit(settled);
      task.steps++;
      state = { phase: "running", steps: task.steps, value: output.result };
      timer = setTimeout(
        () => void tick(task),
        Math.max(limit(grant).intervalMs, task.limit.intervalMs),
      );
    } catch {
      if (active === task) stop("BACKGROUND_STOPPED");
    } finally {
      if (active === task && !current(task)) stop("BACKGROUND_EXPIRED");
    }
  }
  async function invoke(call: Invocation, gesture: boolean) {
    if (!live()) fault("SESSION_CLOSED");
    const v = call.input;
    if (call.version !== 1 || !v || typeof v !== "object" || Array.isArray(v))
      fault("INVALID_INPUT");
    if (call.name === "background.lifecycle") {
      subscribed = v.subscribe === true;
      return { subscribed };
    }
    if (call.name === "background.status") {
      const job = active;
      if (job?.hosted && host.resident) {
        try {
          await host.query({ ...job.target, op: "limits" });
          const reported = await host.resident("status", { id: job.id });
          if (current(job)) state = reported;
          else if (job === active) stop("BACKGROUND_EXPIRED");
        } catch {
          if (job === active) stop("BACKGROUND_STOPPED");
        }
      }
      return state;
    }
    if (call.name === "background.stop") {
      stop("BACKGROUND_STOPPED");
      return state;
    }
    if (call.name !== "background.start" && call.name !== "background.limits")
      fault("UNDECLARED_OPERATION");
    const spec = program.background?.find(
      (d) =>
        d.source === source &&
        d.action === v.action &&
        d.module === v.module &&
        d.mode === v.mode &&
        d.version === v.version,
    );
    if (!spec) throw Error("UNDECLARED_OPERATION");
    const target = {
      source,
      module: spec.module,
      action: spec.action,
      version: spec.version,
      mode: spec.mode,
    };
    const keep =
      host.platform === "windows" &&
      !!host.resident &&
      (await host.resident("available", {})).keep === true;
    if (call.name === "background.limits") {
      const x = limit(await host.query({ ...target, op: "limits" }));
      return {
        ...x,
        platform: host.platform,
        requiresConnection: true,
        survivesHostExit: false,
        survivesWindowClose: keep,
      } satisfies BackgroundLimits;
    }
    if (starting || active) fault("BACKGROUND_BUSY");
    if (!gesture || !host.visible()) fault("FOREGROUND_REQUIRED");
    const input = v.input as Dict;
    if (!input || Array.isArray(input) || typeof input !== "object" || size(input) > 16384)
      fault("INVALID_INPUT");
    starting = true;
    const version = ++seq;
    const valid = () => version === seq && live() && host.visible();
    let lease: string | undefined;
    let local: string | undefined;
    try {
      const review = await host.query({ ...target, op: "review" });
      const limits = limit(review);
      if (!valid() || !(await host.confirmTask({ spec, limit: limits, keep })) || !valid())
        fault("ACCESS_DECLINED");
      const started = Date.now();
      const grant = await host.query({ ...target, op: "start", review: review.review });
      lease = grant.id;
      if (!lease || !valid()) throw Error("SESSION_CLOSED");
      if (keep && host.resident) {
        await host.resident("start", { id: lease, target, input });
      } else {
        const session = await host.compute("compute.load", {
          module: spec.module,
          mode: "session",
        });
        local = typeof session.id === "string" ? session.id : undefined;
      }
      const deadline =
        limits.seconds === null ? Number.POSITIVE_INFINITY : started + limits.seconds * 1000;
      if ((!keep && !local) || !valid() || Date.now() >= deadline)
        throw Error("BACKGROUND_STOPPED");
      const task = {
        hosted: keep,
        id: lease,
        local: local ?? "",
        target,
        input,
        deadline,
        steps: 0,
        limit: limits,
      };
      active = task;
      lease = undefined;
      local = undefined;
      state = { phase: "running", steps: 0 };
      unregister = host.register(() => stop("BACKGROUND_STOPPED"), task.id);
      if (Number.isFinite(deadline))
        expiry = setTimeout(() => {
          if (active === task) stop("BACKGROUND_EXPIRED");
        }, deadline - Date.now());
      if (!keep) timer = setTimeout(() => void tick(task), 0);
      return { phase: "running", ...limits };
    } finally {
      starting = false;
      if (local) void host.compute("compute.cancel", { id: local }).catch(() => {});
      if (lease) {
        if (keep) void host.resident?.("stop", { id: lease }).catch(() => {});
        void host.release(lease).catch(() => {});
      }
    }
  }
  return {
    invoke,
    visibility() {
      const next = host.visible();
      if (next === visible) return;
      visible = next;
      if (!next && starting) seq++;
      fire(next ? "foreground" : "background");
      if (!active) fire(next ? "resume" : "pause");
      if (active && !current(active)) stop("BACKGROUND_EXPIRED");
    },
    lost() {
      stop("BACKGROUND_STOPPED");
    },
    pagehide() {
      if (!active?.hosted) stop("BACKGROUND_STOPPED");
    },
    dispose(retain = false) {
      const warn = subscribed;
      disposed = true;
      subscribed = false;
      if (retain && active?.hosted) active = undefined;
      stop("SESSION_CLOSED", false);
      return warn;
    },
  };
}
