import { uiActions } from "../../../platform/sdk/src/action-dependencies";
import type { Snapshot } from "../../../platform/sdk/src/index";
import {
  type LocalExecutor,
  presentBusiness,
  resolveBusiness,
} from "../../../platform/sdk/src/local-business";
import {
  type Action,
  type Invocation,
  type Program,
  type Transition,
  bytes,
  checkFields,
} from "../../../platform/sdk/src/program";
import { ModuleChannel, view } from "./ProgramView";

import { invokeWorker } from "./StudioWasm";
export type Options = { deny: boolean; offline: boolean; mib: number; timeout: number };
export type EventLog = { stage: string; ms: number; status: string };
export function explain(e: unknown) {
  const messages: Record<string, string> = {
    INVALID_PACKAGE: "请核对包结构与需求声明。",
    PROTOCOL: "需要协议 5、清单格式 1 和有效的版本号。",
    FRONTEND_REQUIRED: "请选择包含默认前端的包。",
    LAYER_DIGEST_MISMATCH: "模块摘要与内容不符。请重新构建。",
    PACKAGE_DIGEST_MISMATCH: "锁文件与运行包不匹配。",
    DEPENDENCIES: "模块依赖或接口版本不匹配。",
    INVALID_VAULT_POLICY: "加强验证仅适用于本机所有者加密数据库，请核对模式和时限。",
    PRIVACY_DESCRIPTION_REQUIRED: "隐私资源需要列明具体内容、用途与修订。",
    INVALID_WASM: "WASM 模块格式不支持或超过限制。",
    SCRIPT_ERROR: "前端执行异常。",
    INVALID_OUTPUT: "返回数据不满足动作契约。",
    BAD_MODULE: "模块未通过调试运行器校验或执行失败。",
    DENIED: "已模拟拒绝访问。",
    PAYMENT: "调试中禁止真实外发或付费。",
    UNSUPPORTED: "调试环境不提供此操作。",
    OPERATION_DENIED: "本地业务层没有授权这次操作。",
    MODULE_UNDECLARED: "本地业务层未声明这项能力。",
    LOCAL_BACKEND_REQUIRED: "没有可处理此意图的本地业务层。",
    INVALID_LOCAL_POLICY: "请核对本地业务层的意图和展示规则。",
    EXECUTION_TIMEOUT: "已超时，运行器停止。",
    QUOTA: "已达到本次模拟的资源上限。",
    CANCELLED: "已取消。",
    OFFLINE: "模拟离线，已阻止云端调用。",
  };
  return e instanceof Error && Object.hasOwn(messages, e.message)
    ? messages[e.message]!
    : "无法加载或运行。请核对文件与构建结果。";
}
export function isolated() {
  return {
    program: undefined as Program | undefined,
    state: new Map<string, unknown>(),
    revision: 0,
    session: crypto.randomUUID(),
    member: crypto.randomUUID(),
    instance: crypto.randomUUID(),
    dream: crypto.randomUUID(),
    calls: new Map<string, number[]>(),
  };
}
export class StudioSession {
  readonly frontend: ModuleChannel;
  private readonly abort = new AbortController();
  private state: unknown = {};
  private actions: Action[];
  constructor(
    private program: Program,
    private source: string,
    private test: ReturnType<typeof isolated>,
    private log: (entry: EventLog) => void,
  ) {
    this.actions = uiActions(program, source);
    // The preview is keyed by the verified package. Resizing or changing
    // layouts keeps the same account, switching packages starts fresh.
    if (test.program && test.program !== program) throw Error("INVALID_PACKAGE");
    test.program = program;
    this.frontend = new ModuleChannel();
  }
  close() {
    this.abort.abort();
    this.frontend.close();
  }
  private async trace<T>(stage: string, fn: () => Promise<T>) {
    const start = performance.now();
    let status = "完成";
    try {
      const answer = await fn();
      if (this.abort.signal.aborted) throw Error("CANCELLED");
      return answer;
    } catch (e) {
      status = explain(e);
      throw e;
    } finally {
      this.log({ stage, status, ms: Math.round(performance.now() - start) });
    }
  }
  private async invoke(intent: Invocation, options: Options) {
    if (intent.temporaryFile) throw Error("UNSUPPORTED");
    const execute: LocalExecutor = async (module, payload) => {
      const layer = this.program.layers[module];
      if (!layer || layer.role !== "local" || layer.kind !== "wasm")
        throw Error("MODULE_UNDECLARED");
      if (options.mib < this.program.requirements.memoryMiB) throw Error("QUOTA");
      return invokeWorker(
        bytes(layer),
        payload,
        Math.min(16, options.mib),
        Math.min(3000, options.timeout),
        this.abort.signal,
      );
    };
    // Computing in a local WASM module uses a declared direct action. All
    // cloud requests must originate in the actual selected local business rule.
    const direct = this.actions.find(
      (a) =>
        a.name === intent.name &&
        a.version === intent.version &&
        this.program.layers[a.layer]?.role === "local",
    );
    if (direct) return this.perform(intent, options);
    const business = await this.trace("本地 · 处理意图", () =>
      resolveBusiness(this.program, this.source, intent, execute),
    );
    const response = await this.perform(business.call, options);
    const value = await this.trace("本地 · 交付展示内容", () =>
      presentBusiness(this.program, this.source, intent, business, response.value, execute),
    );
    return { name: intent.name, value, revision: response.revision };
  }
  private async perform(call: Invocation, options: Options) {
    const action = this.actions.find((a) => a.name === call.name && a.version === call.version);
    if (!action || !checkFields(action.input, call.input)) throw Error("UNSUPPORTED");
    const layer = this.program.layers[action.layer]!;
    return this.trace(
      `${layer.role === "cloud" ? "云函数" : "本地"} · ${action.name}`,
      async () => {
        if (
          action.sideEffect === "payment" ||
          action.sideEffect === "external" ||
          action.cloud?.operation === "connector"
        )
          throw Error("PAYMENT");
        // A local simulation has neither a live authorized row nor the
        // hotel's transaction. Never infer approval for a merge here.
        if (["merge", "record"].includes(action.cloud?.operation ?? "") || options.deny)
          throw Error("DENIED");
        if (options.offline && layer.role === "cloud") throw Error("OFFLINE");
        if (options.mib < this.program.requirements.memoryMiB) throw Error("QUOTA");
        const now = Date.now();
        const queue = (this.test.calls.get(action.name) ?? []).filter((v) => v > now - 60000);
        if (queue.length >= action.maxCalls) throw Error("QUOTA");
        this.test.calls.set(action.name, [...queue, now]);
        const daily = action.cloud?.operation === "daily" ? action.cloud : undefined;
        const day = new Date(now).toISOString().slice(0, 10);
        const key = daily ? `daily/${daily.resource}` : `${layer.role}/${action.layer}`;
        // Even synthetic private state needs the local module's decision.
        // Never pass prior state into the decision phase itself.
        const resource =
          layer.role === "local" &&
          this.program.resources.find(
            (item) => item.location === "local" && item.id === this.program.requirements.localState,
          );
        if (resource && resource.classification === "private") {
          const decision = await this.trace("本地 · 核对私密状态", () =>
            invokeWorker(
              bytes(layer),
              { phase: "openState", source: this.source, resource: resource.id, action: call },
              Math.min(16, options.mib),
              Math.min(action.timeoutMs, options.timeout),
              this.abort.signal,
            ),
          );
          if (
            Object.keys(decision).length !== 1 ||
            !("stateRead" in decision) ||
            decision.stateRead !== resource.id
          )
            throw Error("OPERATION_DENIED");
        }
        const old = this.test.state.get(key);
        const previous = old as { day?: string; balance?: number } | undefined;
        const state = daily
          ? { balance: previous?.balance ?? 0, claimed: day === previous?.day }
          : (old ?? {});
        const context = {
          instance: this.test.instance,
          dream: this.test.dream,
          member: this.test.member,
          source: this.source,
          day,
          name: call.name,
          version: call.version,
          request: crypto.randomUUID(),
        };
        const input = {
          identity: context,
          configuration: daily ? { amount: daily.amount } : {},
          state,
          input: call.input,
          name: call.name,
          version: call.version,
          revision: this.test.revision,
        };
        const result = await invokeWorker(
          bytes(layer),
          input,
          Math.min(16, options.mib),
          Math.min(action.timeoutMs, options.timeout),
          this.abort.signal,
        );
        if (this.abort.signal.aborted) throw Error("CANCELLED");
        if (
          !checkFields(action.output, result.value) ||
          JSON.stringify(result.state ?? null).length > 65536
        )
          throw Error("INVALID_OUTPUT");
        if (daily) {
          const value = result.value as {
            balance: number;
            day: string;
            awarded: boolean;
            amount: number;
          };
          const amount = previous?.day === day ? 0 : daily.amount;
          if (
            value.day !== day ||
            value.amount !== amount ||
            value.awarded !== (previous?.day !== day) ||
            value.balance !== (previous?.balance ?? 0) + amount
          )
            throw Error("INVALID_OUTPUT");
          if (this.test.state.get(key) !== old) throw Error("CANCELLED");
          this.test.state.set(key, { balance: value.balance, day });
        } else if (result.state !== undefined) {
          if (this.test.state.get(key) !== old) throw Error("CANCELLED");
          this.test.state.set(key, result.state);
          this.test.revision++;
        }
        return { name: call.name, value: result.value, revision: this.test.revision };
      },
    );
  }
  private async transition(reply: unknown, env: Snapshot, options: Options) {
    if (!reply || Array.isArray(reply) || typeof reply !== "object") throw Error("INVALID_OUTPUT");
    const { call, state } = reply as Transition;
    if (state !== undefined) this.state = state;
    if (!call) return;
    const response = await this.invoke(call, options);
    const next = (await this.trace("前端 · 接收", () =>
      this.frontend.run("receive", [response, this.state, env]),
    )) as Transition;
    if (!next || next.call || typeof next !== "object") throw Error("INVALID_OUTPUT");
    if (next.state !== undefined) this.state = next.state;
  }
  async render(env: Snapshot, options: Options, command?: "init" | { id: string; input: string }) {
    if (command === "init") {
      await this.trace("前端 · 初始化", () =>
        this.frontend.load(this.program.layers[this.source]!),
      );
      if (this.actions.length) {
        const reply = await this.trace("前端 · 连接", () =>
          this.frontend.run("connect", [this.actions, env]),
        );
        await this.transition(reply, env, options);
      }
    } else if (command) {
      const reply = await this.trace("前端 · 交互", () =>
        this.frontend.run("interact", [command.id, this.state, env, command.input]),
      );
      await this.transition(reply, env, options);
    }
    return this.trace("前端 · 绘制", async () =>
      view(await this.frontend.run("view", [this.state, env])),
    );
  }
}
