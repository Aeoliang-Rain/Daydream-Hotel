import type { Account } from "../../../platform/sdk/src/client";
import type { Peer, Visit } from "../../../platform/sdk/src/peer";
import type { Invocation } from "../../../platform/sdk/src/program";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { rpc } from "./connection";

export type Target = Pick<RecordContext, "dream" | "digest" | "epoch">;
export type Source = RecordContext & { layer: string };
type Discovery = Peer & Pick<Target, "digest" | "epoch">;
export type PeerFile = (entry: Peer) => Promise<string>;
type Receiver = (
  request: Visit,
  timeout: number,
  validate: (value: unknown) => Promise<void>,
) => Promise<void>;
const receivers = new Map<string, Receiver>();
const routeKey = (me: Account, t: Target, layer: string) =>
  JSON.stringify([me.instance, me.id, me.context, t.dream, t.digest, t.epoch, layer]);

export function receiveVisits(me: Account, t: Target, layer: string, handle: Receiver) {
  const id = routeKey(me, t, layer);
  receivers.set(id, handle);
  return () => {
    if (receivers.get(id) === handle) receivers.delete(id);
  };
}

export function peerBridge(
  me: Account,
  from: Source,
  names: readonly string[],
  open: (t: Target) => Promise<void>,
  selectFile: PeerFile,
  live: () => boolean,
  currentTicket: () => string | undefined = () => undefined,
) {
  const check = () => {
    if (!live()) throw Error("CLOSED");
  };
  async function peer<T>(op: string, params: Record<string, unknown>) {
    check();
    const value = await rpc<T>("peer", { ...params, op, from, dreamCall: currentTicket() });
    check();
    return value;
  }
  async function discover(id: string) {
    const p = await peer<Discovery>("discover", { id });
    if (!names.includes(p.spec.name)) throw Error("UNDECLARED_IMPORT");
    return p;
  }
  return async (call: Invocation) => {
    check();
    const { input, name } = call;

    const only = (...fields: string[]) => Object.keys(input).every((k) => fields.includes(k));
    if (
      !names.length ||
      call.version !== 1 ||
      !input ||
      Array.isArray(input) ||
      typeof input !== "object" ||
      Object.keys(call).some((k) => !["input", "name", "version"].includes(k))
    )
      throw Error("OPERATION_DENIED");
    const { id, target, name: filter } = input;
    if (name === "dream.discover" && only("name", "target")) {
      if (
        (filter !== undefined && (typeof filter !== "string" || !names.includes(filter))) ||
        (target !== undefined && typeof target !== "string")
      )
        throw Error("INVALID_INPUT");
      const { ids } = await peer<{ ids: string[] }>("choices", { ...input });
      const choices: Peer[] = [];
      for (const id of ids) {
        try {
          const { target, preferred, spec } = await discover(id);
          choices.push({ id, target, preferred, spec });
        } catch {
          check();
        } // Ignore stale grants. No existence oracle for other apps.
      }
      return { choices };
    }
    if (typeof id !== "string" || id.length > 64) throw Error("OPERATION_DENIED");
    const p = await discover(id);
    if (
      name === "dream.file" &&
      only("id") &&
      p.spec.kind === "invoke" &&
      p.spec.input.file === "string"
    ) {
      const encoded = await selectFile(p);
      return peer("file", { id, encoded, seconds: 30 });
    }
    if (
      name !== "dream.invoke" ||
      !only("id", "input", "file") ||
      !input.input ||
      typeof input.input !== "object" ||
      Array.isArray(input.input)
    )
      throw Error("OPERATION_DENIED");
    const to = { dream: p.target, digest: p.digest, epoch: p.epoch };
    const started = performance.now();
    // Only a validated, approved route may open an app. A denied payload
    // cannot trigger navigation. Invoke actions execute in the live runtime.
    if (p.spec.kind === "invoke") {
      const { running } = await peer<{ running: boolean }>("prepare", { ...input });
      if (!running) await open(to);
    }
    if (performance.now() - started > 15000) throw Error("EXECUTION_TIMEOUT");
    const result = await peer<{ ticket?: string; value?: unknown; error?: string }>("invoke", {
      ...input,
    });
    if (!result.ticket) return result;
    const ticket = result.ticket;
    await open(to);
    const key = routeKey(me, to, p.spec.layer);
    let receiver = receivers.get(key);
    while (!receiver && performance.now() - started < 15000) {
      check();
      await new Promise((resolve) => setTimeout(resolve, 35));
      receiver = receivers.get(key);
    }
    check();
    if (!receiver || performance.now() - started >= 15000) throw Error("EXECUTION_TIMEOUT");
    let reply: unknown;
    await receiver(
      {
        source: from.dream,
        name: p.spec.name,
        version: p.spec.version,
        input: input.input as Record<string, unknown>,
      },
      p.spec.timeoutMs,
      async (value) => {
        if (performance.now() - started > 20000) throw Error("EXECUTION_TIMEOUT");
        reply = await peer("finish", { id, ticket, value });
      },
    );
    return reply;
  };
}
