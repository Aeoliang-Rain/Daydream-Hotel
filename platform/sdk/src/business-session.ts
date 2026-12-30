import type { Transport } from "./host.js";
import type { BusinessDispatch } from "./local-business.js";
import type { Invocation } from "./program.js";
import type { RecordContext } from "./records.js";

export type AttachedSurface = { readonly session: string; readonly channel: string };

/** Hotel frontend transport for an already attached surface. The backend owns
 * the run and all single-use authorizations. A guest only sends an intent and
 * receives the value selected by its local layer. Never hand it this object. */
export function businessSession(
  rpc: Transport,
  context: RecordContext,
  { session, channel }: AttachedSurface,
  live: () => boolean = () => true,
) {
  const { dream, digest, epoch, version, hostSdkVersion } = context;
  const fixed = {
    dream,
    digest,
    epoch,
    version,
    hostSdkVersion,
    session,
    channel,
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
  };
  async function local<T>(method: string, payload: object): Promise<T> {
    if (!live() || !session || !channel) throw Error("SESSION_CLOSED");
    const result = await rpc<T>("local", { ...fixed, method, ...payload });
    if (!live()) throw Error("SESSION_CLOSED");
    return result;
  }
  return {
    dispatch({ name, version, input }: Invocation): Promise<BusinessDispatch> {
      return local("dispatch", { request: crypto.randomUUID(), intent: { name, version, input } });
    },
    async present(ticket: string, value: unknown): Promise<unknown> {
      const reply = await local<{ value: unknown }>("present", { ticket, value: value ?? null });
      if (!reply || !Object.hasOwn(reply, "value")) throw Error("INVALID_OUTPUT");
      return reply.value;
    },
    cancel(ticket: string): Promise<{ cancelled: boolean }> {
      return local("cancel", { ticket });
    },
  };
}
