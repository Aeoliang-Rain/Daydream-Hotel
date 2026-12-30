import type { Transport } from "./host.js";
import type { Invocation } from "./program.js";
import type { RecordContext } from "./records.js";

export type NetworkProvider = "developer" | "instance" | "traveler";
export interface NetworkService {
  id: string;
  layers: string[];
  purpose: string;
  data: string[];
  protocol: "request" | "stream" | "sse" | "socket";
  method: "GET" | "POST";
  providers: NetworkProvider[];
  url?: string;
}
export interface NetworkRoute
  extends Pick<NetworkService, "purpose" | "data" | "method" | "protocol"> {
  service: string;
  dreamName?: string;
  provider: NetworkProvider;
  url: string;
  approval: string;
  cleartext: boolean;
  zone: "netLocal" | "netLan" | "netPublic";
  web: boolean;
}
export type NetworkSettings = {
  digest: string;
  items: { service: NetworkService; revision: string | null; urls: string[] }[];
};
export function networkSettings(call: Transport, dream: string) {
  return {
    list: () => call<NetworkSettings>("networkSettings", { op: "list", dream }),
    save: (digest: string, service: string, revision: string | null, urls: string[]) =>
      call("networkSettings", { op: "save", dream, service, digest, revision, urls }),
    disconnect: () => call("releaseNetwork", { dream, all: true }),
  };
}
export interface NetworkContext extends RecordContext {
  source: string;
  service: string;
  provider: NetworkProvider;
}
export function networkStatus(call: Transport, scope: NetworkContext) {
  return call<NetworkRoute>("network", { ...scope, op: "status" });
}
/** A local dream module chooses its service and provider explicitly.
 * The hotel validates each target for the current run and network.
 * Guest code sees a channel identifier, never the device lease.
 * IO payloads are UTF-8 text; a chunk cannot exceed 16 KiB. */
function command(name: string, input: Record<string, unknown>): Invocation {
  return { name, version: 1, input };
}
export const net = {
  status: (service: string, provider: NetworkProvider) =>
    command("net.status", { service, provider }),
  request: (service: string, provider: NetworkProvider, text?: string) =>
    command("net.request", { service, provider, text }),
  read: (channel: string) => command("net.read", { channel }),
  write: (channel: string, text: string, finish = false) =>
    command("net.write", { channel, text, finish }),
  close: (channel: string) => command("net.close", { channel }),
};
