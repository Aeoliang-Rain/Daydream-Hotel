import type { Transport } from "./host.js";
import type { RecordContext } from "./records.js";

export type FunctionDefinition =
  | { operation: "daily"; resource: string; amount: number }
  | { operation: "compute" };
export interface FunctionPolicy {
  revision: number;
  enabled: boolean;
  network: "off";
  perMinute: number;
}
export type FunctionAccess = { enabled: boolean; allowed: boolean; reason?: string };
export type FunctionReceipt<T> = {
  name: string;
  version: number;
  value: T;
  request: string;
  replay: boolean;
};
export type DailyAward = { balance: number; amount: number; day: string; awarded: boolean };
export function functionAdministration(call: Transport) {
  return {
    settings: () => call<FunctionPolicy>("functionPolicy"),
    save: (policy: FunctionPolicy) => call<FunctionPolicy>("setFunctionPolicy", policy),
  };
}

/** Bind once in the trusted host using its active, verified frontend.
 * Never give a guest the underlying transport or the approval function.
 * For daily awards each member has one claim per hotel, dream, action
 * and UTC day, across devices. Retry an ambiguous result with the same
 * request id, name, version and input. */
export function cloudFunctions(call: Transport, context: RecordContext, source = "main") {
  const { dream, digest, version, epoch, hostSdkVersion } = context;
  const target = (name: string, actionVersion: number) => ({
    dream,
    digest,
    version,
    epoch,
    hostSdkVersion,
    source,
    name,
    actionVersion,
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
  });
  return {
    access: (name: string, version: number) =>
      call<FunctionAccess>("functionAccess", target(name, version)),
    invoke: <T = unknown>(
      name: string,
      version: number,
      input: Record<string, unknown>,
      request = crypto.randomUUID() as string,
    ) => call<FunctionReceipt<T>>("callFunction", { ...target(name, version), input, request }),
  };
}

/** Only expose this method to the trusted host's consent renderer. */
export function functionApproval(call: Transport, context: RecordContext, source: string) {
  const { dream, digest, version, epoch, hostSdkVersion } = context;
  return (name: string, actionVersion: number, allow: boolean) =>
    call<FunctionAccess>("allowFunction", {
      dream,
      digest,
      version,
      epoch,
      hostSdkVersion,
      source,
      name,
      actionVersion,
      allow,
      sdk: 5,
      protocolVersion: 5,
      manifestVersion: 1,
    });
}
