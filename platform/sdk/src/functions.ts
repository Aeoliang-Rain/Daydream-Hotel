import type { Transport } from "./host.js";
import type { CloudManagePrompt } from "./privacy.js";
import type { RecordContext } from "./records.js";

export type ServicePayer = "creator" | "traveler" | "instance";
export type ConnectorSpec = {
  operation: "connector";
  service: string;
  target: string;
  method: "POST";
  purpose: string;
  categories: string[];
  payers: ServicePayer[];
  estimated: number;
  ceiling: number;
};
export type ChargeSelection = {
  request: string;
  payer: ServicePayer;
  input: Record<string, unknown>;
};
export type ServiceResult = {
  accepted: boolean;
};
export type ServiceAction = { dream: string; digest: string; name: string; actionVersion: number };
export type ConnectorListing = ServiceAction & {
  title: string;
  version: string;
  active: boolean;
  uses: ServicePayer[];
  declared: Omit<ConnectorSpec, "operation">;
};
/** Returns the accessible active declarations and historical billing scopes for this identity. */
export async function listConnectors(call: Transport, dream?: string) {
  const result: ConnectorListing[] = [];
  let after: string | undefined;
  do {
    const page = await listConnectorPage(call, dream, after);
    for (const entry of page.items) result.push(entry);
    after = page.after;
  } while (after);
  return result;
}
export type ConnectorPage = { items: ConnectorListing[]; after?: string };
/** Keep all billing scopes of each dream together. */
export async function listConnectorPage(
  call: Transport,
  dream?: string,
  after?: string,
): Promise<ConnectorPage> {
  const page = await call<ConnectorPage>("listConnectors", {
    ...(dream && { dream }),
    ...(after && { after }),
    pageSize: 16,
  });
  if (
    !Array.isArray(page?.items) ||
    !page.items.every(
      (entry) =>
        entry &&
        typeof entry.dream === "string" &&
        (!dream || entry.dream === dream) &&
        (!after || entry.dream > after) &&
        Array.isArray(entry.uses),
    ) ||
    (page.after !== undefined && (!page.after || page.after !== page.items.at(-1)?.dream))
  )
    throw Error("INVALID_CONNECTOR_PAGE");
  return page;
}
export interface ServiceBill {
  id: string;
  payer: ServicePayer;
  ceiling: number;
  cost: number;
  state: "charged" | "declined";
}
export interface ServiceAccounts {
  accounts: { id: string; active: boolean; held: number; spent: number; budget: number }[];
  charges: {
    id: string;
    state: "charged" | "declined" | "pending";
    cost: number | null;
    ceiling: number;
    key: string;
  }[];
}
export type ReviewDecision = "approved" | "denied" | "revoked" | "returned";
type Review = {
  revision: number;
  decision: ReviewDecision | "pending" | null;
  limit: number | null;
};
export function connectorAdministration(call: Transport, target: ServiceAction) {
  const { dream, digest, name, actionVersion } = target;
  const action = { dream, digest, name, actionVersion };
  return {
    status: () =>
      call<Review & { scope: string; declared: Omit<ConnectorSpec, "operation"> }>(
        "connectorAccess",
        action,
      ),
    apply: (revision: number) => call<Review>("offerConnector", { ...action, revision }),
    decide: (revision: number, decision: ReviewDecision, limit?: number) =>
      call<Review>("reviewConnector", { ...action, revision, decision, limit }),
    grant: (payer: ServicePayer, budget: number, credential: string) =>
      call<{ key: string; active: true; budget: number }>("setServiceKey", {
        ...action,
        payer,
        budget,
        credential,
      }),
    revoke: (payer: ServicePayer, key: string) =>
      call<{ key: string; active: false }>("revokeServiceKey", { ...action, payer, key }),
    charges: (payer: ServicePayer) =>
      call<ServiceAccounts>("connectorCharges", { ...action, payer }),
  };
}

export type RecordEffect = "create" | "read" | "update" | "delete";
export type RecordFunction = {
  [V in RecordEffect]: {
    operation: "record";
    resource: string;
    table: string;
    verb: V;
    /** Omit for caller rights. Only this verb may be elevated by the hotel. */
    elevate?: [V];
  };
}[RecordEffect];
export type FunctionDefinition =
  | RecordFunction
  | ConnectorSpec
  | { operation: "daily"; resource: string; amount: number }
  | {
      operation: "merge";
      resource: string;
      table: string;
      fields: string[];
      elevate?: ("read" | "update")[];
    }
  | { operation: "readOwn"; resource: string; key: string }
  | { operation: "compute" };
export interface FunctionPolicy {
  revision: number;
  enabled: boolean;
  network: "off" | "whitelist" | "declared" | "approval";
  perMinute: number;
}
export type FunctionAccess = {
  enabled: boolean;
  allowed: boolean;
  reason?: string;
  confirmEach?: true;
  /** Login preselection never substitutes for the function grant or permission to charge. */
  outboundPreallowed?: boolean;
  connector?: Omit<ConnectorSpec, "operation">;
  network?: FunctionPolicy["network"];
};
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

/** Business calls carry the local backend ticket for this exact invocation.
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
    ...(context.dreamCall ? { dreamCall: context.dreamCall } : {}),
    name,
    actionVersion,
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
  });
  return {
    access: (name: string, version: number) =>
      call<FunctionAccess>("functionAccess", target(name, version)),
    /** A one-time proposal for a zero-cost operator-managed service. Execution
     * still uses invoke(), with the same request, input and local module ticket. */
    requestSend: (
      name: string,
      actionVersion: number,
      request: string,
      input: Record<string, unknown>,
    ) =>
      call<CloudManagePrompt>("openCloudManage", {
        kind: "outboundSend",
        send: {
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
          request,
          input,
        },
      }),
    /** Only a proposal. The hotel requires a matching independent decision before charging. */
    requestCharge: (name: string, actionVersion: number, selection: ChargeSelection) =>
      call<CloudManagePrompt>("openCloudManage", {
        kind: "payment",
        charge: {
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
          request: selection.request,
          payer: selection.payer,
          input: selection.input,
        },
      }),
    charge: (name: string, version: number, selection: ChargeSelection) => {
      const { request, payer, input } = selection;
      return call<FunctionReceipt<ServiceResult> & { billing: ServiceBill }>("callFunction", {
        ...target(name, version),
        request,
        payer,
        input,
      });
    },
    /** Explicit, independently consented merge of a previously read row.
     * Never triggered implicitly by a subscription, conflict or reconnect. */
    merge: (
      name: string,
      version: number,
      row: { id: string; revision: string },
      input: Record<string, unknown>,
      request = crypto.randomUUID() as string,
    ) =>
      call<FunctionReceipt<{ id: string; revision: string }>>("callFunction", {
        ...target(name, version),
        request,
        input: { ...input, id: row.id, revision: row.revision },
      }),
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
