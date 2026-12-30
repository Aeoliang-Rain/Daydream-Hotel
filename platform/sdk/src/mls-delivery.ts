import type { SecureRequest } from "./e2ee.js";

type Address = { groupId: string; route: string };
export type MlsHistoryTarget = Address & { sourceId: string; targetDeviceId: string };
type Packet = Address & {
  id: string;
  transportGroup: string;
  epoch: number;
  ciphertextB64: string;
};
export type MlsDelivery = Packet & {
  seq: number;
  senderId: string;
  senderDevice: string;
  sourceId: string | null;
  targetDeviceId: string | null;
};
export type MlsDeliveryReceipt = Omit<Packet, "ciphertextB64"> & { seq: number; stored: true };
type HistoryPlan = {
  targetDeviceId: string;
  historyMode: "approved_history" | "current_snapshot";
  joinKind: "member" | "device";
  transportGroup: string | null;
  source: MlsDelivery;
};

const uuid = (s: unknown): s is string =>
  typeof s === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(s);
const number = (n: unknown): n is number =>
  typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
const invalid = () => Error("INVALID_MLS_RESPONSE");
function checkAddress({ groupId, route }: Address) {
  if (!uuid(groupId) || typeof route !== "string" || !/^[a-z][a-z0-9_.-]{0,63}$/.test(route))
    throw Error("INVALID_MLS_REQUEST");
}
function checkPacket(address: Address, p: MlsDelivery) {
  if (
    !p ||
    p.groupId !== address.groupId ||
    p.route !== address.route ||
    !uuid(p.id) ||
    !uuid(p.senderId) ||
    !uuid(p.senderDevice) ||
    !uuid(p.transportGroup) ||
    !number(p.seq) ||
    p.seq === 0 ||
    !number(p.epoch) ||
    typeof p.ciphertextB64 !== "string" ||
    !p.ciphertextB64.length ||
    p.ciphertextB64.length > 87384 ||
    (p.transportGroup === p.groupId
      ? p.sourceId !== null || p.targetDeviceId !== null
      : !uuid(p.sourceId) || !uuid(p.targetDeviceId))
  )
    throw invalid();
}

/** Opaque transport only. The device library produces and verifies all MLS bytes. */
export function createMlsDelivery(call: SecureRequest) {
  return {
    async postMessage(p: Packet & { sourceId?: string; targetDeviceId?: string }) {
      checkAddress(p);
      if (
        !uuid(p.id) ||
        !uuid(p.transportGroup) ||
        !number(p.epoch) ||
        typeof p.ciphertextB64 !== "string" ||
        !p.ciphertextB64.length ||
        p.ciphertextB64.length > 87384 ||
        (p.transportGroup === p.groupId
          ? p.sourceId !== undefined || p.targetDeviceId !== undefined
          : !uuid(p.sourceId) || !uuid(p.targetDeviceId))
      )
        throw Error("INVALID_MLS_REQUEST");
      const { id, transportGroup, groupId, route, epoch, ciphertextB64, sourceId, targetDeviceId } =
        p;
      const receipt = await call<MlsDeliveryReceipt>("mlsPostMessage", {
        id,
        transportGroup,
        groupId,
        route,
        epoch,
        ciphertextB64,
        ...(sourceId ? { sourceId, targetDeviceId } : {}),
      });
      if (
        !receipt ||
        receipt.stored !== true ||
        receipt.id !== id ||
        receipt.groupId !== groupId ||
        receipt.route !== route ||
        receipt.epoch !== epoch ||
        receipt.transportGroup !== transportGroup ||
        !number(receipt.seq) ||
        receipt.seq === 0
      )
        throw invalid();
      return { id, transportGroup, groupId, route, epoch, seq: receipt.seq, stored: true as const };
    },
    async fetchMessages(groupId: string, route: string, after = 0) {
      const address = { groupId, route };
      checkAddress(address);
      if (!number(after)) throw Error("INVALID_MLS_REQUEST");
      const result = await call<{ messages: MlsDelivery[]; hasMore: boolean }>("mlsFetchMessages", {
        ...address,
        after,
      });
      if (
        !Array.isArray(result?.messages) ||
        result.messages.length > 16 ||
        typeof result.hasMore !== "boolean" ||
        (result.hasMore && !result.messages.length)
      )
        throw invalid();
      let cursor = after;
      for (const message of result.messages) {
        checkPacket(address, message);
        if (message.seq <= cursor) throw invalid();
        cursor = message.seq;
      }
      return { messages: result.messages, hasMore: result.hasMore, cursor };
    },
    async prepareHistory(target: MlsHistoryTarget) {
      checkAddress(target);
      const { groupId, route, sourceId, targetDeviceId } = target;
      if (!uuid(sourceId) || !uuid(targetDeviceId)) throw Error("INVALID_MLS_REQUEST");
      const result = await call<HistoryPlan>("mlsPrepareHistory", {
        groupId,
        route,
        sourceId,
        targetDeviceId,
      });
      checkPacket(target, result?.source);
      if (
        result.source.id !== sourceId ||
        result.source.sourceId !== null ||
        result.targetDeviceId !== targetDeviceId ||
        !["current_snapshot", "approved_history"].includes(result.historyMode) ||
        !["member", "device"].includes(result.joinKind) ||
        (result.transportGroup !== null && !uuid(result.transportGroup))
      )
        throw invalid();
      return result;
    },
  };
}
