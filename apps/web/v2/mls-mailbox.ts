import type {
  MlsGroupSummary,
  MlsMemberIdentity,
  createMlsClient,
} from "../../../platform/sdk/src/e2ee";
import type { MlsDelivery, MlsHistoryTarget } from "../../../platform/sdk/src/mls-delivery";
import type { LocalVaultOp } from "./mls-host";

type MailboxOptions = {
  control: ReturnType<typeof createMlsClient>;
  local: LocalVaultOp;
  device: () => Promise<MlsMemberIdentity>;
  encodeGroup: (groupId: string) => string;
  beforeSend: (groupId: string) => Promise<unknown>;
  join: (groups: ReadonlySet<string>) => Promise<unknown>;
  sync: (groupId: string) => Promise<unknown>;
  create: (groupId: string) => Promise<unknown>;
  add: (groupId: string, targetDevice: string) => Promise<unknown>;
  summary: (groupId: string) => Promise<MlsGroupSummary>;
};
type Address = {
  groupId: string;
  route: string;
  id: string;
  sourceId?: string | null;
  targetDeviceId?: string | null;
};
type Opened = {
  groupIdB64: string;
  sender: MlsMemberIdentity;
  epoch: number;
  plaintextB64: string;
  aadB64: string;
};

export const coordinates = (address: Address, fileId?: string) =>
  JSON.stringify([
    "daydream.delivery/1",
    address.groupId,
    address.route,
    address.id,
    address.sourceId ?? null,
    address.targetDeviceId ?? null,
    ...(fileId === undefined ? [] : [fileId]),
  ]);
const invalid = () => Error("INVALID_MLS_RESPONSE");
const maxTextLength = 8000;
// Leave space for the enclosing transition, environment and view state.
const pageBytes = 56 * 1024;
const jsonBytes = (value: object) => new TextEncoder().encode(JSON.stringify(value)).length;

export async function openDelivery(
  options: Pick<MailboxOptions, "encodeGroup" | "device" | "local">,
  packet: MlsDelivery,
  fileId?: string,
  historySource = false,
) {
  const groupIdB64 = options.encodeGroup(packet.transportGroup);
  const device = await options.device();
  if (packet.targetDeviceId && packet.targetDeviceId !== device.deviceId) throw invalid();
  const result = await options.local<Opened>("mlsOpenDelivery", {
    groupIdB64,
    ciphertextB64: packet.ciphertextB64,
    ...(historySource ? { historySource: true } : {}),
  });
  if (
    result.groupIdB64 !== groupIdB64 ||
    result.epoch !== packet.epoch ||
    result.sender.instanceId !== device.instanceId ||
    result.sender.userId !== packet.senderId ||
    result.sender.deviceId !== packet.senderDevice ||
    result.aadB64 !== btoa(coordinates(packet, fileId))
  )
    throw invalid();
  return Uint8Array.from(atob(result.plaintextB64), (c) => c.charCodeAt(0));
}

export function createMailbox(options: MailboxOptions) {
  async function deliver(
    groupId: string,
    route: string,
    transportGroup: string,
    plaintext: Uint8Array,
    history?: MlsHistoryTarget,
  ) {
    const id = crypto.randomUUID();
    const address = {
      groupId,
      route,
      id,
      ...(history
        ? {
            sourceId: history.sourceId,
            targetDeviceId: history.targetDeviceId,
          }
        : {}),
    };
    const aad = new TextEncoder().encode(coordinates(address));
    try {
      await options.beforeSend(transportGroup);
      if (history) {
        const participants = (await options.summary(transportGroup)).members;
        const sender = await options.device();
        if (
          participants.length !== 2 ||
          !participants.some((m) => m.deviceId === sender.deviceId) ||
          !participants.some((m) => m.deviceId === history.targetDeviceId)
        )
          throw Error("MLS_ACCESS_DENIED");
      }
      const sealed = await options.local<{ epoch: number; ciphertextB64: string }>(
        "mlsPrepareDelivery",
        {
          groupIdB64: options.encodeGroup(transportGroup),
          plaintext,
          aad,
        },
      );
      // Only a validated committed receipt can cross the business boundary.
      const receipt = await options.control.postMessage({
        ...address,
        transportGroup,
        epoch: sealed.epoch,
        ciphertextB64: sealed.ciphertextB64,
      });
      return { stored: receipt.stored, id: receipt.id, seq: receipt.seq, groupId };
    } finally {
      plaintext.fill(0);
      aad.fill(0);
    }
  }

  async function post(groupId: string, route: string, text: string) {
    if (!text.trim() || text.length > maxTextLength) throw Error("INVALID_MLS_REQUEST");
    return deliver(groupId, route, groupId, new TextEncoder().encode(text));
  }

  async function fetch(groupId: string, route: string, after = 0) {
    const page = await options.control.fetchMessages(groupId, route, after);
    // Checking A's mail must not acknowledge B's still unseen invitation.
    // A history copy can travel in a separate two-device group.
    await options.join(new Set([groupId, ...page.messages.map((m) => m.transportGroup)]));
    const synced = new Set<string>();
    const items = [];
    // The source cursor bounds the width of any delivered sequence number.
    let remaining =
      pageBytes - jsonBytes({ groupId, items: [], cursor: page.cursor, hasMore: false });
    for (const packet of page.messages) {
      const meta = {
        id: packet.id,
        seq: packet.seq,
        senderDevice: packet.senderDevice,
        sourceId: packet.sourceId,
        epoch: packet.epoch,
      };
      // Opening a delivery can consume its first read. Reserve the largest
      // legal JSON string (six bytes per escaped UTF-16 unit) before opening.
      const comma = items.length ? 1 : 0;
      if (items.length && comma + jsonBytes({ ...meta, text: "" }) + 6 * maxTextLength > remaining)
        break;
      if (!synced.has(packet.transportGroup)) {
        await options.sync(packet.transportGroup);
        synced.add(packet.transportGroup);
      }
      let item: typeof meta & ({ text: string } | { error: "MISSING_KEY" | "RESULT_LIMIT" });
      try {
        const bytes = await openDelivery(options, packet);
        try {
          const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
          item =
            text.length <= maxTextLength ? { ...meta, text } : { ...meta, error: "RESULT_LIMIT" };
        } finally {
          bytes.fill(0);
        }
      } catch (error) {
        if (!(error instanceof Error) || !["MISSING_KEY", "REPLAY"].includes(error.message))
          throw error;
        item = { ...meta, error: "MISSING_KEY" };
      }
      remaining -= comma + jsonBytes(item);
      items.push(item);
    }
    return {
      groupId,
      items,
      cursor: items.at(-1)?.seq ?? after,
      hasMore: page.hasMore || items.length < page.messages.length,
    };
  }

  async function shareHistory(target: MlsHistoryTarget) {
    const plan = await options.control.prepareHistory(target);
    const plaintext = await openDelivery(options, plan.source, undefined, true);
    try {
      const pair = plan.transportGroup ?? crypto.randomUUID();
      if (!plan.transportGroup) {
        await options.create(pair);
        await options.add(pair, target.targetDeviceId);
      }
      const receipt = await deliver(target.groupId, target.route, pair, plaintext, target);
      return {
        ...receipt,
        sourceId: target.sourceId,
        joinKind: plan.joinKind,
        historyMode: plan.historyMode,
      };
    } finally {
      plaintext.fill(0);
    }
  }

  return { post, fetch, shareHistory };
}
