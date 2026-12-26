import type {
  ChatDeviceKeyBundle,
  ChatRecalibrateResponse,
  ChatWsDownlinkFrame,
  SealedEpochSenderKeyEnvelope as Envelope,
  KeyTransparencyLogEntry,
  ChatWireMessageRecord as Message,
  ChatCleartextPayload as Plain,
  PostEncryptedChatMessageResponse as Receipt,
  UploadEncryptedChatMediaResponse,
} from "@daydream/contracts";
import {
  DaydreamApiError,
  apiFetch,
  currentSession,
  nativeHost,
  onSessionReset,
  resolveApiUrl,
} from "@daydream/sdk/host";
import { type VisibilityPoller, createVisibilityPoller } from "../shell/visibilityPoller.js";
import { type HistoryRecord, type Manifest, archive, reconcileArchive, restore } from "./backup";
import {
  type Bytes,
  type Device,
  Ratchet,
  check,
  decrypt,
  encrypt,
  extend,
  hash,
  identity,
  jcs,
  messageAad,
  preKey,
  random,
  rosterDevice,
  safetyBinding,
  safetyNumber,
  seal,
  signTrust,
  utf,
} from "./crypto";
import { History, resetHistory } from "./history";
import { prepare } from "./media";
export type TrustRequest = {
  id: string;
  status: string;
  userId: string;
  deviceId: string;
  identity: Pick<Device, "deviceId" | "identityDhPubKeyBase64" | "identitySignPubKeyBase64">;
  createdAt: string;
  changedAt: string;
  expiresAt: string;
};
type Session = {
  userId: string;
  instanceId: string;
  csrf: string | null;
  historyKeyTag?: string;
  admin: boolean;
};
type Inbox = { epoch: string; roster: string; incoming: Envelope[] };
type Mail = Inbox & {
  remaining: number;
  sent: string[];
  closing: Inbox[];
};
export type View = { message: Message; clear?: Plain };
type Outgoing = {
  id: string;
  payload: Plain;
  files: File[];
  status: "暂存中" | "排队中" | "发送中" | "等待连接" | "发送失败";
  storageHold?: boolean;
  saved: boolean;
  tries: number;
};
export type ChatStatus =
  | "connecting"
  | "waiting"
  | "registering_device"
  | "syncing"
  | "online"
  | "reconnecting"
  | "offline"
  | "error";
const path = "/api/v1/chat/";
const reconnectDelays = [1500, 3000, 6000, 15000] as const;
function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : "聊天连接不可用";
}
function currentNativeHost() {
  return typeof nativeHost === "function" ? nativeHost() : undefined;
}
function isFatalChatError(error: unknown) {
  const code = (error as { code?: unknown } | null)?.code;
  const status = (error as { status?: unknown } | null)?.status;
  return (
    status === 401 ||
    status === 403 ||
    code === "UNAUTHORIZED" ||
    code === "FORBIDDEN" ||
    code === "DEVICE_REVOKED" ||
    (error instanceof Error && /本设备已被吊销|会话或设备已失效/.test(error.message))
  );
}
function capacityFailure(e: unknown) {
  const error = e as { status?: number; code?: string } | null;
  return (
    error?.status === 507 ||
    error?.code === "INSUFFICIENT_STORAGE" ||
    error?.code === "THUMBNAIL_QUOTA_EXCEEDED"
  );
}
class UploadRejected extends Error {}
export class ChatClient {
  session!: Session;
  history!: History;
  views: View[] = [];
  earlier?: { before: string; views: View[] };
  status: ChatStatus = "connecting";
  statusError?: string;
  private removals = 0;
  private generation = currentSession();
  private controller = new AbortController();
  private ws?: WebSocket;
  private retry?: number;
  private retryAttempt = 0;
  private terminal = false;
  private deviceRevoked = false;
  waiting?: TrustRequest;
  requests: TrustRequest[] = [];
  private watchDevices?: VisibilityPoller;
  private listingDevices = false;
  async deviceOperation(operation: string, target = "", bundle?: unknown) {
    const { nonce } = await this.request<{ nonce: string }>("trust/challenge", {});
    const { deviceId, identitySignPubKeyBase64, identityDhPubKeyBase64, instanceId, userId } =
      this.device;
    const device = { deviceId, identitySignPubKeyBase64, identityDhPubKeyBase64 };
    const signature = signTrust(this.history.state.identity, {
      instanceId,
      userId,
      nonce,
      device,
      operation,
      target,
    });
    return this.request<TrustRequest>("trust", {
      device,
      nonce,
      operation,
      target,
      signature,
      bundle,
    });
  }
  async review(r: TrustRequest, operation: "approve" | "deny" | "reset" | "decline") {
    await this.deviceOperation(operation, `${r.id}:${jcs(r.identity)}`);
    await this.listDevices();
  }
  notice?: TrustRequest;
  async listDevices() {
    this.listingDevices = true;
    try {
      this.requests = await this.request<TrustRequest[]>("trust");
      const latest = this.requests.find(
        (r) =>
          r.deviceId !== this.device.deviceId &&
          ["registered", "revoked", "recovery"].includes(r.status),
      );
      this.notice =
        latest && (await this.history.lastNotice()) !== latest.id + latest.status
          ? latest
          : undefined;
      this.render();
    } finally {
      this.listingDevices = false;
    }
  }
  async requestRecovery(cancel = false) {
    if (this.waiting)
      this.waiting = await this.deviceOperation(cancel ? "cancel" : "recover", this.waiting.id);
    this.render();
  }
  async continueEnrollment(retry = false) {
    const result = await this.deviceOperation(retry ? "join" : "resume");
    if (result.status === "revoked") {
      await this.history.forgetDevice();
      throw new Error("本机信任已撤销。请重新发起设备申请。");
    }
    if (result.status === "enroll") {
      await this.replenish(0, true);
    } else if (result.status !== "trusted") {
      this.waiting = result;
      this.setStatus("waiting");
      this.render();
      return false;
    }
    this.waiting = undefined;
    return true;
  }
  private cursorRecalibrating = false;
  private nativeSubscription?: {
    id: string;
    generation: number;
    unsubscribe: () => Promise<void>;
  };
  private nativeSocket?: {
    id: string;
    generation: number;
    close: () => Promise<void>;
  };
  private unsubscribe?: () => void;
  private readonly signal = this.controller.signal;
  private revision = 0;
  cacheVersion = 0;
  constructor(
    private render: () => void,
    private error: (message: string) => void,
  ) {}
  private valid() {
    this.signal.throwIfAborted();
    check(this.generation === currentSession(), "CONNECTION_CHANGED");
  }
  private setStatus(status: ChatStatus, statusError?: string) {
    if (this.status === status && this.statusError === statusError) return;
    this.status = status;
    this.statusError = statusError;
    this.render();
  }
  private terminate(message: string, wipeStorage = true) {
    this.terminal = true;
    this.setStatus("error", message);
    this.error(message);
    if (wipeStorage) void resetHistory();
    this.close();
  }
  async request<T>(route: string, body?: unknown, init?: RequestInit) {
    this.valid();
    const headers = new Headers(init?.headers);
    if (!currentNativeHost() && this.session?.csrf && (body !== undefined || init))
      headers.set("X-Daydream-CSRF", this.session.csrf);
    const result = await apiFetch<T>(path + route, {
      ...init,
      headers,
      signal: this.signal,
      method: body !== undefined ? "POST" : (init?.method ?? "GET"),
      body: body !== undefined ? JSON.stringify(body) : init?.body,
    });
    this.valid();
    return result;
  }
  private exclusive<T>(fn: () => Promise<T>) {
    return navigator.locks.request(
      `daydream-chat:${this.session.instanceId}:${this.session.userId}`,
      { signal: this.signal },
      async () => {
        this.valid();
        await this.history.load();
        this.valid();
        return fn();
      },
    );
  }
  async start() {
    this.unsubscribe = onSessionReset(({ wipeStorage }) => {
      if (wipeStorage) void resetHistory();
      this.close();
    });
    try {
      this.setStatus("connecting");
      this.session = await this.request<Session>("session");
      const { instanceId, userId, csrf } = this.session;
      const host = currentNativeHost();
      this.history = new History(
        instanceId,
        userId,
        this.session.historyKeyTag ?? hash(utf(csrf ?? "")),
        host
          ? async (salt, initialize) => {
              const { connectionGeneration } = await host.getConnectionSnapshot();
              this.valid();
              const key = await host.chatStorageKey({
                expectedGeneration: connectionGeneration,
                instanceId,
                userId,
                salt,
                initialize,
              });
              this.valid();
              return key;
            }
          : undefined,
      );
      await this.exclusive(async () => {
        if (!this.history.state) {
          this.setStatus("registering_device");
          this.history.state = {
            identity: identity(instanceId, userId),
            epoch: "",
            chains: {},
            cursor: "0",
            maxId: 0,
          };
          await this.history.save();
        }
        if (!(await this.continueEnrollment(true))) return;
        this.setStatus("syncing");
        this.outbox = (await this.history.staged()).map((row) => ({
          ...row,
          tries: 0,
          saved: true,
          status: row.storageHold ? "发送失败" : "排队中",
        }));
        if (
          this.history.state.pending &&
          !this.outbox.some((row) => row.id === this.history.state.pending?.id)
        )
          await this.commit();
        else await this.refresh();
      });
      if (this.waiting) return;
      await this.listDevices();
      void this.drain();
      this.watchDevices?.stop();
      this.watchDevices = createVisibilityPoller({
        intervalMs: 12000,
        immediate: false,
        signal: this.signal,
        onTick: async () => {
          if (this.listingDevices) return;
          await this.listDevices();
        },
      });
      this.watchDevices.start();
      await this.subscribe();
      this.valid();
      if (!this.signal.aborted && !this.terminal && this.status !== "online") {
        this.retryAttempt = 0;
        this.setStatus("online");
      }
    } catch (error) {
      if (!this.signal.aborted) this.terminate(errorMessage(error), false);
      throw error;
    }
  }
  get device() {
    return this.history.state.identity.device;
  }
  get devices() {
    return this.history.anchor.devices.filter((d) => !d.revokedAt);
  }
  async showSafety(peer: string) {
    return this.exclusive(async () => {
      const { instanceId, userId } = this.session;
      const code = safetyNumber(instanceId, userId, peer, this.devices);
      const binding = safetyBinding(instanceId, userId, peer, this.devices);
      const anchor = this.history.anchor;
      const old = anchor.safety?.[peer];
      const entry = {
        binding,
        verified: old?.binding === binding && old.verified,
        changed: !!old && (old.changed || old.binding !== binding),
      };
      await this.history.saveAnchor({ ...anchor, safety: { ...anchor.safety, [peer]: entry } });
      this.render();
      return { peer, code, binding };
    });
  }
  async confirmSafety(peer: string, binding: string) {
    return this.exclusive(async () => {
      await this.refresh();
      const { instanceId, userId } = this.session;
      const anchor = this.history.anchor;
      check(
        anchor.safety?.[peer]?.binding === binding &&
          safetyBinding(instanceId, userId, peer, this.devices) === binding,
        "设备列表已变更，请重新核对 60 位安全码",
      );
      await this.history.saveAnchor({
        ...anchor,
        safety: { ...anchor.safety, [peer]: { binding, verified: true, changed: false } },
      });
      this.render();
    });
  }
  private async replenish(remaining: number, first = false) {
    const state = this.history.state;
    const keys = Array.from({ length: 128 - remaining }, () =>
      preKey(state.identity, ++state.maxId),
    );
    await this.history.storeSecrets(
      keys.map((k) => [k.record.preKeyId, k.secret] as [number, Bytes]),
    );
    const { deviceId, identitySignPubKeyBase64, identityDhPubKeyBase64 } = this.device;
    await this.history.save();
    const preKeys = keys.map((k) => k.record);
    if (first) {
      const result = await this.deviceOperation("join", "", preKeys);
      check(result.status === "trusted", "请重新检查设备审批状态");
    } else
      await this.request("prekeys", {
        deviceId,
        identitySignPubKeyBase64,
        identityDhPubKeyBase64,
        preKeys,
      });
  }
  private async reconcile(snapshot: ChatRecalibrateResponse, catchUp: boolean) {
    const h = this.history;
    const s = h.state;
    check(snapshot.instanceId === this.session.instanceId);
    let anchor = h.anchor.roster ? h.anchor : { seq: "0", digest: "0".repeat(64), devices: [] };
    check(BigInt(snapshot.latestKtSeq) >= BigInt(h.anchor.seq), "透明日志回退");
    while (BigInt(anchor.seq) < BigInt(snapshot.latestKtSeq)) {
      const entries = await this.request<KeyTransparencyLogEntry[]>(`transparency/${anchor.seq}`);
      const batch = entries.filter((e) => BigInt(e.ktSeq) <= BigInt(snapshot.latestKtSeq));
      check(batch.length);
      if (!h.anchor.roster && h.anchor.seq !== "0") {
        const prior = batch.find((e) => e.ktSeq === h.anchor.seq);
        if (prior) check(prior.entrySha256 === h.anchor.digest, "透明日志回退");
      }
      anchor = extend(snapshot.instanceId, anchor, batch, this.session.userId);
    }
    check(
      anchor.seq === snapshot.latestKtSeq && anchor.digest === snapshot.latestKtEntrySha256,
      "透明日志回退",
    );
    check(anchor.roster === snapshot.activeRosterVersion, "ROSTER_STALE");
    await h.saveAnchor(anchor);
    const mine = this.devices.find((d) => d.deviceId === this.device.deviceId);
    if (!mine || jcs(mine) !== jcs(this.device)) {
      this.deviceRevoked = true;
      await h.forgetDevice?.();
      await resetHistory();
      this.terminate("本设备已被吊销", false);
      throw new Error("本设备已被吊销");
    }
    this.render();
    const since =
      catchUp && s.epoch && s.epoch !== snapshot.activeChannelEpochId ? `/${s.epoch}` : "";
    const mail = await this.request<Mail>(`devices/${this.device.deviceId}/mailbox${since}`);
    check(
      mail.epoch === snapshot.activeChannelEpochId && mail.roster === snapshot.activeRosterVersion,
      "EPOCH_STALE",
    );
    return mail;
  }
  private async openInbox(inbox: Inbox) {
    const h = this.history;
    check(rosterDevice(h.anchor, this.device.deviceId, inbox.roster), "ROSTER_STALE");
    await h.switchEpoch(inbox.epoch);
    for (const envelope of inbox.incoming) {
      const sender = rosterDevice(h.anchor, envelope.senderDeviceId, inbox.roster);
      check(sender && sender.deviceId !== this.device.deviceId);
      await h.receive(envelope, sender, inbox.roster);
    }
  }
  private async renderMessage(m: Message, sender?: Device) {
    const h = this.history;
    if (m.lifecycleState !== "active") {
      await h.forget(m.messageId);
      return { message: m };
    }
    let clear = await h.read(m.messageId);
    if (!clear && m.channelEpochId === h.state.epoch) {
      const chain = h.chain(m.senderDeviceId);
      if (
        sender &&
        sender.userId === m.senderUserId &&
        chain &&
        (m.chainStep >= chain.step || chain.skipped.has(m.chainStep)) &&
        m.ivBase64 &&
        m.signatureBase64 &&
        m.paddedCiphertextBase64 &&
        m.ciphertextSha256
      ) {
        const data = {
          ...m,
          mediaIds: m.mediaItems.map((i) => i.mediaId),
          ivBase64: m.ivBase64,
          signatureBase64: m.signatureBase64,
          paddedCiphertextBase64: m.paddedCiphertextBase64,
          ciphertextSha256: m.ciphertextSha256,
        };
        try {
          clear = await decrypt(sender, chain, data);
        } catch (e) {
          this.error(e instanceof Error ? e.message : "无法验证消息");
        }
        // Commit consumption and the wrapped view together. Storage failures must stop handoff.
        await h.advance(
          m.senderDeviceId,
          chain,
          clear ? [m.messageId, await h.wrap(m.messageId, clear)] : undefined,
        );
      }
    }
    return { message: m, clear };
  }
  private async refresh(reset = false, retries = 2): Promise<Mail> {
    let wipe = reset;
    const h = this.history;
    if (wipe) {
      this.earlier = undefined;
      this.views = [];
      this.render();
      this.cacheVersion++;
      await h.recalibrate();
    }
    const snapshot = await this.request<ChatRecalibrateResponse>("recalibrate");
    if (
      !wipe &&
      h.state.cursor !== "0" &&
      (BigInt(snapshot.snapshotEventSeq) - BigInt(h.state.cursor) > 1000n ||
        BigInt(snapshot.snapshotEventSeq) < BigInt(h.state.cursor))
    ) {
      this.earlier = undefined;
      this.views = [];
      this.render();
      this.cacheVersion++;
      await h.recalibrate();
      wipe = true;
    }
    let mail: Mail;
    try {
      mail = await this.reconcile(snapshot, !wipe);
    } catch (error) {
      if (retries && error instanceof Error && error.message === "EPOCH_STALE")
        return this.refresh(wipe, retries - 1);
      throw error;
    }
    const views: View[] = [];
    const closing = new Map(mail.closing.map((inbox) => [inbox.epoch, inbox]));
    // Snapshots are ordered by event sequence. Finish each epoch before dropping its
    // ratchets, even when the first envelope arrives with the last message.
    let opened: Inbox | undefined;
    for (const message of snapshot.messages) {
      const epoch = message.channelEpochId;
      const inbox = epoch === mail.epoch ? mail : closing.get(epoch);
      if (inbox && opened !== inbox) {
        await this.openInbox(inbox);
        opened = inbox;
      }
      const sender = inbox && rosterDevice(h.anchor, message.senderDeviceId, inbox.roster);
      views.push(await this.renderMessage(message, sender));
    }
    if (opened !== mail) await this.openInbox(mail);
    if (mail.remaining < 32) await this.replenish(mail.remaining);
    this.valid();
    this.views = views;
    h.state.cursor = snapshot.snapshotEventSeq;
    await h.save();
    if (this.earlier) await this.readPage(this.earlier.before);
    this.valid();
    if (
      !this.terminal &&
      (this.ws || this.nativeSocket) &&
      (this.status === "syncing" || this.status === "error")
    ) {
      this.status = "online";
      this.statusError = undefined;
    }
    this.render();
    return mail;
  }
  private releaseNative() {
    const socket = this.nativeSocket;
    const subscription = this.nativeSubscription;
    this.nativeSocket = undefined;
    this.nativeSubscription = undefined;
    if (socket) void socket.close().catch(() => {});
    if (subscription) void subscription.unsubscribe().catch(() => {});
  }
  private subscribeWeb() {
    this.valid();
    const url = new URL(resolveApiUrl(`${path}ws`), location.href);
    check(url.origin === location.origin);
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(url);
    this.ws = ws;
    ws.onopen = () => {
      if (this.ws !== ws || this.signal.aborted) return;
      this.retryAttempt = 0;
      this.setStatus("online");
      ws.send(
        JSON.stringify({
          type: "subscribe",
          deviceId: this.device.deviceId,
          after: this.history.state.cursor,
        }),
      );
      this.cursorRecalibrating = false;
    };
    ws.onmessage = ({ data }) => {
      if (this.ws !== ws || this.signal.aborted) return;
      if (typeof data !== "string") return;
      this.handleFrameJson(data);
    };
    ws.onclose = (event) => {
      if (this.ws !== ws) return;
      this.ws = undefined;
      if (this.signal.aborted || this.terminal) return;
      this.handleSocketClosed(event.code, event.reason);
    };
  }
  private async subscribe() {
    this.valid();
    const host = currentNativeHost();
    if (!host) {
      this.subscribeWeb();
      return;
    }
    this.releaseNative();
    const snapshot = await host.getConnectionSnapshot();
    const g = snapshot.connectionGeneration;
    this.valid();
    const handle = await host.subscribeHostEvents(g, (event) => {
      if (this.signal.aborted || this.terminal) return;
      if (event.kind === "chat_ws_frame") {
        if (event.generation !== g) return;
        const socket = this.nativeSocket;
        if (!socket || socket.id !== event.socketId || socket.generation !== g) return;
        this.handleFrameJson(event.payloadJson);
      } else if (event.kind === "chat_ws_closed") {
        if (event.generation !== g) return;
        const socket = this.nativeSocket;
        if (!socket || socket.id !== event.socketId || socket.generation !== g) return;
        this.nativeSocket = undefined;
        this.handleSocketClosed(event.code, event.reason);
      }
    });
    if (this.signal.aborted || this.terminal) {
      void host.unsubscribeHostEvents(handle.subscriptionId, g).catch(() => {});
      this.valid();
    }
    this.nativeSubscription = {
      id: handle.subscriptionId,
      generation: g,
      unsubscribe: () => host.unsubscribeHostEvents(handle.subscriptionId, g),
    };
    this.valid();
    const opened = await host.openChatSocket(g, this.history.state.cursor);
    if (this.signal.aborted || this.terminal) {
      void host.closeChatSocket(opened.socketId, g).catch(() => {});
      this.valid();
    }
    this.valid();
    this.nativeSocket = {
      id: opened.socketId,
      generation: g,
      close: () => host.closeChatSocket(opened.socketId, g),
    };
    await host.sendChatSocket(
      opened.socketId,
      g,
      JSON.stringify({
        type: "subscribe",
        deviceId: this.device.deviceId,
        after: this.history.state.cursor,
      }),
    );
    this.valid();
    this.retryAttempt = 0;
    this.setStatus("online");
    this.cursorRecalibrating = false;
  }
  private handleFrameJson(payload: string) {
    let frame: ChatWsDownlinkFrame;
    try {
      frame = JSON.parse(payload) as ChatWsDownlinkFrame;
    } catch {
      this.fail(new Error("聊天消息格式无效"));
      return;
    }
    this.handleFrame(frame);
  }
  private handleFrame(frame: ChatWsDownlinkFrame) {
    if (this.signal.aborted || this.terminal) return;
    if (frame.type === "pong") return;
    if (frame.type === "control_error") {
      const code = String((frame as { code?: unknown }).code ?? "");
      const message = String((frame as { message?: unknown }).message ?? "");
      if (code === "CURSOR_EXPIRED_RECALIBRATE") {
        this.cursorRecalibrating = true;
      } else if (
        code === "DEVICE_REVOKED" ||
        code.endsWith("_REVOKED") ||
        message === "DEVICE_REVOKED"
      ) {
        this.deviceRevoked = true;
        this.terminate("本设备已被吊销", true);
        return;
      } else if (code === "UNAUTHORIZED" || code === "FORBIDDEN") {
        this.terminate("会话或设备已失效", true);
        return;
      }
    }
    if (
      frame.type === "chat_event" &&
      BigInt(frame.event.eventSeq) <= BigInt(this.history.state.cursor)
    )
      return;
    if (
      frame.type === "chat_event" &&
      frame.event.targetMessageId &&
      ["message_recalled", "message_admin_deleted"].includes(frame.event.eventKind)
    ) {
      const id = frame.event.targetMessageId;
      this.removals++;
      if (this.earlier)
        this.earlier.views = this.earlier.views.filter((v) => v.message.messageId !== id);
      this.views = this.views.filter((v) => v.message.messageId !== id);
      void this.history.forget(id);
      this.render();
    }
    const rev = ++this.revision;
    void this.exclusive(async () => {
      if (frame.type === "control_error" && frame.code === "CURSOR_EXPIRED_RECALIBRATE")
        await this.refresh(true);
      else if (rev === this.revision) await this.refresh();
    }).catch((e) => this.fail(e));
  }
  private scheduleReconnect() {
    if (this.signal.aborted || this.terminal) return;
    this.setStatus("reconnecting");
    const delay = reconnectDelays[Math.min(this.retryAttempt, reconnectDelays.length - 1)] ?? 15000;
    this.retryAttempt++;
    clearTimeout(this.retry);
    this.retry = window.setTimeout(() => {
      this.retry = undefined;
      if (this.signal.aborted || this.terminal) return;
      void this.exclusive(async () => {
        if (!this.signal.aborted && !this.terminal) await this.subscribe();
      }).catch((error) => this.handleReconnectFailure(error));
    }, delay);
  }
  private handleReconnectFailure(error: unknown) {
    if (this.signal.aborted || this.terminal) return;
    const message = errorMessage(error);
    if (isFatalChatError(error)) {
      this.terminate(message, true);
      return;
    }
    this.error(message);
    this.scheduleReconnect();
  }
  private handleSocketClosed(code: number, reason: string) {
    if (this.signal.aborted || this.terminal) return;
    if (code === 4001 || code === 4401 || code === 4403) {
      this.terminate("会话或设备已失效", true);
      return;
    }
    if (code === 1008) {
      if (
        !this.cursorRecalibrating &&
        (this.deviceRevoked ||
          (/device_revoked|revok|吊销/i.test(reason) &&
            !/CURSOR_EXPIRED_RECALIBRATE/i.test(reason)))
      ) {
        this.terminate("本设备已被吊销", true);
        return;
      }
      this.scheduleReconnect();
      return;
    }
    this.scheduleReconnect();
  }
  private fail(e: unknown) {
    if (this.signal.aborted) return;
    const message = errorMessage(e);
    if (isFatalChatError(e)) {
      this.terminate(message, true);
      return;
    }
    this.setStatus("error", message);
    this.error(message);
  }
  async sync() {
    return this.exclusive(() => this.refresh());
  }
  async acknowledge() {
    if (this.notice) await this.history.markNotice(this.notice.id + this.notice.status);
    this.notice = undefined;
    this.render();
  }
  async revoke(id: string) {
    const self = id === this.device.deviceId;
    try {
      await this.deviceOperation("revoke", id);
    } catch (error) {
      // The signed roster or revocation frame may arrive before the HTTP
      // acknowledgement and abort the request. A disconnect alone is insufficient.
      if (!self || !this.deviceRevoked) throw error;
    }
    if (self) {
      await this.history.forgetDevice();
      this.terminate("已移除此设备，本机聊天密钥已删除", false);
      return;
    }
    await this.listDevices();
    await this.sync();
  }
  async action(id: string, op: string, active?: boolean) {
    await this.request(`messages/${id}/${op}`, active === undefined ? {} : { active });
    await this.sync();
  }
  async launch(view: View) {
    const { message, clear } = view;
    check(clear?.kind === "share_card" && clear.localAppUuid === message.cardLocalAppUuid);
    const target = await this.request<{ localAppUuid: string; slug: string }>(
      `cards/${message.messageId}/launch-check`,
      {},
    );
    check(target.localAppUuid === clear.localAppUuid && /^[a-z0-9-]+$/.test(target.slug));
    return target.slug;
  }
  private async distribute(mail: Mail, r: Ratchet) {
    const id = this.history.state.identity;
    const d = this.device;
    const versions = {
      senderDeviceId: d.deviceId,
      channelEpochId: mail.epoch,
      rosterVersion: mail.roster,
    };
    const envelopes: Envelope[] = [];
    for (const recipient of this.devices) {
      if (recipient.deviceId === d.deviceId || mail.sent.includes(recipient.deviceId)) continue;
      let bundle: ChatDeviceKeyBundle;
      try {
        bundle = await this.request("prekeys/claim", {
          ...versions,
          recipientDeviceId: recipient.deviceId,
        });
      } catch (e) {
        if ((e as { code: string }).code !== "PREKEY_EXHAUSTED_AWAIT_REPLENISH") throw e;
        this.error("有设备已耗尽一次性密钥，待其上线后从当前步补发");
        continue;
      }
      const p = bundle.claimedPreKey;
      check(
        bundle.deviceId === recipient.deviceId &&
          bundle.userId === recipient.userId &&
          bundle.instanceId === d.instanceId &&
          bundle.identitySignPubKeyBase64 === recipient.identitySignPubKeyBase64 &&
          bundle.identityDhPubKeyBase64 === recipient.identityDhPubKeyBase64,
      );
      envelopes.push(
        await seal(
          id,
          {
            ...versions,
            instanceId: d.instanceId,
            senderUserId: d.userId,
            recipientDeviceId: recipient.deviceId,
            recipientUserId: recipient.userId,
            recipientPreKeyId: p.preKeyId,
            preKeyKind: "one_time",
          },
          recipient,
          p,
          r.chain,
          r.step,
        ),
      );
    }
    for (let n = 0; n < envelopes.length; n += 128)
      await this.request("sender-keys", envelopes.slice(n, n + 128));
  }
  outbox: Outgoing[] = [];
  private writing = Promise.resolve();
  private draining = false;
  private resendTimer?: number;
  enqueue(payload: Plain, files: File[]) {
    this.valid();
    const total =
      files.reduce((n, f) => n + f.size, 0) +
      this.outbox.flatMap((r) => r.files).reduce((n, f) => n + f.size, 0);
    if (this.outbox.length >= 50 || total > 64 * 1024 * 1024)
      throw new Error("待发队列已满，请先处理未发送的消息");
    const row: Outgoing = {
      id: `${String(Date.now()).padStart(14, "0")}-${String(this.outbox.length).padStart(3, "0")}-${crypto.randomUUID()}`,
      payload,
      files: [...files],
      saved: false,
      status: "暂存中",
      tries: 0,
    };
    this.outbox.push(row);
    this.render();
    this.stage(row);
  }
  private stage(row: Outgoing) {
    this.writing = this.writing
      .then(async () => {
        this.valid();
        await this.history.stage(row.id, row.payload, row.files);
        row.saved = true;
        row.storageHold = false;
        row.status = "排队中";
        this.render();
        void this.drain();
      })
      .catch(() => {
        row.status = "发送失败";
        this.render();
      });
  }
  retryItem(row: Outgoing) {
    if (row.status !== "发送失败") return;
    row.tries = 0;
    if (row.storageHold) row.saved = false;
    row.status = row.saved ? "排队中" : "暂存中";
    this.render();
    if (row.saved) void this.drain();
    else this.stage(row);
  }
  async discard(row: Outgoing) {
    if (row.status !== "发送失败") return;
    await this.exclusive(async () => {
      if (this.history.state.pending?.id === row.id)
        throw new Error("服务器尚未确认，请先重试以核对发送结果");
      await this.history.forgetStaged(row.id);
      this.outbox = this.outbox.filter((x) => x !== row);
      this.render();
    });
    void this.drain();
  }
  private async drain() {
    if (this.draining || this.signal.aborted || this.resendTimer) return;
    this.draining = true;
    try {
      while (this.outbox.length) {
        // An unacknowledged encrypted body always wins. A rejected upload
        // precedes ratchet advancement and can safely wait for manual retry.
        const pending = this.history.state.pending?.id;
        const row =
          (pending && this.outbox.find((x) => x.id === pending)) ||
          this.outbox.find((x) => !x.storageHold || !x.saved);
        if (!row || !row.saved || row.status === "发送失败") return;
        row.status = "发送中";
        this.render();
        try {
          await this.send(row.payload, row.files, row.id);
          this.outbox = this.outbox.filter((item) => item !== row);
          this.render();
        } catch (e) {
          if (this.signal.aborted) return;
          if (e instanceof UploadRejected || capacityFailure(e)) {
            // Never restage an acknowledged ciphertext after a refresh failure.
            if (!(await this.history.hasStaged(row.id))) {
              this.outbox = this.outbox.filter((item) => item !== row);
              this.render();
              continue;
            }
            const blocked = !!this.history.state.pending;
            if (!blocked && !(e instanceof UploadRejected)) {
              row.status = "发送失败";
              this.error("服务器存储空间不足，请稍后手动重试。");
              this.render();
              return;
            }
            try {
              await this.history.stage(row.id, row.payload, row.files, true);
              row.storageHold = true;
            } catch {
              row.status = "发送失败";
              this.error("无法保存暂停状态，请检查本机空间。");
              this.render();
              return;
            }
            row.status = "发送失败";
            this.render();
            if (blocked) return;
            continue;
          }
          const transient =
            !(e instanceof DaydreamApiError) ||
            e.status >= 500 ||
            e.status === 429 ||
            e.status === 408;
          if (transient && ++row.tries <= 4) {
            row.status = "等待连接";
            this.resendTimer = window.setTimeout(
              () => {
                this.resendTimer = undefined;
                void this.drain();
              },
              1000 * 2 ** (row.tries - 1),
            );
          } else row.status = "发送失败";
          this.render();
          return;
        }
      }
    } finally {
      this.draining = false;
    }
  }
  private async commit() {
    const h = this.history;
    const p = h.state.pending;
    check(p);
    let result: Receipt;
    try {
      result = await this.request<Receipt>("messages", JSON.parse(p.body));
    } catch (e) {
      if (
        typeof DaydreamApiError === "function" &&
        e instanceof DaydreamApiError &&
        e.status >= 400 &&
        e.status < 500 &&
        ![408, 429].includes(e.status)
      ) {
        h.state.pending = undefined;
        await h.save();
      }
      throw e;
    }
    await h.cache(result.messageId, p.view, p.id);
    h.state.pending = undefined;
    await h.save(p.id);
    await this.refresh();
    return result;
  }
  async send(payload: Plain, files?: File[]): Promise<Receipt>;
  async send(payload: Plain, files: File[], queuedId: string): Promise<Receipt | undefined>;
  async send(payload: Plain, files: File[] = [], queuedId?: string) {
    let clear = payload;
    const encrypted = await prepare(files);
    return this.exclusive(async () => {
      const h = this.history;
      if (queuedId && !(await h.hasStaged(queuedId))) return;
      if (h.state.pending) {
        const same = queuedId === h.state.pending.id;
        const receipt = await this.commit();
        if (same) return receipt;
      }
      if (clear.kind === "text" && encrypted.length) {
        const attachments = [];
        for (const { request, describe } of encrypted)
          attachments.push(
            describe(
              await this.request<UploadEncryptedChatMediaResponse>(
                "media/upload",
                undefined,
                request,
              ).catch((error: unknown) => {
                if (queuedId && capacityFailure(error)) throw new UploadRejected();
                throw error;
              }),
            ),
          );
        clear = { ...clear, attachments };
      }
      await this.request("session");
      const mail = await this.refresh();
      const device = this.device.deviceId;
      const r = h.chain(device) ?? new Ratchet(random());
      await h.advance(device, r);
      await this.distribute(mail, r);
      const id = queuedId ?? crypto.randomUUID();
      const aad = messageAad(this.device.instanceId, this.device.userId, {
        senderDeviceId: device,
        channelEpochId: mail.epoch,
        chainStep: r.step,
        clientMsgId: id,
        envelopeKind: clear.kind,
        cardLocalAppUuid: clear.kind === "share_card" ? clear.localAppUuid : null,
        mediaIds: clear.kind === "text" ? clear.attachments?.map((a) => a.mediaId) : [],
      });
      const request = await encrypt(h.state.identity, r, aad, clear);
      h.state.pending = { id, body: jcs(request), view: await h.wrap(id, clear) };
      await h.advance(device, r);
      return this.commit();
    });
  }
  private async readPage(before: string) {
    const removals = this.removals;
    const messages = await this.request<Message[]>("history", {
      deviceId: this.device.deviceId,
      before,
    });
    const views: View[] = [];
    for (const message of messages) {
      check(
        message.instanceId === this.session.instanceId && BigInt(message.eventSeq) < BigInt(before),
      );
      // Historical pages only use the wrapped read-only index. Never step a ratchet here.
      if (message.lifecycleState === "active")
        views.push({ message, clear: await this.history.read(message.messageId) });
      else {
        await this.history.forget(message.messageId);
        views.push({ message });
      }
    }
    this.valid();
    check(removals === this.removals, "历史消息已变更，请重试");
    this.earlier = { before, views };
  }
  async loadEarlier() {
    await this.exclusive(async () => {
      const before = (this.earlier?.views ?? this.views)[0]?.message.eventSeq;
      if (before) await this.readPage(before);
      this.render();
    });
  }
  async showLatest() {
    await this.exclusive(async () => {
      this.earlier = undefined;
      this.render();
    });
  }
  private backupSession() {
    return {
      userId: this.session.userId,
      instanceId: this.session.instanceId,
      csrf: this.session.csrf ?? "",
      admin: this.session.admin,
    };
  }
  async backup(pass: string) {
    const clear = (this.earlier?.views ?? this.views).flatMap((v) =>
      v.clear ? [[v.message.messageId, v.clear] as [string, Plain]] : [],
    );
    const { header, parts } = await archive(this.backupSession(), pass, clear);
    for (const part of parts)
      await this.request("backups", { archiveId: header.archiveId, ...part });
    await this.request("backups", { ...header, part: 0, parts: parts.length });
    return header.archiveId;
  }
  listBackups() {
    return this.request<(Manifest & { createdAt: string })[]>("backups");
  }
  async unlock(pass: string, archiveId?: string) {
    const list = await this.listBackups();
    const headers = archiveId ? list.filter((h) => h.archiveId === archiveId) : list;
    const recovered = await restore(this.backupSession(), pass, headers, (id) =>
      this.request(`backups/${id}`),
    );
    return this.exclusive(async () => {
      const removals = this.removals;
      const records = await this.request<HistoryRecord[]>("history", {
        deviceId: this.device.deviceId,
        messageIds: recovered.map(([id]) => id),
      });
      const { active, removed, counts } = reconcileArchive(
        this.session.instanceId,
        recovered,
        records,
      );
      const validate = () => {
        this.valid();
        check(removals === this.removals, "历史消息已变更，请重新解锁");
      };
      await this.history.cacheArchive(active, removed, validate);
      validate();
      const restored = new Map(active);
      const byId = new Map(records.map((m) => [m.messageId, m]));
      const apply = (views: View[]) =>
        views.flatMap((view): View[] => {
          const m = byId.get(view.message.messageId);
          if (!m) return [view];
          if (m.lifecycleState === "not_retained") return [];
          return [{ message: m, clear: restored.get(m.messageId) }];
        });
      this.views = apply(this.views);
      if (this.earlier) this.earlier.views = apply(this.earlier.views);
      this.render();
      return {
        archiveId: headers[0]?.archiveId,
        restored: active.length,
        total: recovered.length,
        ...counts,
      };
    });
  }
  close() {
    this.watchDevices?.stop();
    this.watchDevices = undefined;
    clearTimeout(this.resendTimer);
    this.outbox = [];
    this.controller.abort();
    clearTimeout(this.retry);
    this.retry = undefined;
    const ws = this.ws;
    this.ws = undefined;
    if (ws) {
      ws.onopen = null;
      ws.onmessage = null;
      ws.onclose = null;
      try {
        ws.close();
      } catch {
        // The socket may already be closed.
      }
    }
    this.releaseNative();
    this.unsubscribe?.();
    this.unsubscribe = undefined;
    this.cacheVersion++;
    this.history?.dispose();
    this.earlier = undefined;
    this.views = [];
    if (this.status !== "error") {
      this.status = "offline";
      this.statusError = undefined;
    }
    this.render();
  }
}
