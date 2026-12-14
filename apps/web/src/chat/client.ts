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
import { apiFetch, currentSession, onSessionReset, resolveApiUrl } from "@daydream/sdk/host";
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
  utf,
} from "./crypto";
import { History, resetHistory } from "./history";
import { prepare } from "./media";
type Session = { userId: string; instanceId: string; csrf: string; admin: boolean };
type Inbox = { epoch: string; roster: string; incoming: Envelope[] };
type Mail = Inbox & {
  remaining: number;
  sent: string[];
  closing: Inbox[];
};
export type View = { message: Message; clear?: Plain };
const path = "/api/v1/chat/";
export class ChatClient {
  session!: Session;
  history!: History;
  views: View[] = [];
  earlier?: { before: string; views: View[] };
  private removals = 0;
  private generation = currentSession();
  private controller = new AbortController();
  private ws?: WebSocket;
  private retry?: number;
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
  async request<T>(route: string, body?: unknown, init?: RequestInit) {
    this.valid();
    const headers = new Headers(init?.headers);
    if (body !== undefined || init) headers.set("X-Daydream-CSRF", this.session.csrf);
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
    this.unsubscribe = onSessionReset(() => {
      void resetHistory();
      this.close();
    });
    this.session = await this.request<Session>("session");
    const { instanceId, userId, csrf } = this.session;
    this.history = new History(instanceId, userId, hash(utf(csrf)));
    await this.exclusive(async () => {
      if (!this.history.state) {
        this.history.state = {
          identity: identity(instanceId, userId),
          epoch: "",
          chains: {},
          cursor: "0",
          maxId: 0,
        };
        await this.replenish(0, true);
      }
      if (this.history.state.pending) await this.commit();
      else await this.refresh();
    });
    this.subscribe();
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
    if (!first) await this.history.save();
    await this.request(first ? "devices" : "prekeys", {
      deviceId,
      identitySignPubKeyBase64,
      identityDhPubKeyBase64,
      preKeys: keys.map((k) => k.record),
    });
    await this.history.save();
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
      await resetHistory();
      this.close();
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
    this.render();
    return mail;
  }
  private subscribe() {
    this.valid();
    const url = new URL(resolveApiUrl(`${path}ws`), location.href);
    check(url.origin === location.origin);
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(url);
    this.ws = ws;
    ws.onopen = () =>
      ws.send(
        JSON.stringify({
          type: "subscribe",
          deviceId: this.device.deviceId,
          after: this.history.state.cursor,
        }),
      );
    ws.onmessage = ({ data }) => {
      const frame: ChatWsDownlinkFrame = JSON.parse(data);
      if (frame.type === "pong") return;
      if (frame.type === "control_error" && frame.code === "UNAUTHORIZED") {
        void resetHistory();
        this.close();
        this.error("会话或设备已失效");
        return;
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
    };
    ws.onclose = () => {
      if (!this.signal.aborted) this.retry = window.setTimeout(() => this.subscribe(), 1500);
    };
  }
  private fail(e: unknown) {
    if (!this.signal.aborted) this.error(e instanceof Error ? e.message : "聊天连接不可用");
  }
  async sync() {
    return this.exclusive(() => this.refresh());
  }
  async revoke(id: string) {
    await this.request(`devices/${id}/revoke`, {});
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
  private async commit() {
    const h = this.history;
    const p = h.state.pending;
    check(p);
    let result: Receipt;
    try {
      result = await this.request<Receipt>("messages", JSON.parse(p.body));
    } catch (e) {
      if ((e as { status?: number }).status) {
        h.state.pending = undefined;
        await h.save();
      }
      throw e;
    }
    await h.cache(result.messageId, p.view, p.id);
    h.state.pending = undefined;
    await h.save();
    await this.refresh();
    return result;
  }
  async send(payload: Plain, files: File[] = []) {
    let clear = payload;
    const encrypted = await prepare(files);
    return this.exclusive(async () => {
      const h = this.history;
      if (h.state.pending) await this.commit();
      if (clear.kind === "text" && encrypted.length) {
        const attachments = [];
        for (const { request, describe } of encrypted)
          attachments.push(
            describe(
              await this.request<UploadEncryptedChatMediaResponse>(
                "media/upload",
                undefined,
                request,
              ),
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
      const id = crypto.randomUUID();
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
  async backup(pass: string) {
    const clear = (this.earlier?.views ?? this.views).flatMap((v) =>
      v.clear ? [[v.message.messageId, v.clear] as [string, Plain]] : [],
    );
    const { header, parts } = await archive(this.session, pass, clear);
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
    const recovered = await restore(this.session, pass, headers, (id) =>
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
    this.controller.abort();
    this.unsubscribe?.();
    this.ws?.close();
    clearTimeout(this.retry);
    this.cacheVersion++;
    this.history?.dispose();
    this.earlier = undefined;
    this.views = [];
    this.render();
  }
}
