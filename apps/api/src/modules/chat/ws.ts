import type { Server } from "node:http";
import type { ChatWsDownlinkFrame } from "@daydream/contracts";
import { sql } from "drizzle-orm";
import type pg from "pg";
import { WebSocket, WebSocketServer } from "ws";
import { z } from "zod";
import type { createApp } from "../../app.js";
import type { AppConfig } from "../../config.js";
import type { AppDatabase } from "../../db/index.js";
import { createPgClient } from "../../db/pool.js";
import { digest, sessionCookie } from "../../lib/auth.js";
import { maintain } from "./index.js";
import { remaining, seq, uuid } from "./keys.js";
import { loadEventsShared, materializeEventsForUser } from "./messages.js";
import { type Actor, ChatError, type Services, rows } from "./state.js";

const MAX_WS_PER_USER = 8;
const MAX_WS_TOTAL = 512;
const HEALTHY_LIVENESS_INTERVAL_MS = 30_000;
const FALLBACK_POLL_INTERVAL_MS = 3_000;
const FANOUT_COALESCE_MS = 15;
const LISTEN_RECONNECT_BASE_MS = 1000;
const LISTEN_RECONNECT_MAX_MS = 15_000;

type CloseReason = "platform" | "device" | "cursor";
class ChatStop extends Error {
  constructor(readonly reason: CloseReason) {
    super(reason);
  }
}

export class Outbox {
  private frames = 0;
  private size = 0;
  constructor(private socket: WebSocket) {}
  send(frame: ChatWsDownlinkFrame) {
    if (this.socket.readyState !== WebSocket.OPEN) return;
    const data = JSON.stringify(frame);
    const n = Buffer.byteLength(data);
    if (n > 65536 || this.frames >= 256 || this.size + n > 4194304) {
      this.socket.terminate();
      return;
    }
    this.frames++;
    this.size += n;
    this.socket.send(data, (err) => {
      this.frames--;
      this.size -= n;
      if (err) this.socket.terminate();
    });
  }
}

function extractSessionProof(
  headers: Headers,
  nativeChannel: boolean,
): { channel: "web_cookie" | "native_rust"; tokenDigest: string } | null {
  if (nativeChannel) {
    const match = /^Bearer ([\w-]{43})$/.exec(headers.get("authorization") ?? "");
    if (!match?.[1]) return null;
    return { channel: "native_rust", tokenDigest: digest(match[1]) };
  }
  const cookieHeader = headers.get("cookie") ?? "";
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    if (name !== sessionCookie) continue;
    const rawValue = part.slice(idx + 1).trim();
    let decoded = rawValue;
    try {
      decoded = decodeURIComponent(rawValue);
    } catch {
      decoded = rawValue;
    }
    if (decoded) return { channel: "web_cookie", tokenDigest: digest(decoded) };
  }
  return null;
}

export interface AttachChatOptions {
  maxPerUser?: number;
  maxTotal?: number;
  livenessIntervalMs?: number;
  fallbackPollMs?: number;
}

interface PeerState {
  actor: Actor;
  userKey: string;
  sessionProof: { channel: "web_cookie" | "native_rust"; tokenDigest: string } | null;
  device: () => string;
  cursor: () => string;
  subscribed: () => boolean;
  deliverBatch: (batch: Awaited<ReturnType<typeof loadEventsShared>>) => void;
  notifySenderKey: (epoch: string, senderUserId: string, senderDeviceId: string) => void;
  low: (n: number) => void;
  checkLiveness: () => Promise<void>;
  reject: (reason: CloseReason) => void;
}

export function attachChat(
  server: Server,
  app: ReturnType<typeof createApp>,
  db: AppDatabase,
  config: AppConfig,
  services?: Services,
  options: AttachChatOptions = {},
) {
  const maxPerUser = options.maxPerUser ?? MAX_WS_PER_USER;
  const maxTotal = options.maxTotal ?? MAX_WS_TOTAL;
  const livenessIntervalMs = options.livenessIntervalMs ?? HEALTHY_LIVENESS_INTERVAL_MS;
  const fallbackPollMs = options.fallbackPollMs ?? FALLBACK_POLL_INTERVAL_MS;

  const wss = new WebSocketServer({ noServer: true, maxPayload: 65536, perMessageDeflate: false });
  const peers = new Map<WebSocket, PeerState>();
  const userCounts = new Map<string, number>();

  let stopped = false;
  let listenerConnected = false;
  let activeListener: pg.Client | undefined;
  let reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  let reconnectAttempt = 0;

  const pendingFanouts = new Map<string, ReturnType<typeof setTimeout>>();
  const activeFanouts = new Set<string>();
  const dirtyFanouts = new Set<string>();

  async function broadcastInstanceChanges(instanceId: string): Promise<void> {
    if (stopped) return;
    if (activeFanouts.has(instanceId)) {
      dirtyFanouts.add(instanceId);
      return;
    }
    activeFanouts.add(instanceId);
    try {
      do {
        dirtyFanouts.delete(instanceId);
        // Group subscribed peers on this instance by their current cursor so all
        // peers sharing a cursor share ONE single batched DB read.
        const groups = new Map<string, PeerState[]>();
        for (const p of peers.values()) {
          if (p.actor.instance !== instanceId || !p.subscribed()) continue;
          const cur = p.cursor();
          if (!cur) continue;
          let list = groups.get(cur);
          if (!list) {
            list = [];
            groups.set(cur, list);
          }
          list.push(p);
        }
        for (const [cursor, group] of groups) {
          try {
            const batch = await loadEventsShared(db, instanceId, cursor);
            if (batch.records.length === 0) continue;
            for (const peer of group) {
              if (peer.cursor() === cursor) peer.deliverBatch(batch);
            }
          } catch (err) {
            for (const peer of group) {
              if (err instanceof ChatError && err.status === 409) peer.reject("cursor");
              else peer.reject("platform");
            }
          }
        }
      } while (!stopped && dirtyFanouts.has(instanceId));
    } finally {
      activeFanouts.delete(instanceId);
    }
  }

  function scheduleFanout(instanceId: string): void {
    if (stopped || pendingFanouts.has(instanceId)) return;
    const handle = setTimeout(() => {
      pendingFanouts.delete(instanceId);
      void broadcastInstanceChanges(instanceId);
    }, FANOUT_COALESCE_MS);
    handle.unref();
    pendingFanouts.set(instanceId, handle);
  }

  function scheduleReconnect(): void {
    if (stopped || !services || reconnectTimer) return;
    const delay = Math.min(
      LISTEN_RECONNECT_MAX_MS,
      LISTEN_RECONNECT_BASE_MS * 2 ** Math.min(reconnectAttempt, 4),
    );
    reconnectAttempt++;
    reconnectTimer = setTimeout(() => {
      reconnectTimer = undefined;
      void connectListener();
    }, delay);
    reconnectTimer.unref();
  }

  async function connectListener(): Promise<void> {
    if (stopped || !services) return;
    const client = createPgClient(config.databaseUrl, {
      keepAlive: true,
      connectionTimeoutMillis: 5000,
      label: "chat-listen",
    });
    activeListener = client;
    let handledDown = false;
    const handleDown = () => {
      if (handledDown) return;
      handledDown = true;
      listenerConnected = false;
      if (activeListener === client) activeListener = undefined;
      void client.end().catch(() => {});
      scheduleReconnect();
    };

    client.on("notification", ({ channel, payload }) => {
      if (!payload) return;
      try {
        if (channel === "chat_revoked") {
          const { i, u, d } = JSON.parse(payload) as { i: string; u: string; d?: string | null };
          for (const p of peers.values())
            if (p.actor.instance === i && p.actor.user === u && (!d || p.device() === d))
              p.reject(d ? "device" : "platform");
        } else if (channel === "chat_prekey_low") {
          const { i, u, d, stock } = JSON.parse(payload) as {
            i: string;
            u: string;
            d: string;
            stock: number;
          };
          for (const p of peers.values())
            if (p.actor.instance === i && p.actor.user === u && p.device() === d) p.low(stock);
        } else if (channel === "chat_sender_key") {
          const { i, epoch, senderUserId, senderDeviceId, recipientDeviceId } = JSON.parse(
            payload,
          ) as {
            i: string;
            epoch: string;
            senderUserId: string;
            senderDeviceId: string;
            recipientDeviceId: string;
          };
          for (const p of peers.values()) {
            if (p.actor.instance === i && p.device() === recipientDeviceId) {
              p.notifySenderKey(epoch, senderUserId, senderDeviceId);
            }
          }
        } else if (channel === "chat_changed") {
          scheduleFanout(payload);
        }
      } catch {
        return;
      }
    });
    client.on("error", handleDown);
    client.once("end", handleDown);

    try {
      await client.connect();
      await client.query(
        "LISTEN chat_revoked;LISTEN chat_changed;LISTEN chat_prekey_low;LISTEN chat_sender_key",
      );
      if (stopped) {
        void client.end().catch(() => {});
        return;
      }
      listenerConnected = true;
      reconnectAttempt = 0;
      // Repair any events committed while the listener was disconnected.
      const instances = new Set<string>();
      for (const p of peers.values()) if (p.subscribed()) instances.add(p.actor.instance);
      for (const inst of instances) scheduleFanout(inst);
    } catch {
      console.error("Chat notification connection unavailable");
      handleDown();
    }
  }

  if (services) void connectListener();

  // Fallback catch-up timer only pulls DB events when LISTEN is offline.
  const fallbackTimer = setInterval(() => {
    if (stopped || listenerConnected || peers.size === 0) return;
    const instances = new Set<string>();
    for (const p of peers.values()) if (p.subscribed()) instances.add(p.actor.instance);
    for (const inst of instances) void broadcastInstanceChanges(inst);
  }, fallbackPollMs);
  fallbackTimer.unref();

  let sweeping = false;
  const timer = setInterval(async () => {
    if (!services || sweeping) return;
    sweeping = true;
    try {
      await maintain(db, services, config.uploadDir);
    } catch {
      console.error("Chat maintenance failed");
    } finally {
      sweeping = false;
    }
  }, 15000);
  timer.unref();

  server.on("upgrade", async (req, socket, head) => {
    socket.on("error", () => socket.destroy());
    const parsed = new URL(req.url ?? "", "http://local.invalid");
    const h = req.headers;
    const nativeChannel = h.authorization !== undefined || h["x-daydream-client"] !== undefined;
    const browserHeaders = Object.keys(h).some((name) => {
      const key = name.toLowerCase();
      return (
        key === "cookie" || key === "origin" || key === "referer" || key.startsWith("sec-fetch-")
      );
    });
    if (
      !services ||
      parsed.pathname !== "/api/v1/chat/ws" ||
      !(parsed.search === "" || /^\?lastEventSeq=\d{1,20}$/.test(parsed.search)) ||
      h["sec-websocket-protocol"] !== undefined
    ) {
      socket.destroy();
      return;
    }
    if (nativeChannel) {
      if (
        typeof h.authorization !== "string" ||
        h["x-daydream-client"] !== "native-rust/2" ||
        browserHeaders
      ) {
        socket.destroy();
        return;
      }
    } else if (
      config.singleOriginNative ||
      h.origin !== config.appOrigin ||
      typeof h.cookie !== "string" ||
      h.cookie.length === 0
    ) {
      socket.destroy();
      return;
    }
    const headers = new Headers();
    const hopByHop = new Set([
      "connection",
      "upgrade",
      "content-length",
      "transfer-encoding",
      "sec-websocket-key",
      "sec-websocket-version",
      "sec-websocket-extensions",
      "sec-websocket-protocol",
    ]);
    for (const [k, v] of Object.entries(h))
      if (typeof v === "string" && !hopByHop.has(k.toLowerCase())) headers.set(k, v);
    const sessionProof = extractSessionProof(headers, nativeChannel);

    // Reuse the HTTP proxy, origin and session guards ONCE at upgrade time.
    // Never poll via synthetic HTTP or renew idle session timeouts over WS.
    const authenticateOnce = async () => {
      const response = await app.request("/api/v1/chat/session", { headers });
      if (!response.ok) throw new ChatStop("platform");
      const { data } = (await response.json()) as {
        data: { userId: string; instanceId: string; admin: boolean };
      };
      const bound = await app.request("/api/v1/chat/trust/bound", { headers });
      if (!bound.ok) throw new ChatStop("device");
      const result = (await bound.json()) as { data: { deviceId: string } };
      return {
        instance: data.instanceId,
        user: data.userId,
        admin: data.admin,
        bound: result.data.deviceId,
      };
    };

    try {
      const a = await authenticateOnce();
      const userKey = `${a.instance}:${a.user}`;
      const currentUserPeers = userCounts.get(userKey) ?? 0;
      if (currentUserPeers >= maxPerUser || peers.size >= maxTotal) {
        socket.write(
          "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 5\r\nConnection: close\r\n\r\n",
        );
        socket.destroy();
        return;
      }

      wss.handleUpgrade(req, socket, head, (ws) => {
        const queue = new Outbox(ws);
        let device = "";
        let cursor = "";
        let syncInFlight = false;
        let livenessInFlight = false;
        let water = 128;
        let ended = false;
        const seen = new Set<string>();

        const end = (reason: CloseReason) => {
          if (ended) return;
          ended = true;
          if (reason === "device") {
            queue.send({
              type: "control_error",
              code: "UNAUTHORIZED",
              message: "DEVICE_REVOKED",
            });
            ws.close(1008);
          } else if (reason === "cursor") {
            queue.send({
              type: "control_error",
              code: "CURSOR_EXPIRED_RECALIBRATE",
              message: "CURSOR_EXPIRED_RECALIBRATE",
            });
            ws.close(1008);
          } else {
            queue.send({
              type: "control_error",
              code: "UNAUTHORIZED",
              message: "UNAUTHORIZED",
            });
            ws.close(4401);
          }
        };

        const low = (count: number) => {
          if (count < 32 && water !== count)
            queue.send({
              type: "prekey_low_watermark",
              deviceId: device,
              remainingOneTimePreKeys: count,
            });
          water = count;
        };

        const notifySenderKey = (epoch: string, senderUserId: string, senderDeviceId: string) => {
          if (ended || !device || ws.readyState !== WebSocket.OPEN) return;
          const id = epoch + senderDeviceId;
          if (!seen.has(id)) {
            queue.send({
              type: "sender_key_available",
              channelEpochId: epoch,
              senderUserId,
              senderDeviceId,
            });
            seen.add(id);
          }
        };

        const deliverBatch = (batch: Awaited<ReturnType<typeof loadEventsShared>>) => {
          if (ended || !device || ws.readyState !== WebSocket.OPEN) return;
          const wireEvents = materializeEventsForUser(batch, a.user);
          for (const e of wireEvents) {
            if (e.eventKind === "epoch_rotated") seen.clear();
            queue.send({ type: "chat_event", event: e });
            cursor = e.eventSeq;
          }
        };

        const syncInitial = async () => {
          if (ended || syncInFlight || !device || ws.readyState !== WebSocket.OPEN) return;
          syncInFlight = true;
          try {
            const member = await rows<{ active: boolean }>(
              db,
              sql`select coalesce(to_jsonb(u)->>'status',case when to_jsonb(u)->>'is_active'='true' then 'active' end)='active' as active from users u where u.instance_id=${a.instance} and u.id=${a.user}`,
            );
            if (!member[0]?.active) throw new ChatStop("platform");
            const deviceLive = await rows(
              db,
              sql`select 1 from chat_device_keys where instance_id=${a.instance} and user_id=${a.user} and device_id=${device} and revoked_at is null`,
            );
            if (!deviceLive.length) throw new ChatStop("device");
            const batch = await loadEventsShared(db, a.instance, cursor);
            const incoming = await rows<{ epoch: string; device: string; user: string }>(
              db,
              sql`select k.channel_epoch_id::text as epoch,k.sender_device_id as device,k.envelope->>'senderUserId' as "user"
 from chat_epoch_sender_keys k join chat_instance_state s using(instance_id) where instance_id=${a.instance} and k.channel_epoch_id=s.active_channel_epoch_id and k.recipient_device_id=${device}`,
            );
            for (const key of incoming) {
              notifySenderKey(key.epoch, key.user, key.device);
            }
            const count = await db.transaction((tx) => remaining(tx, a.instance, device));
            low(count);
            deliverBatch(batch);
          } catch (err) {
            if (err instanceof ChatStop) end(err.reason);
            else if (err instanceof ChatError && err.status === 409) end("cursor");
            else end("platform");
          } finally {
            syncInFlight = false;
          }
        };

        // Read-only periodic liveness check: verifies user status, session
        // non-expiry/epoch, and device liveness WITHOUT calling synthetic HTTP
        // and WITHOUT updating `sessions.expires_at`.
        const checkLiveness = async () => {
          if (ended || livenessInFlight || !device || ws.readyState !== WebSocket.OPEN) return;
          livenessInFlight = true;
          try {
            const [live] = await rows<{
              userActive: boolean;
              sessionLive: boolean;
              deviceLive: boolean;
            }>(
              db,
              sessionProof
                ? sql`select
                    (u.status = 'active') as "userActive",
                    exists(
                      select 1 from sessions s
                      where s.user_id = u.id
                        and s.token_digest = ${sessionProof.tokenDigest}
                        and s.channel = ${sessionProof.channel}
                        and s.session_epoch = u.authz_revocation_epoch
                        and s.expires_at > clock_timestamp()
                        and s.absolute_expires_at > clock_timestamp()
                    ) as "sessionLive",
                    exists(
                      select 1 from chat_device_keys d
                      where d.instance_id = ${a.instance}
                        and d.user_id = u.id
                        and d.device_id = ${device}
                        and d.revoked_at is null
                    ) as "deviceLive"
                  from users u
                  where u.instance_id = ${a.instance} and u.id = ${a.user}`
                : sql`select
                    (u.status = 'active') as "userActive",
                    true as "sessionLive",
                    exists(
                      select 1 from chat_device_keys d
                      where d.instance_id = ${a.instance}
                        and d.user_id = u.id
                        and d.device_id = ${device}
                        and d.revoked_at is null
                    ) as "deviceLive"
                  from users u
                  where u.instance_id = ${a.instance} and u.id = ${a.user}`,
            );
            if (!live?.userActive || !live.sessionLive) throw new ChatStop("platform");
            if (!live.deviceLive) throw new ChatStop("device");
          } catch (err) {
            if (err instanceof ChatStop) end(err.reason);
            else end("platform");
          } finally {
            livenessInFlight = false;
          }
        };

        userCounts.set(userKey, (userCounts.get(userKey) ?? 0) + 1);
        peers.set(ws, {
          actor: a,
          userKey,
          sessionProof,
          device: () => device,
          cursor: () => cursor,
          subscribed: () => !ended && Boolean(device) && ws.readyState === WebSocket.OPEN,
          deliverBatch,
          notifySenderKey,
          low,
          checkLiveness,
          reject: (reason) => end(reason),
        });

        const livenessTimer = setInterval(() => {
          void checkLiveness();
        }, livenessIntervalMs);
        livenessTimer.unref();

        const timeout = setTimeout(() => {
          if (!device) ws.terminate();
        }, 5000);

        ws.once("close", () => {
          ended = true;
          peers.delete(ws);
          const count = userCounts.get(userKey) ?? 0;
          if (count <= 1) userCounts.delete(userKey);
          else userCounts.set(userKey, count - 1);
          clearInterval(livenessTimer);
          clearTimeout(timeout);
        });
        ws.on("error", () => ws.terminate());
        ws.on("message", (payload, isBinary) => {
          try {
            if (isBinary) throw new Error();
            const value = JSON.parse(payload.toString());
            if (value.type === "ping") {
              queue.send({ type: "pong", ts: Date.now() });
              return;
            }
            if (device) throw new Error();
            const sub = z
              .object({ type: z.literal("subscribe"), deviceId: uuid, after: seq })
              .strict()
              .parse(value);
            if (a.bound !== sub.deviceId) throw new Error();
            device = sub.deviceId;
            cursor = sub.after;
            void syncInitial();
          } catch {
            ws.close(1008);
          }
        });
      });
    } catch {
      socket.destroy();
    }
  });

  const stop = () => {
    stopped = true;
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = undefined;
    }
    for (const handle of pendingFanouts.values()) clearTimeout(handle);
    pendingFanouts.clear();
    void activeListener?.end().catch(() => {});
    activeListener = undefined;
    clearInterval(fallbackTimer);
    clearInterval(timer);
    for (const client of wss.clients) client.terminate();
    wss.close();
  };
  stop.disconnect = (instance: string, user: string) => {
    for (const p of peers.values())
      if (p.actor.instance === instance && p.actor.user === user) p.reject("platform");
  };
  return stop;
}
