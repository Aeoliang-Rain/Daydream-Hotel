import type { Server } from "node:http";
import type { ChatWsDownlinkFrame } from "@daydream/contracts";
import { sql } from "drizzle-orm";
import pg from "pg";
import { WebSocket, WebSocketServer } from "ws";
import { z } from "zod";
import type { createApp } from "../../app.js";
import type { AppConfig } from "../../config.js";
import type { AppDatabase } from "../../db/index.js";
import { maintain } from "./index.js";
import { remaining, seq, uuid } from "./keys.js";
import { events } from "./messages.js";
import { type Actor, ChatError, type Services, rows } from "./state.js";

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
export function attachChat(
  server: Server,
  app: ReturnType<typeof createApp>,
  db: AppDatabase,
  config: AppConfig,
  services?: Services,
) {
  const wss = new WebSocketServer({ noServer: true, maxPayload: 65536, perMessageDeflate: false });
  const peers = new Map<
    WebSocket,
    {
      actor: Actor;
      device: () => string;
      poll: () => Promise<void>;
      low: (n: number) => void;
      reject: (reason: CloseReason) => void;
    }
  >();
  // NOTIFY is delivered after commit. Polling repairs missed notifications on reconnect.
  const listener = services ? new pg.Client({ connectionString: config.databaseUrl }) : undefined;
  listener?.on("notification", ({ channel, payload }) => {
    if (channel === "chat_revoked" && payload) {
      const { i, u, d } = JSON.parse(payload);
      for (const p of peers.values())
        if (p.actor.instance === i && p.actor.user === u && (!d || p.device() === d))
          p.reject(d ? "device" : "platform");
    } else if (channel === "chat_prekey_low" && payload) {
      const { i, u, d, stock } = JSON.parse(payload);
      for (const p of peers.values())
        if (p.actor.instance === i && p.actor.user === u && p.device() === d) p.low(stock);
    } else if (channel === "chat_changed")
      for (const p of peers.values()) if (p.actor.instance === payload) void p.poll();
  });
  listener?.on("error", () => {
    for (const p of peers.values()) p.reject("platform");
  });
  void listener
    ?.connect()
    .then(() => listener.query("LISTEN chat_revoked;LISTEN chat_changed;LISTEN chat_prekey_low"))
    .catch(() => console.error("Chat notification connection unavailable"));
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
    // Reuse the HTTP proxy, origin and session guards. Never send session data to the socket.
    const authenticate = async () => {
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
      const a = await authenticate();
      wss.handleUpgrade(req, socket, head, (ws) => {
        const queue = new Outbox(ws);
        let device = "";
        let cursor = "";
        let busy = false;
        let lastAuth = 0;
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
        const poll = async () => {
          if (ended || busy || !device || ws.readyState !== WebSocket.OPEN) return;
          busy = true;
          try {
            if (Date.now() - lastAuth >= 3000) {
              const current = await authenticate();
              if (current.user !== a.user) throw new ChatStop("platform");
              if (current.bound !== device) throw new ChatStop("device");
              lastAuth = Date.now();
            }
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
            const batch = await events(db, a, cursor);
            const incoming = await rows<{ epoch: string; device: string; user: string }>(
              db,
              sql`select k.channel_epoch_id::text as epoch,k.sender_device_id as device,k.envelope->>'senderUserId' as "user"
 from chat_epoch_sender_keys k join chat_instance_state s using(instance_id) where instance_id=${a.instance} and k.channel_epoch_id=s.active_channel_epoch_id and k.recipient_device_id=${device}`,
            );
            for (const key of incoming) {
              const id = key.epoch + key.device;
              if (!seen.has(id)) {
                queue.send({
                  type: "sender_key_available",
                  channelEpochId: key.epoch,
                  senderUserId: key.user,
                  senderDeviceId: key.device,
                });
                seen.add(id);
              }
            }
            const count = await db.transaction((tx) => remaining(tx, a.instance, device));
            low(count);
            for (const e of batch) {
              if (e.eventKind === "epoch_rotated") seen.clear();
              queue.send({ type: "chat_event", event: e });
              cursor = e.eventSeq;
            }
          } catch (err) {
            if (err instanceof ChatStop) end(err.reason);
            else if (err instanceof ChatError && err.status === 409) end("cursor");
            else end("platform");
          } finally {
            busy = false;
          }
        };
        peers.set(ws, {
          actor: a,
          device: () => device,
          low,
          poll,
          reject: (reason) => end(reason),
        });
        const interval = setInterval(poll, 1000);
        const timeout = setTimeout(() => {
          if (!device) ws.terminate();
        }, 5000);
        ws.once("close", () => {
          ended = true;
          peers.delete(ws);
          clearInterval(interval);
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
            void poll();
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
    void listener?.end().catch(() => {});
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
