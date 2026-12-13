import {
  type GuestRequest,
  GuestRequestSchema,
  type PluginBundleDto,
  type PluginRegistryItem,
  type SandboxPartitionDto,
  checkMessage,
  guestResults,
  verifyBundle,
} from "@daydream/contracts";
import {
  DaydreamApiError,
  apiFetch,
  apiFetchPaginated,
  authenticatedBlob,
  currentSession,
  maxUploadBytes,
  onAssetInvalidated,
  onSessionReset,
  scopeHeaders,
  useCurrentUser,
} from "@daydream/sdk/host";
import { Button, guestTheme } from "@daydream/ui";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { z } from "zod";
import { loadRegistry } from "./registry.js";
import { useShellStore } from "./store.js";

async function dispatch(
  req: GuestRequest,
  slug: string,
  generation: number | undefined,
  signal: AbortSignal,
) {
  const scope = { callerScope: slug, sandboxGeneration: generation, signal };
  const headers = scopeHeaders(scope);
  const storage = `/api/v1/storage/${slug}`;
  const json = (path: string, method = "GET", body?: unknown) =>
    apiFetch(path, {
      method,
      headers,
      signal,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  switch (req.op) {
    case "members":
      return json("/api/v1/members");
    case "read":
    case "remove":
      return json(
        `${storage}/kv/${req.args.key}?scope=${req.args.scope}`,
        req.op === "read" ? "GET" : "DELETE",
      );
    case "write":
      return json(`${storage}/kv/${req.args.key}`, "PUT", req.args.body);
    case "list": {
      const { collection, order, mineOnly, filter, limit, cursor } = req.args;
      const qs = new URLSearchParams({ order, limit: String(limit), mineOnly: String(mineOnly) });
      if (filter) qs.set("filter", filter);
      if (cursor) qs.set("cursor", cursor);
      const { data, meta } = await apiFetchPaginated(`${storage}/collections/${collection}?${qs}`, {
        headers,
        signal,
      });
      return { data, meta };
    }
    case "create":
      return json(`${storage}/collections/${req.args.collection}`, "POST", req.args.body);
    case "patch":
    case "delete":
      return json(
        `${storage}/collections/${req.args.collection}/${req.args.id}`,
        req.op === "delete" ? "DELETE" : "PATCH",
        req.op === "delete" ? undefined : req.args.body,
      );
    case "requestShareCard":
      return { ok: false, code: generation ? "SHARE_FORBIDDEN_UNPUBLISHED" : "CHAT_UNAVAILABLE" };
    case "drawer":
      useShellStore.getState().openDrawer(req.args);
      return true;
    case "announce":
      if (generation) throw Error();
      return json("/api/v1/social/feed/announce", "POST", { ...req.args, appSlug: slug });
    case "upload": {
      if (req.args.file.size > maxUploadBytes()) throw Error();
      const body = new FormData();
      body.append("file", req.args.file);
      body.append("appSlug", slug);
      return apiFetch("/api/v1/files/upload", { method: "POST", headers, signal, body });
    }
    case "asset":
      return authenticatedBlob(`/api/v1/files/${req.args.fileId}`, scope);
  }
}
const boot = z
  .object({ type: z.literal("boot"), bootNonce: z.string().regex(/^[a-f0-9]{32}$/) })
  .strict();
const ready = z.object({ type: z.literal("ready") }).strict();
export function PluginFrame({
  item,
  partition,
  bundle,
  reload,
  retry,
}: {
  item: PluginRegistryItem;
  partition?: SandboxPartitionDto;
  bundle?: PluginBundleDto;
  reload: () => void;
  retry: { used: boolean };
}) {
  const user = useCurrentUser();
  const client = useQueryClient();
  const mount = useRef<HTMLDivElement>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    const holder = mount.current!;
    const session = currentSession();
    const aborter = new AbortController();
    const signal = aborter.signal;
    const slug = partition?.partitionKey ?? item.slug;
    const channel = new MessageChannel();
    const port = channel.port1;
    const frame = document.createElement("iframe");
    const nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
      b.toString(16).padStart(2, "0"),
    ).join("");
    let consumed = false;
    let active = false;
    let loads = 0;
    let last = 0;
    let timer = 0;
    let deadline = 0;
    const inflight = new Set<number>();
    const valid = () =>
      !signal.aborted &&
      session === currentSession() &&
      frame.isConnected &&
      frame.parentElement === holder;
    const cancelReset = onSessionReset(() => stop(false));
    const cancelAsset = onAssetInvalidated((fileId) => {
      if (active && valid()) port.postMessage({ type: "invalidate", fileId });
    });
    const cancelTheme = useShellStore.subscribe(({ theme }, old) => {
      if (valid() && active && theme !== old.theme)
        port.postMessage({ type: "theme", theme: guestTheme(theme) });
    });
    function stop(failed = true) {
      if (signal.aborted) return;
      aborter.abort();
      clearTimeout(timer);
      window.removeEventListener("message", handshake);
      port.close();
      channel.port2.close();
      frame.remove();
      cancelAsset();
      cancelTheme();
      cancelReset();
      if (failed) setError(true);
    }
    function handshake(e: MessageEvent) {
      if (e.source !== frame.contentWindow) return;
      const parsed = boot.safeParse(e.data);
      if (
        consumed ||
        !valid() ||
        performance.now() > deadline ||
        e.origin !== "null" ||
        !parsed.success ||
        parsed.data.bootNonce !== nonce ||
        e.ports.length
      )
        return stop();
      consumed = true;
      window.removeEventListener("message", handshake);
      frame.contentWindow?.postMessage(nonce, "*", [channel.port2]);
    }
    async function start() {
      const { default: runtime } = await import("../guest-runtime.txt?raw");
      if (signal.aborted) return;
      const load = async () =>
        verifyBundle(
          item,
          bundle ?? (await apiFetch(`/api/v1/plugins/${item.slug}/bundle`, { signal })),
        );
      let payload: PluginBundleDto;
      try {
        payload = await load();
      } catch (e) {
        if (partition || signal.aborted || retry.used) throw e;
        retry.used = true;
        const registry = await loadRegistry(signal);
        if (signal.aborted) return;
        client.setQueryData(["registry", session], registry);
        if (registry.plugins.find((p) => p.slug === item.slug)?.bundleSha256 !== item.bundleSha256)
          return;
        payload = await load();
      }
      if (signal.aborted || session !== currentSession()) return;
      retry.used = false;
      port.onmessageerror = () => stop();
      port.onmessage = ({ data, ports }) => {
        if (!valid() || ports.length) return stop();
        if (!active) {
          if (!consumed || performance.now() > deadline || !ready.safeParse(data).success)
            return stop();
          active = true;
          clearTimeout(timer);
          port.postMessage({
            type: "init",
            code: payload.code,
            css: payload.css,
            user,
            limit: maxUploadBytes(),
            theme: guestTheme(useShellStore.getState().theme),
          });
          return;
        }
        try {
          checkMessage(data);
          const req = GuestRequestSchema.parse(data);
          if (inflight.size >= 32 || req.id <= last) return stop();
          last = req.id;
          inflight.add(req.id);
          void dispatch(req, slug, partition?.generation, signal)
            .then((value) => {
              if (!valid()) return;
              const result = guestResults[req.op].parse(value);
              checkMessage(result, 56 * 1048576);
              port.postMessage({ type: "result", id: req.id, data: result });
            })
            .catch((e) => {
              if (valid())
                port.postMessage({
                  type: "error",
                  id: req.id,
                  conflict: e instanceof DaydreamApiError && e.code === "CONFLICT_VERSION",
                });
            })
            .finally(() => inflight.delete(req.id));
        } catch {
          stop();
        }
      };
      frame.setAttribute("sandbox", "allow-scripts allow-forms");
      frame.title = item.name;
      frame.className = "block h-full w-full border-0";
      frame.onload = () => {
        if (++loads > 1) stop();
      };
      frame.srcdoc = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; connect-src 'none'; form-action 'none'; frame-src 'none'; child-src 'none'; worker-src 'none'; object-src 'none'; base-uri 'none'; script-src 'unsafe-inline' blob:; style-src 'unsafe-inline'; img-src blob: data:"></head><body><div id="canvas"></div><script data-boot="${nonce}">${runtime.replace(/<\/script/gi, "<\\/script")}<\/script></body></html>`;
      window.addEventListener("message", handshake);
      deadline = performance.now() + 5000;
      timer = window.setTimeout(() => stop(), 5000);
      holder.append(frame);
    }
    void start().catch(() => stop());
    return () => stop(false);
  }, [client, item, partition, bundle, user, retry]);
  return error ? (
    <div role="alert" className="space-y-3 p-6 text-sm">
      房间加载失败或完整性校验未通过。<Button onClick={reload}>重新加载</Button>
    </div>
  ) : (
    <div className="h-full w-full" ref={mount} />
  );
}
