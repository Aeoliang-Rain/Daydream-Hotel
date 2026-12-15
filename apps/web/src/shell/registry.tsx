import {
  type PluginBundleDto,
  type PluginRegistryItem,
  PluginRegistryItemSchema,
  type SandboxPartitionDto,
  SandboxPartitionDtoSchema,
  bundleMeta,
  describePlugin,
  verifyBundle,
} from "@daydream/contracts";
import {
  DaydreamApiError,
  apiFetch,
  clearSandboxAssets,
  currentSession,
  onSessionReset,
  scopeHeaders,
} from "@daydream/sdk/host";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
  Button,
  CanvasMiniAppIcon,
  Card,
  FilmMiniAppIcon,
  LightbulbMiniAppIcon,
  ReceiptMiniAppIcon,
  UtensilsMiniAppIcon,
  toast,
} from "@daydream/ui";
import { MessageBar, MessageBarBody, Switch } from "@fluentui/react-components";
import {
  PulseRegular as Activity,
  ArchiveRegular as Archive,
  BookRegular as Book,
  BoxRegular as Box,
  CalendarRegular as Calendar,
  CameraRegular as Camera,
  CloudRegular as Cloud,
  CompassNorthwestRegular as Compass,
  DocumentRegular as FileIcon,
  FolderRegular as Folder,
  GiftRegular as Gift,
  GlobeRegular as Globe,
  HeartRegular as Heart,
  HomeRegular as Home,
  MapRegular as MapIcon,
  MusicNote2Regular as Music,
  ColorRegular as Palette,
  StarRegular as Star,
  WeatherSunnyRegular as Sun,
  TimerRegular as Timer,
} from "@fluentui/react-icons";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { useNavigate } from "react-router";
import { z } from "zod";
import { create } from "zustand";
import { useShellStore } from "./store.js";

const icons = {
  Receipt: ReceiptMiniAppIcon,
  Utensils: UtensilsMiniAppIcon,
  Lightbulb: LightbulbMiniAppIcon,
  Canvas: CanvasMiniAppIcon,
  Film: FilmMiniAppIcon,
  Activity,
  Archive,
  Book,
  Box,
  Calendar,
  Camera,
  Cloud,
  Compass,
  File: FileIcon,
  Folder,
  Gift,
  Globe,
  Heart,
  Home,
  Map: MapIcon,
  Music,
  Palette,
  Star,
  Sun,
  Timer,
};
export function pluginIcon(item: PluginRegistryItem) {
  const Icon = icons[item.icon];
  return function RoomIcon({ size = 20 }: { size?: number }) {
    return item.iconPaths?.length ? (
      <svg
        aria-hidden="true"
        width={size}
        height={size}
        viewBox="0 0 24 24"
        stroke="currentColor"
        fill="none"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        {item.iconPaths.map((p) => (
          <path key={p} d={p} />
        ))}
      </svg>
    ) : (
      <Icon size={size} width={size} height={size} />
    );
  };
}
import { loadCatalog } from "./catalog.js";
export const loadRegistry = loadCatalog;
export const useRegistry = () =>
  useQuery({
    queryKey: ["registry", currentSession()],
    queryFn: ({ signal }) => loadRegistry(signal),
    staleTime: 0,
    refetchOnWindowFocus: true,
    refetchInterval: 60000,
  });
export type Local = {
  item: PluginRegistryItem;
  bundle: PluginBundleDto;
  size: number;
  partition: SandboxPartitionDto;
  clear?: { state: "retry"; opId: string } | { state: "conflict" };
};
export const useLocal = create<{ enabled: boolean; boxes: Local[] }>(() => ({
  enabled: false,
  boxes: [],
}));
onSessionReset(() => {
  useLocal.setState({ enabled: false, boxes: [] });
  useShellStore.getState().closeDrawer();
});
const portable = z
  .object({
    item: PluginRegistryItemSchema,
    manifest: z.string(),
    code: z.string(),
    css: z.string(),
  })
  .strict();
export async function importLocal(files: File[]) {
  const session = currentSession();
  const bad = () => {
    throw Error("请选择一个调试包，或清单、脚本和可选样式");
  };
  const names = new Map(files.map((f) => [f.name, f]));
  if (
    !files.length ||
    files.length !== names.size ||
    files.reduce((n, f) => n + f.size, 0) > 5 * 1048576
  )
    bad();
  const read = async (f: File) =>
    new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(await f.arrayBuffer());
  let manifest: string;
  let code: string;
  let css: string;
  let declared: PluginRegistryItem | undefined;
  if (files.length === 1 && files[0]?.name.endsWith(".ddapp.json")) {
    const data = portable.parse(JSON.parse(await read(files[0])));
    ({ manifest, code, css, item: declared } = data);
  } else {
    if (
      !names.has("manifest.json") ||
      !names.has("entry.js") ||
      files.some(
        (f) =>
          f.size >
            ({ "manifest.json": 16384, "entry.js": 524288, "style.css": 262144 }[f.name] ?? -1) ||
          !["manifest.json", "entry.js", "style.css"].includes(f.name),
      )
    )
      bad();
    manifest = await read(names.get("manifest.json")!);
    code = await read(names.get("entry.js")!);
    css = names.has("style.css") ? await read(names.get("style.css")!) : "";
  }
  const item = await describePlugin(manifest, code, css);
  if (declared && JSON.stringify(declared) !== JSON.stringify(PluginRegistryItemSchema.parse(item)))
    bad();
  const bundle = await verifyBundle(item, { ...bundleMeta(item), code, css });
  const size = item.entryBytes + item.cssBytes + new TextEncoder().encode(manifest).length;
  const check = () => {
    const state = useLocal.getState();
    if (
      currentSession() !== session ||
      !state.enabled ||
      state.boxes.some((b) => b.item.slug === item.slug && b.clear)
    )
      bad();
    const remaining = state.boxes.filter((b) => b.item.slug !== item.slug);
    if (remaining.length >= 5 || remaining.reduce((n, b) => n + b.size, size) > 2097152) bad();
    return remaining;
  };
  check();
  const partition = await fetchPartition(item.slug);
  if (partition.targetSlug !== item.slug) bad();
  useLocal.setState({ boxes: [...check(), { item, bundle, size, partition }] });
}
async function fetchPartition(slug: string) {
  return SandboxPartitionDtoSchema.parse(
    await apiFetch(`/api/v1/sandbox/partitions/${slug}`, { method: "POST" }),
  );
}

export function LocalPanel() {
  const { enabled, boxes } = useLocal();
  const navigate = useNavigate();
  const client = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [selectedFiles, setSelectedFiles] = useState<string[]>([]);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  async function clear(box: Local) {
    if (busy || !useLocal.getState().boxes.includes(box)) return;
    const session = currentSession();
    const { partitionKey, generation, targetSlug } = box.partition;
    const action = box.clear ?? { state: "retry" as const, opId: crypto.randomUUID() };
    const active = { ...box, clear: action };
    const replace = (from: Local, next: Local) =>
      useLocal.setState((s) => ({
        boxes: s.boxes.map((b) => (b === from ? next : b)),
      }));
    replace(box, active);
    setBusy(true);
    try {
      const prefix = ["daydream", "social-summary", partitionKey];
      await client.cancelQueries({ queryKey: prefix });
      if (currentSession() !== session) return;
      client.removeQueries({ queryKey: prefix });
      clearSandboxAssets(partitionKey, generation);
      if (action.state === "retry") {
        try {
          await apiFetch(
            `/api/v1/storage/sandbox/${targetSlug}?expectedGeneration=${generation}&opId=${action.opId}`,
            {
              method: "DELETE",
              headers: scopeHeaders({ callerScope: partitionKey, sandboxGeneration: generation }),
            },
          );
        } catch (error) {
          if (
            error instanceof DaydreamApiError &&
            error.status === 409 &&
            error.code === "CONFLICT_VERSION"
          ) {
            replace(active, { ...box, clear: { state: "conflict" } });
            return;
          }
          throw error;
        }
      }
      if (currentSession() !== session) return;
      const p = await fetchPartition(targetSlug);
      if (
        currentSession() !== session ||
        p.targetSlug !== targetSlug ||
        (p.partitionKey === partitionKey
          ? p.generation <= generation
          : action.state !== "conflict") ||
        p.pendingDeletes
      )
        throw Error();
      replace(active, { ...box, clear: undefined, partition: p });
      toast.success(action.state === "conflict" ? "已同步最新分区，保留当前数据" : "沙盒已清空");
    } catch {
      if (currentSession() === session)
        toast.error(
          action.state === "conflict" ? "尚未同步，请稍后重试" : "尚未确认清空，请重试原操作",
        );
    } finally {
      setBusy(false);
    }
  }
  return (
    <Card className="space-y-3 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h3 className="text-sm font-semibold">本地开发沙盒</h3>
          <p className="text-xs text-muted-foreground">
            在当前登录会话内加载本地调试包，不写入远程目录。
          </p>
        </div>
        <Switch
          checked={enabled}
          onChange={(_, data) => useLocal.setState({ enabled: data.checked })}
          label="开发者模式"
        />
      </div>
      {enabled && (
        <div className="space-y-3">
          <MessageBar intent="info">
            <MessageBarBody>
              开发沙盒仅在本次登录中加载，最多 5 个包，共 2 MiB。卸载后保留沙盒数据。
            </MessageBarBody>
          </MessageBar>
          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={fileInputRef}
              id="local-panel-file"
              type="file"
              className="sr-only"
              multiple
              accept=".json,.js,.css"
              onChange={(e) => {
                const list = Array.from(e.target.files ?? []);
                setSelectedFiles(list.map((file) => file.name));
                e.target.value = "";
                void importLocal(list).catch(() =>
                  toast.error("导入失败，请检查文件组合、摘要和容量"),
                );
              }}
            />
            <Button type="button" variant="outline" onClick={() => fileInputRef.current?.click()}>
              <span className="inline-flex items-center gap-2">
                <FileIcon aria-hidden="true" />
                选择调试包文件
              </span>
            </Button>
            {selectedFiles.length > 0 && (
              <span className="break-all text-xs text-muted-foreground">
                已选择：{selectedFiles.join("、")}
              </span>
            )}
          </div>
          {boxes.map((b) => (
            <div
              key={b.item.slug}
              className="space-y-2 rounded-md border border-border p-3 text-xs"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <strong className="font-medium">{b.item.name}</strong>
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    disabled={!!b.clear || !!b.partition.pendingDeletes}
                    onClick={() => navigate(`/app/${b.item.slug}?sandbox=1`)}
                  >
                    开发沙盒
                  </Button>
                  {!b.clear && (
                    <AlertDialog>
                      <AlertDialogTrigger asChild>
                        <Button disabled={busy} variant="outline">
                          清空沙盒数据重测
                        </Button>
                      </AlertDialogTrigger>
                      <AlertDialogContent>
                        <AlertDialogHeader>
                          <AlertDialogTitle>清空「{b.item.name}」的沙盒数据？</AlertDialogTitle>
                          <AlertDialogDescription>
                            将删除第 {b.partition.generation} 代沙盒数据和附件，无法撤销。
                          </AlertDialogDescription>
                        </AlertDialogHeader>
                        <AlertDialogFooter>
                          <AlertDialogCancel>取消</AlertDialogCancel>
                          <AlertDialogAction onClick={() => clear(b)}>确认清空</AlertDialogAction>
                        </AlertDialogFooter>
                      </AlertDialogContent>
                    </AlertDialog>
                  )}
                  <Button
                    disabled={!!b.clear}
                    variant="ghost"
                    onClick={() => useLocal.setState({ boxes: boxes.filter((x) => x !== b) })}
                  >
                    卸载本地测试包
                  </Button>
                </div>
              </div>
              {b.clear?.state === "conflict" && (
                <MessageBar intent="warning">
                  <MessageBarBody>
                    分区已更新，原清空操作已失效。同步后保留最新数据。
                  </MessageBarBody>
                </MessageBar>
              )}
              {b.clear && (
                <Button disabled={busy} variant="outline" onClick={() => clear(b)}>
                  {b.clear.state === "conflict" ? "同步最新分区状态" : "重试清空"}
                </Button>
              )}
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}
