import {
  AppSlugSchema,
  type LocationPermissionLevel,
  type MiniAppPermissions,
  type PermissionId,
  type PermissionStatusDto,
  type PluginRegistryItem,
} from "@daydream/contracts";
import { useCurrentUser } from "@daydream/sdk/host";
import { Badge, Button, Card, Input, Switch, toast } from "@daydream/ui";
import {
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  MessageBar,
  MessageBarBody,
  Radio,
  RadioGroup,
  Spinner,
} from "@fluentui/react-components";
import {
  ChevronDownRegular as ChevronDown,
  ChevronRightRegular as ChevronRight,
  LockClosedRegular as Lock,
  ArrowClockwiseRegular as Refresh,
  ShieldCheckmarkRegular as ShieldCheck,
  DeleteRegular as Trash,
} from "@fluentui/react-icons";
import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import {
  type KnownHostApp,
  L1_PERMISSIONS,
  type PermissionAuditEntry,
  declaredPermissions,
  deriveHostAppKey,
  isPermissionDeclared,
  listKnownApps,
  listKnownAppsSync,
  loadAuditEntries,
  locationManifestLevel,
  permissionLabel,
  permissionRationale,
  queryAllPermissions,
  resetAppPermissions,
  setPermissionFromSettings,
  subscribePermissionChanges,
  updateLocationPrecision,
} from "./PermissionLedger.js";
import {
  type VaultStatsResult,
  clearAppVault,
  clearLocalVaultPasskey,
  getVaultStats,
  hasLocalVaultPasskey,
  registerLocalVaultPasskey,
} from "./VaultBroker.js";
import { useLocal, useRegistry } from "./registry.js";

const L3_DISPLAY_ORDER: readonly PermissionId[] = [
  "net.egress",
  "compute.commands",
  "storage.vault",
  "media.microphone",
  "media.camera",
  "audio.background",
  "location",
  "notifications",
  "clipboard.read",
];

const PERMISSION_TITLES: Partial<Record<PermissionId, string>> = {
  "media.microphone": "麦克风",
  "media.camera": "摄像头",
  location: "位置信息",
  "storage.vault": "本地加密储存仓",
  "audio.background": "后台音频",
  notifications: "通知提醒",
  "clipboard.read": "剪贴板读取",
  "net.egress": "受控联网",
  "compute.commands": "WASI 计算命令",
};

const PERMISSION_DESCRIPTIONS: Partial<Record<PermissionId, string>> = {
  "media.microphone": "使用麦克风采集音频数据",
  "media.camera": "使用摄像头拍摄照片或采集画面",
  location: "获取设备当前所在位置",
  "storage.vault": "在本机加密储存仓中读写加密数据",
  "audio.background": "离开房间后继续播放后台音频",
  notifications: "发送即时通知或定时提醒",
  "clipboard.read": "读取当前剪贴板中的纯文本",
  "net.egress": "访问小程序清单中声明的受控网络端点",
  "compute.commands": "运行小程序清单中声明的本机 WASI 计算命令",
};

interface PermissionCategory {
  id: string;
  label: string;
  kind: "L3" | "L1";
  permissions: readonly PermissionId[];
  description: string;
}

const PERMISSION_CATEGORIES: readonly PermissionCategory[] = [
  {
    id: "microphone",
    label: "麦克风",
    kind: "L3",
    permissions: ["media.microphone"],
    description: "使用设备麦克风采集音频",
  },
  {
    id: "camera",
    label: "摄像头",
    kind: "L3",
    permissions: ["media.camera"],
    description: "使用设备摄像头拍摄或预览",
  },
  {
    id: "location",
    label: "位置信息",
    kind: "L3",
    permissions: ["location"],
    description: "按声明精度获取设备位置",
  },
  {
    id: "vault",
    label: "本地加密储存仓",
    kind: "L3",
    permissions: ["storage.vault"],
    description: "访问本机加密储存仓中的加密数据",
  },
  {
    id: "background-audio",
    label: "后台音频",
    kind: "L3",
    permissions: ["audio.background"],
    description: "在宿主界面中持续播放后台音频",
  },
  {
    id: "notifications",
    label: "通知提醒",
    kind: "L3",
    permissions: ["notifications"],
    description: "发送通知或安排定时提醒",
  },
  {
    id: "clipboard-read",
    label: "剪贴板读取",
    kind: "L3",
    permissions: ["clipboard.read"],
    description: "读取当前剪贴板纯文本",
  },
  {
    id: "egress",
    label: "受控联网",
    kind: "L3",
    permissions: ["net.egress"],
    description: "访问声明清单内的受控网络出口",
  },
  {
    id: "commands",
    label: "WASI 计算命令",
    kind: "L3",
    permissions: ["compute.commands"],
    description: "运行声明清单内的 WASI 计算命令",
  },
  {
    id: "normal",
    label: "普通基础能力",
    kind: "L1",
    permissions: L1_PERMISSIONS,
    description: "成员、键值存储、集合、上传、公屏、常亮、触觉、音频播放与剪贴板写入",
  },
];

type SettingsChangeState = "granted" | "prompt" | "denied" | "disabled";
type SelectorState = "granted" | "prompt" | "denied";

interface ManagedApp {
  appKey: string;
  slug: string;
  name: string;
  sandbox: boolean;
  version?: string;
  permissions: MiniAppPermissions;
  moduleDigestsByPath: Record<string, string>;
  source: "registry" | "local" | "known";
  updatedAt?: string;
}

interface ConfirmDialogState {
  kind: "resetPermissions" | "clearVault";
  appKey: string;
  appName: string;
}

function permissionTitle(permission: PermissionId): string {
  return PERMISSION_TITLES[permission] ?? permissionLabel(permission);
}

function selectorStateOf(status: PermissionStatusDto | undefined): SelectorState {
  if (!status) return "prompt";
  if (status.state === "granted") return "granted";
  if (status.state === "denied_once" || status.state === "denied_permanently") return "denied";
  return "prompt";
}

function isL1Enabled(status: PermissionStatusDto | undefined): boolean {
  if (!status) return true;
  return status.state !== "disabled" && status.granted;
}

function formatAuditTime(value: string): string {
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) return value.slice(0, 19).replace("T", " ");
  const date = new Date(parsed);
  const pad = (input: number) => String(input).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function wasmDigests(
  assets: readonly { path?: string; sha256?: string }[] | undefined,
): Record<string, string> {
  const digests: Record<string, string> = {};
  if (!Array.isArray(assets)) return digests;
  for (const asset of assets) {
    if (asset && typeof asset.path === "string" && typeof asset.sha256 === "string") {
      digests[asset.path] = asset.sha256;
    }
  }
  return digests;
}

function pluginLocalAppUuid(item: PluginRegistryItem): string | null {
  const candidate = item as PluginRegistryItem & {
    localAppUuid?: unknown;
    summaryItem?: { localAppUuid?: unknown };
  };
  if (typeof candidate.summaryItem?.localAppUuid === "string") {
    return candidate.summaryItem.localAppUuid;
  }
  if (typeof candidate.localAppUuid === "string") return candidate.localAppUuid;
  return null;
}

function webAuthnSupported(): boolean {
  if (typeof navigator === "undefined") return false;
  const credentials = (navigator as Navigator & { credentials?: CredentialsContainer }).credentials;
  return Boolean(
    credentials &&
      (typeof credentials.create === "function" || typeof credentials.get === "function"),
  );
}

function StatusBadge({ status }: { status: PermissionStatusDto | undefined }) {
  if (!status) return <Badge variant="outline">读取中</Badge>;
  if (status.state === "not_declared") return <Badge variant="outline">未声明</Badge>;
  if (status.state === "disabled") return <Badge variant="outline">已停用</Badge>;
  if (status.granted) {
    return (
      <Badge variant="accent">{status.state === "granted_once" ? "仅本次允许" : "已允许"}</Badge>
    );
  }
  if (status.state === "denied_permanently") return <Badge variant="outline">已永久拒绝</Badge>;
  if (status.state === "denied_once") return <Badge variant="outline">已拒绝</Badge>;
  if (status.state === "needs_reconsent") return <Badge variant="outline">需重新确认</Badge>;
  return <Badge variant="secondary">待授权</Badge>;
}

function AppCard({
  app,
  expanded,
  statuses,
  audit,
  auditLoading,
  vaultStats,
  busyKey,
  pendingPrecision,
  expandedDetail,
  onToggleExpand,
  onToggleDetail,
  onChangeState,
  onLocationPrecision,
  onAskReset,
  onAskClearVault,
  webAuthnAvailable,
  passkeyStatus,
  passkeyBusy,
  onTogglePasskey,
}: {
  app: ManagedApp;
  expanded: boolean;
  statuses: Partial<Record<PermissionId, PermissionStatusDto>>;
  audit: PermissionAuditEntry[];
  auditLoading: boolean;
  vaultStats: VaultStatsResult | null;
  busyKey: string | null;
  pendingPrecision: LocationPermissionLevel | null;
  expandedDetail: string | null;
  onToggleExpand: () => void;
  onToggleDetail: (key: string) => void;
  onChangeState: (app: ManagedApp, permission: PermissionId, state: SettingsChangeState) => void;
  onLocationPrecision: (app: ManagedApp, precision: LocationPermissionLevel) => void;
  onAskReset: (app: ManagedApp) => void;
  onAskClearVault: (app: ManagedApp) => void;
  webAuthnAvailable: boolean;
  passkeyStatus: boolean | null;
  passkeyBusy: boolean;
  onTogglePasskey: () => void;
}) {
  const declaredL3 = L3_DISPLAY_ORDER.filter((permission) =>
    isPermissionDeclared(app.permissions, permission),
  );
  const declaredL1 = L1_PERMISSIONS.filter((permission) =>
    isPermissionDeclared(app.permissions, permission),
  );
  const declaredL3Count = declaredL3.length;
  const grantedL3Count = declaredL3.filter(
    (permission) => statuses[permission]?.granted === true,
  ).length;
  const locationManifest = locationManifestLevel(app.permissions);
  const locationStatus = statuses.location;
  const currentLocationPrecision: LocationPermissionLevel =
    locationManifest === "coarse"
      ? "coarse"
      : (pendingPrecision ??
        (locationStatus?.precision === "precise" || locationStatus?.precision === "coarse"
          ? locationStatus.precision
          : locationManifest));
  const netEndpoints = app.permissions.net?.endpoints ?? [];
  const commands = app.permissions.commands ?? [];
  const auditEntries = audit.slice(0, 200);

  return (
    <div id={`permission-app-${app.appKey}`}>
      <Card className="p-0">
        <button
          type="button"
          onClick={onToggleExpand}
          aria-expanded={expanded}
          className="flex w-full items-center justify-between gap-3 rounded-lg p-4 text-left transition-colors hover:bg-secondary cursor-pointer"
        >
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="truncate text-sm font-semibold">{app.name}</span>
              {app.sandbox ? <Badge variant="outline">开发沙盒</Badge> : null}
              {app.version ? (
                <span className="font-mono text-xs text-muted-foreground">v{app.version}</span>
              ) : null}
            </div>
            <div className="truncate font-mono text-xs text-muted-foreground">{app.slug}</div>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <Badge variant={grantedL3Count > 0 ? "accent" : "secondary"}>
              已授权 L3 权限 {grantedL3Count} / {declaredL3Count}
            </Badge>
            {expanded ? (
              <ChevronDown width={16} height={16} />
            ) : (
              <ChevronRight width={16} height={16} />
            )}
          </div>
        </button>

        {expanded ? (
          <div className="space-y-4 border-t border-border p-4">
            <section className="space-y-2">
              <div className="space-y-0.5">
                <h4 className="text-sm font-semibold">运行时权限（L3）</h4>
                <p className="text-xs text-muted-foreground">
                  每次修改状态都会重置拒绝计数，并立即同步到正在运行的小程序实例。
                </p>
              </div>
              {declaredL3.length === 0 ? (
                <p className="text-xs text-muted-foreground">
                  该小程序未声明需要运行时授权的 L3 权限。
                </p>
              ) : (
                declaredL3.map((permission) => {
                  const status = statuses[permission];
                  const selector = selectorStateOf(status);
                  const rationale = permissionRationale(app.permissions, permission);
                  const busy = busyKey === `${app.appKey}:${permission}`;
                  const detailKey = `${app.appKey}:${permission}`;
                  const detailOpen = expandedDetail === detailKey;
                  return (
                    <div key={permission} className="space-y-3 rounded-md border border-border p-3">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-medium">
                              {permissionTitle(permission)}
                            </span>
                            {permissionTitle(permission) !== permissionLabel(permission) ? (
                              <span className="text-xs text-muted-foreground">
                                {permissionLabel(permission)}
                              </span>
                            ) : null}
                            <span className="font-mono text-xs text-muted-foreground">
                              {permission}
                            </span>
                            <StatusBadge status={status} />
                            {status?.strikeCount && status.strikeCount > 0 ? (
                              <Badge variant="outline">拒绝计数 {status.strikeCount} / 2</Badge>
                            ) : null}
                          </div>
                          <p className="text-xs text-muted-foreground">
                            {PERMISSION_DESCRIPTIONS[permission] ?? "访问该小程序声明的运行时能力"}
                          </p>
                        </div>
                      </div>

                      <p className="rounded-md bg-secondary p-2 text-xs text-muted-foreground">
                        <span className="font-medium">开发者说明：</span>
                        <span>
                          {rationale && rationale.length > 0 ? rationale : "未提供用途说明"}
                        </span>
                      </p>

                      {status?.state === "granted_once" ? (
                        <p className="text-xs text-muted-foreground">
                          当前为仅本次允许，离开房间或本次会话结束后自动失效。
                        </p>
                      ) : null}
                      {status?.state === "denied_permanently" ? (
                        <p className="text-xs text-muted-foreground">
                          已连续拒绝两次，需要在此处重新选择允许后才能再次请求。
                        </p>
                      ) : null}
                      {status?.state === "needs_reconsent" ? (
                        <p className="text-xs text-muted-foreground">
                          声明的访问策略已发生变化，需要重新确认授权。
                        </p>
                      ) : null}

                      <fieldset
                        className="m-0 flex flex-wrap items-center gap-2 border-0 p-0"
                        aria-label={`${permissionTitle(permission)}授权状态`}
                      >
                        <Button
                          type="button"
                          size="sm"
                          variant={selector === "granted" ? "default" : "outline"}
                          aria-pressed={selector === "granted"}
                          disabled={busy}
                          onClick={() => onChangeState(app, permission, "granted")}
                        >
                          长期允许
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant={selector === "prompt" ? "default" : "outline"}
                          aria-pressed={selector === "prompt"}
                          disabled={busy}
                          onClick={() => onChangeState(app, permission, "prompt")}
                        >
                          每次询问
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant={selector === "denied" ? "default" : "outline"}
                          aria-pressed={selector === "denied"}
                          disabled={busy}
                          onClick={() => onChangeState(app, permission, "denied")}
                        >
                          拒绝
                        </Button>
                      </fieldset>

                      {permission === "location" ? (
                        <div className="space-y-2 rounded-md border border-border p-2.5">
                          <div className="text-xs font-medium">定位精度</div>
                          <RadioGroup
                            aria-label="定位精度"
                            layout="horizontal"
                            value={currentLocationPrecision}
                            onChange={(_, data) => {
                              if (data.value === "precise" || data.value === "coarse") {
                                onLocationPrecision(app, data.value);
                              }
                            }}
                          >
                            <Radio
                              value="precise"
                              label="精确位置"
                              disabled={locationManifest !== "precise"}
                            />
                            <Radio value="coarse" label="大致位置" />
                          </RadioGroup>
                          <p className="text-xs text-muted-foreground">
                            {locationManifest === "precise"
                              ? "可将定位精度降级为大致位置，大致位置会按网格量化并加入随机偏移。"
                              : "该小程序仅声明大致位置，无法提升为精确位置。"}
                          </p>
                        </div>
                      ) : null}

                      {permission === "net.egress" && netEndpoints.length > 0 ? (
                        <div className="space-y-2 rounded-md border border-border p-2.5">
                          <div className="text-xs font-medium">
                            声明端点（{netEndpoints.length}）
                          </div>
                          <p className="break-all text-xs text-muted-foreground">
                            {netEndpoints.map((endpoint) => endpoint.origin).join("、")}
                          </p>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            aria-expanded={detailOpen}
                            onClick={() => onToggleDetail(detailKey)}
                          >
                            {detailOpen ? "收起端点详情" : "展开端点详情"}
                          </Button>
                          {detailOpen ? (
                            <ul className="space-y-2">
                              {netEndpoints.map((endpoint) => (
                                <li
                                  key={endpoint.id}
                                  className="space-y-1 rounded-md bg-secondary p-2 text-xs"
                                >
                                  <div className="flex flex-wrap items-center gap-2">
                                    <span className="font-mono">{endpoint.id}</span>
                                    <span className="break-all font-medium">{endpoint.origin}</span>
                                  </div>
                                  <div className="break-all font-mono text-muted-foreground">
                                    路径：{endpoint.paths.join(" ")}
                                  </div>
                                  <div>方法：{endpoint.methods.join(", ")}</div>
                                  <div className="text-muted-foreground">
                                    用途：{endpoint.purpose}
                                  </div>
                                </li>
                              ))}
                            </ul>
                          ) : null}
                        </div>
                      ) : null}

                      {permission === "compute.commands" && commands.length > 0 ? (
                        <div className="space-y-2 rounded-md border border-border p-2.5">
                          <div className="text-xs font-medium">声明命令（{commands.length}）</div>
                          <p className="break-all font-mono text-xs text-muted-foreground">
                            {commands.map((command) => command.id).join("、")}
                          </p>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            aria-expanded={detailOpen}
                            onClick={() => onToggleDetail(detailKey)}
                          >
                            {detailOpen ? "收起命令详情" : "展开命令详情"}
                          </Button>
                          {detailOpen ? (
                            <ul className="space-y-2">
                              {commands.map((command) => (
                                <li
                                  key={command.id}
                                  className="space-y-1 rounded-md bg-secondary p-2 text-xs"
                                >
                                  <div className="font-mono font-medium">{command.id}</div>
                                  <div className="break-all font-mono text-muted-foreground">
                                    模块：{command.module}
                                  </div>
                                  <div className="text-muted-foreground">
                                    用途：{command.purpose}
                                  </div>
                                </li>
                              ))}
                            </ul>
                          ) : null}
                        </div>
                      ) : null}
                    </div>
                  );
                })
              )}
            </section>

            <section className="space-y-2">
              <div className="space-y-0.5">
                <h4 className="text-sm font-semibold">普通基础能力（L1）</h4>
                <p className="text-xs text-muted-foreground">
                  关闭后小程序将无法调用对应基础能力，可随时重新启用。
                </p>
              </div>
              {declaredL1.length === 0 ? (
                <p className="text-xs text-muted-foreground">该小程序未声明普通基础能力。</p>
              ) : (
                declaredL1.map((permission) => {
                  const status = statuses[permission];
                  const busy = busyKey === `${app.appKey}:${permission}`;
                  return (
                    <div
                      key={permission}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border p-2.5"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="text-sm font-medium">{permissionLabel(permission)}</div>
                        <div className="font-mono text-xs text-muted-foreground">{permission}</div>
                      </div>
                      <Switch
                        checked={isL1Enabled(status)}
                        disabled={busy}
                        aria-label={`${permissionLabel(permission)} 开关`}
                        label={isL1Enabled(status) ? "已启用" : "已停用"}
                        onChange={(_, data) =>
                          onChangeState(app, permission, data.checked ? "granted" : "disabled")
                        }
                      />
                    </div>
                  );
                })
              )}
            </section>

            <section className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h4 className="text-sm font-semibold">设备审计时间线（最近 200 条）</h4>
                <Badge variant="secondary">本机脱敏记录</Badge>
              </div>
              {auditLoading && auditEntries.length === 0 ? (
                <div className="flex items-center gap-2 text-xs text-muted-foreground">
                  <Spinner size="tiny" />
                  <span>正在读取本机审计记录…</span>
                </div>
              ) : auditEntries.length === 0 ? (
                <p className="text-xs text-muted-foreground">
                  暂无本机权限、联网、储存仓或媒体审计记录。
                </p>
              ) : (
                <ol className="max-h-64 space-y-1.5 overflow-y-auto pr-1">
                  {auditEntries.map((entry) => (
                    <li
                      key={entry.id}
                      className="space-y-0.5 rounded-md border border-border px-2.5 py-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-muted-foreground">
                          {formatAuditTime(entry.createdAt)}
                        </span>
                        {entry.permission ? (
                          <Badge variant="outline">{permissionTitle(entry.permission)}</Badge>
                        ) : null}
                        {entry.action ? <span className="font-mono">{entry.action}</span> : null}
                        <span className="font-medium">{entry.outcome}</span>
                        {entry.method ? (
                          <span className="font-mono text-muted-foreground">{entry.method}</span>
                        ) : null}
                        {typeof entry.statusCode === "number" ? (
                          <span className="font-mono text-muted-foreground">
                            状态 {entry.statusCode}
                          </span>
                        ) : null}
                        {typeof entry.durationMs === "number" ? (
                          <span className="font-mono text-muted-foreground">
                            {entry.durationMs} ms
                          </span>
                        ) : null}
                      </div>
                      {entry.origin || entry.path || entry.endpointId ? (
                        <div className="break-all font-mono text-muted-foreground">
                          {[entry.origin, entry.path].filter(Boolean).join("") || entry.endpointId}
                        </div>
                      ) : null}
                      {entry.detail ? (
                        <div className="break-all text-muted-foreground">{entry.detail}</div>
                      ) : null}
                    </li>
                  ))}
                </ol>
              )}
            </section>

            <section className="space-y-3 rounded-md border border-border p-3">
              <div className="flex items-center gap-2">
                <Lock width={15} height={15} />
                <h4 className="text-sm font-semibold">本地加密储存仓状态</h4>
              </div>
              <p className="text-xs text-muted-foreground">
                键数量：{vaultStats?.keyCount ?? 0} · 明文总量：
                {vaultStats?.totalPlaintextBytes ?? 0} 字节 · 储存仓代次：
                {vaultStats?.vaultEpoch ?? 1}
              </p>
              {vaultStats?.protectedUnlocked ? (
                <p className="text-xs text-muted-foreground">
                  高敏档位当前处于解锁状态（5 分钟租约，切后台自动锁定）。
                </p>
              ) : null}
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="destructive"
                  onClick={() => onAskClearVault(app)}
                >
                  <Trash width={14} height={14} />
                  <span>清空本地加密储存仓</span>
                </Button>
                <Button type="button" size="sm" variant="outline" onClick={() => onAskReset(app)}>
                  <Refresh width={14} height={14} />
                  <span>一键重置全部权限</span>
                </Button>
              </div>
              {webAuthnAvailable ? (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-secondary p-2.5 text-xs">
                  <div className="flex min-w-0 items-center gap-2">
                    <Lock width={14} height={14} />
                    <span>
                      本机通行密钥：
                      {passkeyStatus === null
                        ? "正在读取"
                        : passkeyStatus
                          ? "已启用（高敏储存仓解锁需验证本机通行密钥）"
                          : "未启用"}
                    </span>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={passkeyBusy || passkeyStatus === null}
                    onClick={onTogglePasskey}
                  >
                    {passkeyBusy ? "正在处理..." : passkeyStatus ? "移除通行密钥" : "启用通行密钥"}
                  </Button>
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">
                  当前环境不支持本机通行密钥，高敏储存仓解锁将使用宿主确认对话框。
                </p>
              )}
            </section>
          </div>
        ) : null}
      </Card>
    </div>
  );
}

export function PermissionsSettingsView() {
  const me = useCurrentUser();
  const registry = useRegistry();
  const { boxes } = useLocal();
  const [searchParams] = useSearchParams();
  const rawAppParam = searchParams.get("app");

  const [viewMode, setViewMode] = useState<"app" | "category">("app");
  const [search, setSearch] = useState("");
  const [knownApps, setKnownApps] = useState<KnownHostApp[]>(() => listKnownAppsSync(me.id));
  const [statusByAppKey, setStatusByAppKey] = useState<
    Record<string, Partial<Record<PermissionId, PermissionStatusDto>>>
  >({});
  const [auditByAppKey, setAuditByAppKey] = useState<Record<string, PermissionAuditEntry[]>>({});
  const [vaultStatsByAppKey, setVaultStatsByAppKey] = useState<
    Record<string, VaultStatsResult | null>
  >({});
  const [expandedAppKey, setExpandedAppKey] = useState<string | null>(null);
  const [expandedDetail, setExpandedDetail] = useState<string | null>(null);
  const [pendingPrecisionByApp, setPendingPrecisionByApp] = useState<
    Record<string, LocationPermissionLevel>
  >({});
  const [auditLoadingKey, setAuditLoadingKey] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [confirmDialog, setConfirmDialog] = useState<ConfirmDialogState | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [revision, setRevision] = useState(0);
  const [webAuthnAvailable] = useState<boolean>(() => webAuthnSupported());
  const [passkeyStatus, setPasskeyStatus] = useState<boolean | null>(null);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const lastAppliedDeepLinkRef = useRef<string | null>(null);

  const registryPlugins = useMemo<PluginRegistryItem[]>(
    () =>
      (registry.data?.plugins ?? []).filter(
        (plugin) => (plugin as PluginRegistryItem & { disabled?: boolean }).disabled !== true,
      ),
    [registry.data],
  );

  const apps = useMemo<ManagedApp[]>(() => {
    const byKey = new Map<string, ManagedApp>();
    const knownByKey = new Map(knownApps.map((entry) => [entry.appKey, entry] as const));
    const merge = (entry: ManagedApp) => {
      const existing = byKey.get(entry.appKey);
      if (!existing) {
        byKey.set(entry.appKey, entry);
        return;
      }
      const existingDeclared = declaredPermissions(existing.permissions);
      const entryDeclared = declaredPermissions(entry.permissions);
      const permissions =
        existingDeclared.length > 0
          ? existing.permissions
          : entryDeclared.length > 0
            ? entry.permissions
            : existing.permissions;
      const moduleDigestsByPath =
        Object.keys(existing.moduleDigestsByPath).length > 0
          ? existing.moduleDigestsByPath
          : entry.moduleDigestsByPath;
      byKey.set(entry.appKey, {
        ...existing,
        permissions,
        moduleDigestsByPath,
      });
    };

    for (const plugin of registryPlugins) {
      const localAppUuid = pluginLocalAppUuid(plugin);
      const appKey = deriveHostAppKey({
        sandbox: false,
        slug: plugin.slug,
        localAppUuid,
      });
      const known =
        knownByKey.get(appKey) ??
        knownApps.find((entry) => !entry.sandbox && entry.slug === plugin.slug);
      const itemPermissions = (plugin.permissions ?? {}) as MiniAppPermissions;
      const permissions =
        declaredPermissions(itemPermissions).length > 0
          ? itemPermissions
          : (known?.permissions ?? itemPermissions);
      merge({
        appKey,
        slug: plugin.slug,
        name: plugin.name,
        sandbox: false,
        version: plugin.version,
        permissions,
        moduleDigestsByPath: wasmDigests(plugin.wasmAssets),
        source: "registry",
      });
    }

    for (const box of boxes) {
      const appKey = deriveHostAppKey({
        sandbox: true,
        partitionKey: box.partition.partitionKey,
        slug: box.item.slug,
      });
      const known =
        knownByKey.get(appKey) ??
        knownApps.find((entry) => entry.sandbox && entry.slug === box.item.slug);
      const itemPermissions = (box.item.permissions ?? {}) as MiniAppPermissions;
      const permissions =
        declaredPermissions(itemPermissions).length > 0
          ? itemPermissions
          : (known?.permissions ?? itemPermissions);
      merge({
        appKey,
        slug: box.item.slug,
        name: box.item.name,
        sandbox: true,
        version: box.item.version,
        permissions,
        moduleDigestsByPath: wasmDigests(box.bundle?.wasmAssets ?? box.item.wasmAssets),
        source: "local",
      });
    }

    for (const known of knownApps) {
      if (byKey.has(known.appKey)) continue;
      const alreadyListed = Array.from(byKey.values()).some(
        (entry) =>
          entry.source !== "known" &&
          entry.sandbox === (known.sandbox === true) &&
          entry.slug === (known.slug || known.appKey.replace(/^(?:app|slug|sandbox):/, "")),
      );
      if (alreadyListed) continue;
      const slug =
        typeof known.slug === "string" && known.slug.length > 0
          ? known.slug
          : known.appKey.replace(/^(?:app|slug|sandbox):/, "");
      byKey.set(known.appKey, {
        appKey: known.appKey,
        slug,
        name: known.name || slug || known.appKey,
        sandbox: known.sandbox === true,
        permissions: known.permissions ?? {},
        moduleDigestsByPath: {},
        source: "known",
        updatedAt: known.updatedAt,
      });
    }

    return Array.from(byKey.values()).sort((left, right) => {
      if (left.name !== right.name) return left.name < right.name ? -1 : 1;
      return left.appKey < right.appKey ? -1 : left.appKey > right.appKey ? 1 : 0;
    });
  }, [knownApps, registryPlugins, boxes]);

  const validatedSlug = useMemo<string | null>(() => {
    if (typeof rawAppParam !== "string" || rawAppParam.length === 0) return null;
    const parsed = AppSlugSchema.safeParse(rawAppParam);
    if (!parsed.success) return null;
    return apps.some((app) => app.slug === parsed.data) ? parsed.data : null;
  }, [apps, rawAppParam]);

  const deepLinkTarget = useMemo<ManagedApp | null>(
    () => (validatedSlug ? (apps.find((app) => app.slug === validatedSlug) ?? null) : null),
    [apps, validatedSlug],
  );

  const expandedApp = useMemo<ManagedApp | null>(
    () => (expandedAppKey ? (apps.find((app) => app.appKey === expandedAppKey) ?? null) : null),
    [apps, expandedAppKey],
  );

  const filteredApps = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return apps;
    return apps.filter(
      (app) => app.name.toLowerCase().includes(query) || app.slug.toLowerCase().includes(query),
    );
  }, [apps, search]);

  useEffect(() => {
    return subscribePermissionChanges((event) => {
      if (event.userId !== me.id) return;
      setRevision((value) => value + 1);
    });
  }, [me.id]);

  useEffect(() => {
    void revision;
    let cancelled = false;
    void listKnownApps(me.id)
      .then((list) => {
        if (!cancelled) setKnownApps(list);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [me.id, revision]);

  useEffect(() => {
    if (!deepLinkTarget) {
      lastAppliedDeepLinkRef.current = null;
      return;
    }
    if (lastAppliedDeepLinkRef.current === deepLinkTarget.appKey) return;
    lastAppliedDeepLinkRef.current = deepLinkTarget.appKey;
    setExpandedAppKey(deepLinkTarget.appKey);
    setViewMode("app");
    setSearch("");
  }, [deepLinkTarget]);

  useEffect(() => {
    void revision;
    let cancelled = false;
    async function loadStatuses() {
      if (apps.length === 0) {
        setStatusByAppKey({});
        return;
      }
      const entries = await Promise.all(
        apps.map(async (app) => {
          try {
            const statuses = await queryAllPermissions(me.id, app.appKey, {
              permissions: app.permissions,
              moduleDigestsByPath: app.moduleDigestsByPath,
            });
            const map: Partial<Record<PermissionId, PermissionStatusDto>> = {};
            for (const status of statuses) map[status.permission] = status;
            return [app.appKey, map] as const;
          } catch {
            return [app.appKey, {} as Partial<Record<PermissionId, PermissionStatusDto>>] as const;
          }
        }),
      );
      if (cancelled) return;
      const next: Record<string, Partial<Record<PermissionId, PermissionStatusDto>>> = {};
      for (const [appKey, map] of entries) next[appKey] = map;
      setStatusByAppKey(next);
    }
    void loadStatuses();
    return () => {
      cancelled = true;
    };
  }, [me.id, apps, revision]);

  useEffect(() => {
    void revision;
    if (!expandedApp) return;
    let cancelled = false;
    const appKey = expandedApp.appKey;
    setAuditLoadingKey(appKey);
    void Promise.all([
      loadAuditEntries(me.id, appKey, 200).catch(() => [] as PermissionAuditEntry[]),
      getVaultStats(me.id, appKey).catch(() => null),
    ])
      .then(([audit, stats]) => {
        if (cancelled) return;
        setAuditByAppKey((prev) => ({ ...prev, [appKey]: audit }));
        setVaultStatsByAppKey((prev) => ({ ...prev, [appKey]: stats }));
      })
      .finally(() => {
        if (!cancelled) setAuditLoadingKey((current) => (current === appKey ? null : current));
      });
    return () => {
      cancelled = true;
    };
  }, [me.id, expandedApp, revision]);

  useEffect(() => {
    void revision;
    if (!webAuthnAvailable) {
      setPasskeyStatus(null);
      return;
    }
    let cancelled = false;
    void hasLocalVaultPasskey()
      .then((present) => {
        if (!cancelled) setPasskeyStatus(present);
      })
      .catch(() => {
        if (!cancelled) setPasskeyStatus(false);
      });
    return () => {
      cancelled = true;
    };
  }, [webAuthnAvailable, revision]);

  function currentPrecisionFor(app: ManagedApp): LocationPermissionLevel {
    const manifest = locationManifestLevel(app.permissions);
    if (manifest === "coarse") return "coarse";
    const pending = pendingPrecisionByApp[app.appKey];
    if (pending) return pending;
    const status = statusByAppKey[app.appKey]?.location;
    if (status?.precision === "precise" || status?.precision === "coarse") {
      return status.precision;
    }
    return manifest;
  }

  async function changePermissionState(
    app: ManagedApp,
    permission: PermissionId,
    state: SettingsChangeState,
  ) {
    const key = `${app.appKey}:${permission}`;
    if (busyKey === key) return;
    setBusyKey(key);
    setActionError(null);
    try {
      const precision = permission === "location" ? currentPrecisionFor(app) : undefined;
      const status = await setPermissionFromSettings({
        userId: me.id,
        appKey: app.appKey,
        permission,
        state,
        ...(precision !== undefined ? { precision } : {}),
        permissions: app.permissions,
        moduleDigestsByPath: app.moduleDigestsByPath,
      });
      setStatusByAppKey((prev) => ({
        ...prev,
        [app.appKey]: {
          ...(prev[app.appKey] ?? {}),
          [permission]: status,
        },
      }));
      if (permission === "location") {
        setPendingPrecisionByApp((prev) => {
          if (!(app.appKey in prev)) return prev;
          const next = { ...prev };
          delete next[app.appKey];
          return next;
        });
      }
    } catch {
      setActionError(`更新「${app.name}」的权限状态失败，请重试`);
    } finally {
      setBusyKey(null);
    }
  }

  async function changeLocationPrecision(app: ManagedApp, precision: LocationPermissionLevel) {
    const manifest = locationManifestLevel(app.permissions);
    const nextPrecision: LocationPermissionLevel =
      manifest === "coarse" ? "coarse" : precision === "precise" ? "precise" : "coarse";
    setPendingPrecisionByApp((prev) => ({ ...prev, [app.appKey]: nextPrecision }));
    const status = statusByAppKey[app.appKey]?.location;
    if (!status || !(status.granted || status.state === "granted_once")) return;
    setActionError(null);
    try {
      const updated = await updateLocationPrecision(me.id, app.appKey, nextPrecision, {
        permissions: app.permissions,
        moduleDigestsByPath: app.moduleDigestsByPath,
      });
      setStatusByAppKey((prev) => ({
        ...prev,
        [app.appKey]: {
          ...(prev[app.appKey] ?? {}),
          location: updated,
        },
      }));
      setPendingPrecisionByApp((prev) => {
        if (!(app.appKey in prev)) return prev;
        const next = { ...prev };
        delete next[app.appKey];
        return next;
      });
    } catch {
      setPendingPrecisionByApp((prev) => {
        if (!(app.appKey in prev)) return prev;
        const next = { ...prev };
        delete next[app.appKey];
        return next;
      });
      setActionError(`更新「${app.name}」的定位精度失败，请重试`);
    }
  }

  async function togglePasskey() {
    if (passkeyBusy || passkeyStatus === null) return;
    setPasskeyBusy(true);
    setActionError(null);
    try {
      if (passkeyStatus) {
        await clearLocalVaultPasskey();
        setPasskeyStatus(false);
        toast.success("已移除本机通行密钥");
      } else {
        await registerLocalVaultPasskey();
        setPasskeyStatus(true);
        toast.success("已启用本机通行密钥");
      }
    } catch {
      setActionError("本机通行密钥操作失败，请重试");
    } finally {
      setPasskeyBusy(false);
    }
  }

  async function runConfirmDialog() {
    if (!confirmDialog || confirmBusy) return;
    const target = apps.find((app) => app.appKey === confirmDialog.appKey);
    if (!target) {
      setConfirmDialog(null);
      return;
    }
    setConfirmBusy(true);
    setActionError(null);
    try {
      if (confirmDialog.kind === "resetPermissions") {
        await resetAppPermissions(me.id, target.appKey);
        toast.success(`已重置「${target.name}」的全部权限`);
      } else {
        const cleared = await clearAppVault(me.id, target.appKey);
        const stats = await getVaultStats(me.id, target.appKey).catch(() => null);
        setVaultStatsByAppKey((prev) => ({
          ...prev,
          [target.appKey]: stats ?? {
            keyCount: 0,
            totalPlaintextBytes: 0,
            maxKeys: 1000,
            maxTotalBytes: 67108864,
            maxEntryBytes: 4194304,
            protectedUnlocked: false,
            vaultEpoch: cleared.vaultEpoch,
          },
        }));
        toast.success(`已清空「${target.name}」的本地加密储存仓`);
      }
      setConfirmDialog(null);
      setRevision((value) => value + 1);
    } catch {
      setActionError(
        confirmDialog.kind === "resetPermissions"
          ? "重置权限失败，请重试"
          : "清空本地加密储存仓失败，请重试",
      );
    } finally {
      setConfirmBusy(false);
    }
  }

  function jumpToApp(appKey: string) {
    setViewMode("app");
    setSearch("");
    setExpandedAppKey(appKey);
    window.setTimeout(() => {
      const target = document.getElementById(`permission-app-${appKey}`);
      const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
      if (target && typeof target.scrollIntoView === "function") {
        target.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
      }
    }, 0);
  }

  const dialogApp = confirmDialog
    ? (apps.find((app) => app.appKey === confirmDialog.appKey) ?? null)
    : null;
  const dialogVaultStats = confirmDialog
    ? (vaultStatsByAppKey[confirmDialog.appKey] ?? null)
    : null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            size="sm"
            variant={viewMode === "app" ? "default" : "outline"}
            aria-pressed={viewMode === "app"}
            onClick={() => setViewMode("app")}
          >
            按小程序
          </Button>
          <Button
            type="button"
            size="sm"
            variant={viewMode === "category" ? "default" : "outline"}
            aria-pressed={viewMode === "category"}
            onClick={() => setViewMode("category")}
          >
            按权限类别
          </Button>
        </div>
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <ShieldCheck width={15} height={15} />
          <span>共 {apps.length} 个本机已知小程序</span>
        </div>
      </div>

      {actionError ? (
        <MessageBar intent="error">
          <MessageBarBody>{actionError}</MessageBarBody>
        </MessageBar>
      ) : null}

      {viewMode === "app" ? (
        <div className="space-y-3">
          <Input
            aria-label="搜索小程序"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="按小程序名称或标识搜索"
          />
          {filteredApps.length === 0 ? (
            <Card className="p-4 text-xs text-muted-foreground">
              {apps.length === 0
                ? "暂无已记录的小程序。请先在本设备打开一个小程序或导入本地调试包。"
                : "没有匹配搜索条件的小程序。"}
            </Card>
          ) : (
            <div className="space-y-2.5">
              {filteredApps.map((app) => (
                <AppCard
                  key={app.appKey}
                  app={app}
                  expanded={expandedAppKey === app.appKey}
                  statuses={statusByAppKey[app.appKey] ?? {}}
                  audit={auditByAppKey[app.appKey] ?? []}
                  auditLoading={auditLoadingKey === app.appKey}
                  vaultStats={vaultStatsByAppKey[app.appKey] ?? null}
                  busyKey={busyKey}
                  pendingPrecision={pendingPrecisionByApp[app.appKey] ?? null}
                  expandedDetail={expandedDetail}
                  onToggleExpand={() => {
                    setExpandedAppKey((current) => (current === app.appKey ? null : app.appKey));
                    setExpandedDetail(null);
                  }}
                  onToggleDetail={(key) => {
                    setExpandedDetail((current) => (current === key ? null : key));
                  }}
                  onChangeState={(target, permission, state) => {
                    void changePermissionState(target, permission, state);
                  }}
                  onLocationPrecision={(target, precision) => {
                    void changeLocationPrecision(target, precision);
                  }}
                  onAskReset={(target) => {
                    setConfirmDialog({
                      kind: "resetPermissions",
                      appKey: target.appKey,
                      appName: target.name,
                    });
                  }}
                  onAskClearVault={(target) => {
                    setConfirmDialog({
                      kind: "clearVault",
                      appKey: target.appKey,
                      appName: target.name,
                    });
                    void getVaultStats(me.id, target.appKey)
                      .then((stats) => {
                        setVaultStatsByAppKey((prev) => ({
                          ...prev,
                          [target.appKey]: stats,
                        }));
                      })
                      .catch(() => {});
                  }}
                  webAuthnAvailable={webAuthnAvailable}
                  passkeyStatus={passkeyStatus}
                  passkeyBusy={passkeyBusy}
                  onTogglePasskey={() => {
                    void togglePasskey();
                  }}
                />
              ))}
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-3">
          <Card className="p-4 text-xs text-muted-foreground">
            按权限类别查看全部 L3 运行时权限与 L1 普通基础能力，并快速跳转到对应小程序。
          </Card>
          <div className="space-y-2.5">
            {PERMISSION_CATEGORIES.map((category) => {
              const declaringApps = apps.filter((app) =>
                category.permissions.some((permission) =>
                  isPermissionDeclared(app.permissions, permission),
                ),
              );
              return (
                <Card key={category.id} className="space-y-3 p-4">
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <h4 className="text-sm font-semibold">{category.label}</h4>
                      <Badge variant={category.kind === "L3" ? "accent" : "secondary"}>
                        {category.kind}
                      </Badge>
                      <Badge variant="outline">{declaringApps.length} 个小程序</Badge>
                    </div>
                    <p className="text-xs text-muted-foreground">{category.description}</p>
                  </div>
                  {declaringApps.length === 0 ? (
                    <p className="text-xs text-muted-foreground">暂无小程序声明此权限类别。</p>
                  ) : (
                    <ul className="space-y-2">
                      {declaringApps.map((app) => {
                        const appStatuses = statusByAppKey[app.appKey] ?? {};
                        const primaryPermission =
                          category.kind === "L3" ? category.permissions[0] : undefined;
                        const primaryStatus = primaryPermission
                          ? appStatuses[primaryPermission]
                          : undefined;
                        return (
                          <li
                            key={app.appKey}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border px-3 py-2 text-xs"
                          >
                            <div className="flex min-w-0 flex-wrap items-center gap-2">
                              <span className="truncate font-medium">{app.name}</span>
                              <span className="truncate font-mono text-muted-foreground">
                                {app.slug}
                              </span>
                              {app.sandbox ? <Badge variant="outline">开发沙盒</Badge> : null}
                              {category.kind === "L3" ? (
                                <StatusBadge status={primaryStatus} />
                              ) : (
                                <div className="flex flex-wrap items-center gap-1">
                                  {category.permissions
                                    .filter((permission) =>
                                      isPermissionDeclared(app.permissions, permission),
                                    )
                                    .map((permission) => {
                                      const status = appStatuses[permission];
                                      const enabled = isL1Enabled(status);
                                      return (
                                        <Badge key={permission} variant="outline">
                                          {permissionLabel(permission)}：
                                          {status?.state === "disabled"
                                            ? "已停用"
                                            : enabled
                                              ? "已启用"
                                              : "不可用"}
                                        </Badge>
                                      );
                                    })}
                                </div>
                              )}
                            </div>
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              onClick={() => jumpToApp(app.appKey)}
                            >
                              查看小程序
                            </Button>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </Card>
              );
            })}
          </div>
        </div>
      )}

      {confirmDialog && dialogApp ? (
        <Dialog
          open
          modalType="alert"
          onOpenChange={(_, data) => {
            if (!data.open && !confirmBusy) setConfirmDialog(null);
          }}
        >
          <DialogSurface>
            <DialogBody>
              <DialogTitle>
                {confirmDialog.kind === "resetPermissions"
                  ? "一键重置全部权限？"
                  : "清空本地加密储存仓？"}
              </DialogTitle>
              <DialogContent>
                <div className="space-y-2 text-sm">
                  <p>
                    目标小程序：<span className="font-medium">{dialogApp.name}</span>
                    <span className="ml-1 font-mono text-xs text-muted-foreground">
                      {dialogApp.appKey}
                    </span>
                  </p>
                  {confirmDialog.kind === "resetPermissions" ? (
                    <p className="text-xs text-muted-foreground">
                      将把该小程序的全部 L3 运行时权限重置为「每次询问」，恢复全部 L1
                      普通基础能力为启用，并清除拒绝计数与仅本次授权。
                    </p>
                  ) : (
                    <>
                      <p className="text-xs text-muted-foreground">
                        将立即销毁该小程序的加密数据密钥（DEK）并擦除全部加密条目，操作无法恢复。
                      </p>
                      <p className="text-xs text-muted-foreground">
                        键数量：{dialogVaultStats?.keyCount ?? 0} · 明文总量：
                        {dialogVaultStats?.totalPlaintextBytes ?? 0} 字节 · 储存仓代次：
                        {dialogVaultStats?.vaultEpoch ?? 1}
                      </p>
                    </>
                  )}
                </div>
              </DialogContent>
              <DialogActions>
                <Button
                  type="button"
                  variant="outline"
                  disabled={confirmBusy}
                  onClick={() => setConfirmDialog(null)}
                >
                  取消
                </Button>
                <Button
                  type="button"
                  variant={confirmDialog.kind === "clearVault" ? "destructive" : "default"}
                  disabled={confirmBusy}
                  onClick={() => void runConfirmDialog()}
                >
                  {confirmBusy
                    ? "正在处理..."
                    : confirmDialog.kind === "resetPermissions"
                      ? "确认重置"
                      : "确认清空"}
                </Button>
              </DialogActions>
            </DialogBody>
          </DialogSurface>
        </Dialog>
      ) : null}
    </div>
  );
}

export default PermissionsSettingsView;
