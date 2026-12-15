import type {
  CommandArgSpec,
  CommandDeclaration,
  CommandsPolicyDiff,
  EgressReceivesType,
  EgressSendsCategory,
  LocationPermissionLevel,
  NetEndpointDeclaration,
  NetPermissions,
  NetPolicyDiff,
  PermissionId,
} from "@daydream/contracts";
import { diffCommandsPolicies, diffNetPolicies } from "@daydream/contracts";
import {
  Badge,
  Button,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogTitle,
} from "@daydream/ui";
import { Radio, RadioGroup } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import { permissionLabel } from "./PermissionLedger.js";

export type ConsentDecision = "granted" | "granted_once" | "denied" | "revoked";

export type ConsentMode = "net" | "commands" | "permission" | PermissionId;

export type ConsentDecisionResult =
  | ConsentDecision
  | { decision: ConsentDecision; precision?: LocationPermissionLevel | null };

export type ConsentProvenance =
  | { kind: "source"; commitSha?: string }
  | { kind: "subscription"; sourceId: string }
  | { kind: "sandbox" };

export interface ConsentNetView {
  endpoints: readonly NetEndpointDeclaration[];
  rationale?: string | null;
  previous?: NetPermissions | null;
  diff?: NetPolicyDiff | null;
}

export interface ConsentCommandsView {
  commands: readonly CommandDeclaration[];
  moduleDigestsByPath: Record<string, string>;
  previous?: {
    commands: readonly CommandDeclaration[];
    moduleDigestsByPath?: Record<string, string>;
  } | null;
  diff?: CommandsPolicyDiff | null;
}

export interface ConsentDialogProps {
  open?: boolean;
  mode: ConsentMode;
  appName: string;
  appVersion?: string;
  sandbox?: boolean;
  provenance?: ConsentProvenance;
  permission?: PermissionId;
  rationale?: string | null;
  locationLevel?: LocationPermissionLevel;
  net?: ConsentNetView;
  commands?: ConsentCommandsView;
  onDecision: (decision: ConsentDecision, precision?: LocationPermissionLevel) => void;
  onOpenChange?: (open: boolean) => void;
}

const DIALOG_PERMISSION_TITLES: Partial<Record<PermissionId, string>> = {
  "media.microphone": "麦克风",
  "media.camera": "摄像头",
  location: "位置信息（定位）",
  "storage.vault": "本地加密储存仓",
  "audio.background": "后台音频（后台播放）",
  notifications: "通知提醒（通知）",
  "clipboard.read": "剪贴板读取（读取剪贴板）",
  "net.egress": "受控联网（网络访问）",
  "compute.commands": "WASI 计算命令（计算命令）",
};

function dialogPermissionTitle(permission: PermissionId | undefined): string {
  if (!permission) return "应用能力";
  return DIALOG_PERMISSION_TITLES[permission] ?? permissionLabel(permission);
}

const SEND_LABELS: Record<EgressSendsCategory, string> = {
  none: "不发送",
  user_input: "用户输入",
  user_profile: "用户资料",
  member_list: "成员名录",
  app_data: "应用数据",
  files: "文件",
};

const RECEIVE_LABELS: Record<EgressReceivesType, string> = {
  json: "JSON",
  text: "文本",
  image: "图片",
  binary: "二进制",
};

export function provenanceLabel(provenance: ConsentProvenance): string {
  switch (provenance.kind) {
    case "sandbox":
      return "开发沙盒";
    case "source":
      return provenance.commitSha
        ? `本实例源码构建 · 提交 ${provenance.commitSha.slice(0, 8)}`
        : "本实例源码构建";
    case "subscription":
      return `外部订阅源导入 · ${provenance.sourceId}`;
  }
}

function argTypeLabel(arg: CommandArgSpec): string {
  switch (arg.type) {
    case "string":
      return `字符串（最多 ${arg.maxLength} 字符）`;
    case "integer":
      return `整数（${arg.min} 至 ${arg.max}）`;
    case "number":
      return `数值（${arg.min} 至 ${arg.max}）`;
    case "boolean":
      return "布尔值";
    case "enum":
      return `枚举（${arg.values.join("、")}）`;
    case "file":
      return `文件（最多 ${arg.maxBytes} 字节）`;
  }
}

function DiffBadge({ kind }: { kind: "added" | "modified" | "removed" }) {
  const label = kind === "added" ? "新增" : kind === "modified" ? "修改" : "移除";
  return <Badge variant={kind === "removed" ? "outline" : "accent"}>{label}</Badge>;
}

function hasNetDiff(diff: NetPolicyDiff | null): diff is NetPolicyDiff {
  return !!diff && (diff.added.length > 0 || diff.modified.length > 0 || diff.removed.length > 0);
}

function hasCommandsDiff(diff: CommandsPolicyDiff | null): diff is CommandsPolicyDiff {
  return (
    !!diff &&
    (diff.added.length > 0 ||
      diff.modified.length > 0 ||
      diff.removed.length > 0 ||
      diff.modulesChanged.length > 0)
  );
}

export function ConsentDialog({
  open = true,
  mode,
  appName,
  appVersion,
  sandbox,
  provenance,
  permission,
  rationale,
  locationLevel,
  net,
  commands,
  onDecision,
  onOpenChange,
}: ConsentDialogProps) {
  const [precision, setPrecision] = useState<LocationPermissionLevel>(
    locationLevel === "precise" ? "precise" : "coarse",
  );
  useEffect(() => {
    setPrecision(locationLevel === "precise" ? "precise" : "coarse");
  }, [locationLevel]);
  const effectiveProvenance: ConsentProvenance = provenance ?? { kind: "sandbox" };
  const resolvedMode: "net" | "commands" | "permission" =
    mode === "net" || mode === "net.egress"
      ? "net"
      : mode === "commands" || mode === "compute.commands"
        ? "commands"
        : "permission";
  const effectivePermission: PermissionId | undefined =
    permission ?? (mode === "permission" ? undefined : (mode as PermissionId));
  const manifestLocationLevel: LocationPermissionLevel =
    locationLevel === "precise" ? "precise" : "coarse";
  const effectivePrecision: LocationPermissionLevel =
    manifestLocationLevel === "precise" ? precision : "coarse";
  const endpoints = net?.endpoints ?? [];
  const netDiff =
    net?.diff ??
    (net?.previous ? diffNetPolicies(net.previous, { endpoints: [...endpoints] }) : null);
  const currentCommands = commands?.commands ?? [];
  const currentDigests = commands?.moduleDigestsByPath ?? {};
  const commandsDiff =
    commands?.diff ??
    (commands?.previous
      ? diffCommandsPolicies(
          commands.previous,
          { commands: [...currentCommands], moduleDigestsByPath: currentDigests },
          commands.previous.moduleDigestsByPath,
          currentDigests,
        )
      : null);
  const previousCommands = commands?.previous?.commands ?? [];
  const previousEndpoints = net?.previous?.endpoints ?? [];
  const endpointDiffMap = new Map<string, "added" | "modified">();
  if (netDiff) {
    for (const id of netDiff.added) endpointDiffMap.set(id, "added");
    for (const id of netDiff.modified) endpointDiffMap.set(id, "modified");
  }
  const commandDiffMap = new Map<string, "added" | "modified">();
  if (commandsDiff) {
    for (const id of commandsDiff.added) commandDiffMap.set(id, "added");
    for (const id of commandsDiff.modified) commandDiffMap.set(id, "modified");
  }
  const removedEndpointIds = netDiff?.removed ?? [];
  const removedCommandIds = commandsDiff?.removed ?? [];
  const changedModules = new Set(commandsDiff?.modulesChanged ?? []);
  const removedEndpoints = previousEndpoints.filter((endpoint) =>
    removedEndpointIds.includes(endpoint.id),
  );
  const removedCommands = previousCommands.filter((command) =>
    removedCommandIds.includes(command.id),
  );
  const heading =
    resolvedMode === "net"
      ? "网络出口授权"
      : resolvedMode === "commands"
        ? "计算命令授权"
        : `权限请求：${dialogPermissionTitle(effectivePermission)}`;
  const displayedRationale =
    typeof rationale === "string" && rationale.length > 0
      ? rationale
      : resolvedMode === "net" && typeof net?.rationale === "string" && net.rationale.length > 0
        ? net.rationale
        : null;

  const decide = (decision: ConsentDecision) => {
    if (
      resolvedMode === "permission" &&
      effectivePermission === "location" &&
      (decision === "granted" || decision === "granted_once")
    ) {
      onDecision(decision, effectivePrecision);
      return;
    }
    onDecision(decision);
  };

  return (
    <Dialog
      open={open}
      modalType="alert"
      onOpenChange={(_event, data) => {
        if (!data.open) {
          onOpenChange?.(false);
          onDecision("revoked");
        }
      }}
    >
      <DialogContent>
        <DialogTitle>
          <span className="flex flex-wrap items-center gap-2">
            <span>{appName}</span>
            {appVersion ? (
              <span className="font-mono text-xs text-muted-foreground">v{appVersion}</span>
            ) : null}
            {sandbox && effectiveProvenance.kind !== "sandbox" ? (
              <Badge variant="outline">开发沙盒</Badge>
            ) : null}
          </span>
        </DialogTitle>
        <DialogDescription>
          <div className="max-h-96 space-y-3 overflow-y-auto pr-1 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium">{heading}</span>
              <Badge variant="outline">{provenanceLabel(effectiveProvenance)}</Badge>
            </div>
            <p className="text-xs text-muted-foreground">
              小程序将在你明确允许后访问下列声明的能力；你可以随时在应用权限面板中撤销授权。
            </p>
            {displayedRationale && resolvedMode !== "permission" ? (
              <p className="rounded-md bg-secondary p-2 text-xs text-muted-foreground">
                <span className="font-medium">开发者说明：</span>
                <span>{displayedRationale}</span>
              </p>
            ) : null}
            {resolvedMode === "permission" ? (
              <div className="space-y-3">
                <div className="space-y-1 rounded-md border border-border p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium">
                      {dialogPermissionTitle(effectivePermission)}
                    </span>
                    {effectivePermission &&
                    dialogPermissionTitle(effectivePermission) !==
                      permissionLabel(effectivePermission) ? (
                      <span className="text-xs text-muted-foreground">
                        {permissionLabel(effectivePermission)}
                      </span>
                    ) : null}
                  </div>
                  <p className="text-xs text-muted-foreground">
                    <span className="font-medium">开发者说明：</span>
                    <span>
                      {rationale && rationale.length > 0
                        ? rationale
                        : "小程序请求使用此能力，请确认是否允许。"}
                    </span>
                  </p>
                  {effectivePermission === "location" ? (
                    manifestLocationLevel === "precise" ? (
                      <div className="space-y-2 pt-2">
                        <div className="text-xs font-medium">定位精度</div>
                        <RadioGroup
                          aria-label="定位精度"
                          layout="horizontal"
                          value={effectivePrecision}
                          onChange={(_, data) => {
                            if (data.value === "precise") {
                              setPrecision("precise");
                            } else if (data.value === "coarse") {
                              setPrecision("coarse");
                            }
                          }}
                        >
                          <Radio value="precise" label="精确位置" />
                          <Radio value="coarse" label="大致位置" />
                        </RadioGroup>
                        <p className="text-xs text-muted-foreground">
                          可在此直接降级为大致位置；精确位置会返回设备原始定位结果。
                        </p>
                      </div>
                    ) : (
                      <p className="pt-2 text-xs text-muted-foreground">
                        该小程序仅声明大致位置，无法选择精确位置。
                      </p>
                    )
                  ) : null}
                </div>
              </div>
            ) : resolvedMode === "net" ? (
              <div className="space-y-3">
                <p
                  role="note"
                  className="rounded-md border border-border bg-secondary p-2 text-xs text-muted-foreground"
                >
                  {
                    "Web 端无法在建连前校验域名解析后的 IP，存在 DNS 重绑定探测局域网风险，依赖浏览器 Private Network Access 缓解"
                  }
                </p>
                {netDiff && hasNetDiff(netDiff) ? (
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span>策略变更：</span>
                    {netDiff.added.length > 0 ? (
                      <span className="inline-flex items-center gap-1">
                        <DiffBadge kind="added" />
                        <span>{netDiff.added.join("、")}</span>
                      </span>
                    ) : null}
                    {netDiff.modified.length > 0 ? (
                      <span className="inline-flex items-center gap-1">
                        <DiffBadge kind="modified" />
                        <span>{netDiff.modified.join("、")}</span>
                      </span>
                    ) : null}
                    {netDiff.removed.length > 0 ? (
                      <span className="inline-flex items-center gap-1">
                        <DiffBadge kind="removed" />
                        <span>{netDiff.removed.join("、")}</span>
                      </span>
                    ) : null}
                  </div>
                ) : null}
                <ul className="space-y-2">
                  {endpoints.map((endpoint) => {
                    const diffKind = endpointDiffMap.get(endpoint.id);
                    return (
                      <li
                        key={endpoint.id}
                        className="space-y-1 rounded-md border border-border p-3"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs">{endpoint.id}</span>
                          {diffKind ? <DiffBadge kind={diffKind} /> : null}
                        </div>
                        <div className="break-all text-sm font-medium">{endpoint.origin}</div>
                        <div className="break-all font-mono text-xs text-muted-foreground">
                          {endpoint.paths.join(" ")}
                        </div>
                        <div className="text-xs">方法：{endpoint.methods.join(", ")}</div>
                        <p className="text-xs text-muted-foreground">{endpoint.purpose}</p>
                        <div className="flex flex-wrap gap-2 text-xs">
                          <Badge variant="outline">
                            发送：
                            {endpoint.sends.map((value) => SEND_LABELS[value]).join("、")}
                          </Badge>
                          <Badge variant="outline">
                            接收：
                            {endpoint.receives.map((value) => RECEIVE_LABELS[value]).join("、")}
                          </Badge>
                        </div>
                      </li>
                    );
                  })}
                  {removedEndpoints.map((endpoint) => (
                    <li
                      key={`removed-${endpoint.id}`}
                      className="space-y-1 rounded-md border border-border p-3"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs">{endpoint.id}</span>
                        <DiffBadge kind="removed" />
                      </div>
                      <div className="break-all text-xs text-muted-foreground">
                        {endpoint.origin} · {endpoint.paths.join(" ")}
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            ) : (
              <div className="space-y-3">
                {commandsDiff && hasCommandsDiff(commandsDiff) ? (
                  <div className="space-y-1 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <span>策略变更：</span>
                      {commandsDiff.added.length > 0 ? (
                        <span className="inline-flex items-center gap-1">
                          <DiffBadge kind="added" />
                          <span>{commandsDiff.added.join("、")}</span>
                        </span>
                      ) : null}
                      {commandsDiff.modified.length > 0 ? (
                        <span className="inline-flex items-center gap-1">
                          <DiffBadge kind="modified" />
                          <span>{commandsDiff.modified.join("、")}</span>
                        </span>
                      ) : null}
                      {commandsDiff.removed.length > 0 ? (
                        <span className="inline-flex items-center gap-1">
                          <DiffBadge kind="removed" />
                          <span>{commandsDiff.removed.join("、")}</span>
                        </span>
                      ) : null}
                    </div>
                    {commandsDiff.modulesChanged.length > 0 ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <span>模块摘要变更：</span>
                        <DiffBadge kind="modified" />
                        <span className="break-all font-mono">
                          {commandsDiff.modulesChanged.join("、")}
                        </span>
                      </div>
                    ) : null}
                  </div>
                ) : null}
                <ul className="space-y-2">
                  {currentCommands.map((command) => {
                    const diffKind = commandDiffMap.get(command.id);
                    const digest = currentDigests[command.module];
                    const prefix = digest ? digest.slice(0, 8) : "未提供";
                    return (
                      <li
                        key={command.id}
                        className="space-y-1 rounded-md border border-border p-3"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs">{command.id}</span>
                          {diffKind ? <DiffBadge kind={diffKind} /> : null}
                          {changedModules.has(command.module) ? (
                            <DiffBadge kind="modified" />
                          ) : null}
                        </div>
                        <p className="text-xs text-muted-foreground">{command.purpose}</p>
                        <div className="break-all font-mono text-xs">
                          {command.module} · 模块 SHA-256：{prefix}
                        </div>
                        <div className="text-xs">
                          入口：{command.entrypoint} · 超时：{command.limits.timeoutMs} ms · 内存：
                          {command.limits.memoryPages} 页
                        </div>
                        <div className="space-y-1 text-xs">
                          {command.args.length === 0 ? (
                            <span className="text-muted-foreground">无参数</span>
                          ) : (
                            command.args.map((arg) => (
                              <div key={arg.name} className="flex flex-wrap items-center gap-1.5">
                                <code>{arg.name}</code>
                                <span className="text-muted-foreground">{argTypeLabel(arg)}</span>
                                {arg.type === "file" ? (
                                  <Badge variant="outline">
                                    {arg.access === "read" ? "读取文件" : "写入文件"}
                                  </Badge>
                                ) : null}
                                {arg.required ? <Badge variant="outline">必填</Badge> : null}
                              </div>
                            ))
                          )}
                        </div>
                      </li>
                    );
                  })}
                  {removedCommands.map((command) => (
                    <li
                      key={`removed-${command.id}`}
                      className="space-y-1 rounded-md border border-border p-3"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs">{command.id}</span>
                        <DiffBadge kind="removed" />
                      </div>
                      <div className="break-all text-xs text-muted-foreground">
                        {command.module} · {command.purpose}
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </DialogDescription>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => decide("denied")}>
            拒绝
          </Button>
          <Button type="button" variant="outline" onClick={() => decide("granted_once")}>
            仅本次允许
          </Button>
          <Button type="button" onClick={() => decide("granted")}>
            长期允许
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
