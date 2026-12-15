import type { CurrentUserDto, InviteGrantSummary } from "@daydream/contracts";
import {
  type SafeConnectionSnapshot,
  apiFetch,
  apiFetchRawJson,
  nativeHost,
  resolveApiUrl,
  useCurrentUser,
  useHostShellFileUpload,
  useMembers,
} from "@daydream/sdk/host";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  DaydreamBrandIcon,
  Input,
  toast,
} from "@daydream/ui";
import {
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Divider,
  Field,
  MessageBar,
  MessageBarBody,
  MessageBarTitle,
  Radio,
  RadioGroup,
  Spinner,
  Tab,
  TabList,
} from "@fluentui/react-components";
import {
  BookRegular as BookIcon,
  BoxRegular as BoxIcon,
  ColorRegular as ColorIcon,
  GlobeRegular as GlobeIcon,
  SignOutRegular as LogOut,
  PersonRegular as PersonIcon,
  ShieldCheckmarkRegular as ShieldCheck,
  ArrowUploadRegular as Upload,
  PeopleRegular as Users,
} from "@fluentui/react-icons";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import * as React from "react";
import { type ChangeEvent, type FormEvent, Suspense, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import { Connection, DeveloperToolsPanel } from "./Connection.js";
import { MemberAvatar } from "./MemberAvatar.js";
import { resetCatalogTrustAnchor } from "./catalog.js";
import { LocalPanel } from "./registry.js";
import { useShellStore } from "./store.js";

const FALLBACK_APP_VERSION = "1.2.0";

const ChatSettings = React.lazy(() => import("../chat/ChatView.js"));
const PermissionsSettingsView = React.lazy(() => import("./PermissionsSettingsView.js"));

const SETTINGS_SECTIONS = [
  { id: "settings-profile", label: "个人资料", icon: PersonIcon },
  { id: "settings-connection", label: "连接与实例", icon: GlobeIcon },
  { id: "settings-appearance", label: "外观", icon: ColorIcon },
  { id: "settings-chat", label: "聊天备份", icon: ShieldCheck },
  { id: "settings-admin", label: "管理员面板", icon: Users },
  { id: "settings-members", label: "成员管理", icon: Users },
  { id: "settings-permissions", label: "应用权限", icon: ShieldCheck },
  { id: "settings-developer", label: "开发者工具", icon: BoxIcon },
  { id: "settings-about", label: "关于", icon: BookIcon },
] as const;

type SourceMeta = {
  license?: string;
  version?: string;
  rootTreeOid?: string;
  sha256?: string;
  url?: string;
};

function readSourceMeta(value: unknown): SourceMeta | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const record = value as Record<string, unknown>;
  const text = (key: string) =>
    typeof record[key] === "string" ? (record[key] as string) : undefined;
  return {
    license: text("license"),
    version: text("version"),
    rootTreeOid: text("rootTreeOid"),
    sha256: text("sha256"),
    url: text("url"),
  };
}

function profileErrorMessage(error: unknown, fallback: string) {
  const code = (error as { code?: unknown } | null)?.code;
  if (typeof code === "string" && /^[A-Z][A-Z0-9_]+$/.test(code)) return fallback;
  const message = error instanceof Error ? error.message.trim() : "";
  if (!message) return fallback;
  return `${fallback}：${message}`;
}

function catalogErrorMessage(error: unknown): string {
  const code = (error as { code?: unknown } | null)?.code;
  if (code === "CATALOG_TRUST_UNAVAILABLE") return "当前实例尚未配置目录信任锚点";
  if (code === "CONNECTION_CHANGED") return "连接已变更，请重试";
  if (code === "FORBIDDEN") return "操作被拒绝，请检查实例配置与目录公钥";
  return "重新核对目录信任锚点失败，请检查网络与实例配置后重试";
}

function SectionHeading({ title, description }: { title: string; description: string }) {
  return (
    <div className="space-y-1">
      <h2 className="text-base font-semibold tracking-[-0.012em]">{title}</h2>
      <p className="text-xs text-muted-foreground">{description}</p>
    </div>
  );
}

function CatalogTrustCard({
  snapshot,
  loading,
  failed,
  onRetry,
}: {
  snapshot?: SafeConnectionSnapshot;
  loading: boolean;
  failed: boolean;
  onRetry: () => void;
}) {
  const host = nativeHost();
  const queryClient = useQueryClient();
  const [resetOpen, setResetOpen] = useState(false);
  const [resetBusy, setResetBusy] = useState(false);
  const [trustError, setTrustError] = useState<string | null>(null);

  if (!host) return null;

  const pins = snapshot?.profile.catalogRootPublicKeys ?? [];
  const instanceId = snapshot?.instanceId ?? "";
  const displayName = snapshot?.profile.displayName ?? "";

  async function handleResetTrust() {
    if (!host || !snapshot || resetBusy) return;
    if (!instanceId) {
      setTrustError("当前尚未配置实例，无法重置目录信任锚点。");
      return;
    }
    const generation = snapshot.connectionGeneration;
    const nextPins = snapshot.profile.catalogRootPublicKeys ?? [];
    setResetBusy(true);
    setTrustError(null);
    try {
      await resetCatalogTrustAnchor(instanceId);
      await host.updateCatalogTrustPins(generation, instanceId, nextPins);
      setResetOpen(false);
      toast.success("目录信任锚点已重新核对并重置");
      void queryClient.invalidateQueries({ queryKey: ["settings", "native-connection-snapshot"] });
    } catch (error) {
      setTrustError(catalogErrorMessage(error));
    } finally {
      setResetBusy(false);
    }
  }

  return (
    <Card className="p-4">
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle>大堂目录信任公钥</CardTitle>
          <Badge variant="secondary">原生安全锚点</Badge>
        </div>
        <CardDescription>
          用于校验大堂目录签名；仅在确认实例来源可信时重新核对并重置。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {loading && !snapshot ? (
          <div className="flex items-center gap-2 text-xs text-muted-foreground">
            <Spinner size="tiny" />
            <span>正在读取目录信任状态…</span>
          </div>
        ) : failed && !snapshot ? (
          <MessageBar intent="error">
            <MessageBarBody>
              <MessageBarTitle>无法读取当前实例快照</MessageBarTitle>
              <Button type="button" variant="outline" size="sm" onClick={onRetry}>
                重新读取
              </Button>
            </MessageBarBody>
          </MessageBar>
        ) : (
          <>
            <div className="space-y-2 text-xs">
              <div className="font-medium">当前实例：{instanceId || "尚未配置"}</div>
              {pins.length === 0 ? (
                <p className="text-muted-foreground">尚未配置</p>
              ) : (
                <ul className="space-y-2">
                  {pins.map((pin) => (
                    <li
                      key={`${pin.kid}-${pin.sha256Fingerprint}`}
                      className="space-y-0.5 rounded-md bg-secondary p-2.5"
                    >
                      <div className="font-medium">密钥 ID：{pin.kid}</div>
                      <div className="break-all font-mono text-muted-foreground">
                        SHA-256 指纹：{pin.sha256Fingerprint}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            {trustError && !resetOpen && (
              <MessageBar intent="error">
                <MessageBarBody>{trustError}</MessageBarBody>
              </MessageBar>
            )}
            <Button
              type="button"
              variant="outline"
              disabled={!instanceId || resetBusy}
              onClick={() => {
                setTrustError(null);
                setResetOpen(true);
              }}
            >
              重新核对并重置目录信任锚点
            </Button>
            {resetOpen && (
              <Dialog
                open
                modalType="alert"
                onOpenChange={(_, data) => {
                  if (!data.open && !resetBusy) setResetOpen(false);
                }}
              >
                <DialogSurface>
                  <DialogBody>
                    <DialogTitle>重新核对并重置目录信任锚点？</DialogTitle>
                    <DialogContent>
                      <div className="space-y-2 text-sm">
                        <p>
                          将清除本机缓存的目录信任状态，并重新写入当前实例已展示的目录根公钥信任锚点。
                        </p>
                        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
                          <dt>目标实例</dt>
                          <dd className="break-all">
                            {displayName
                              ? `${displayName}（${instanceId}）`
                              : instanceId || "尚未配置"}
                          </dd>
                          <dt>当前指纹</dt>
                          <dd className="break-all font-mono">
                            {pins[0]?.sha256Fingerprint ?? "尚未配置"}
                          </dd>
                        </dl>
                        <p>仅当您确认该实例来源可信时继续；重置后将刷新当前连接代次。</p>
                        {trustError && (
                          <MessageBar intent="error">
                            <MessageBarBody>{trustError}</MessageBarBody>
                          </MessageBar>
                        )}
                      </div>
                    </DialogContent>
                    <DialogActions>
                      <Button
                        type="button"
                        variant="outline"
                        disabled={resetBusy}
                        onClick={() => setResetOpen(false)}
                      >
                        取消
                      </Button>
                      <Button
                        type="button"
                        disabled={resetBusy}
                        onClick={() => void handleResetTrust()}
                      >
                        {resetBusy ? "正在核对..." : "确认重置"}
                      </Button>
                    </DialogActions>
                  </DialogBody>
                </DialogSurface>
              </Dialog>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}

export function AccountView({
  onUserUpdated,
  onLoggedOut,
}: {
  onUserUpdated: (user: CurrentUserDto) => void;
  onLoggedOut: () => void;
}) {
  const me = useCurrentUser();
  const { members } = useMembers();
  const { upload, isUploading } = useHostShellFileUpload();
  const queryClient = useQueryClient();
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const host = nativeHost();
  const theme = useShellStore((state) => state.theme);
  const setTheme = useShellStore((state) => state.setTheme);
  const [searchParams] = useSearchParams();
  const tabParam = searchParams.get("tab");
  useEffect(() => {
    if (tabParam === "backup") setActiveSection("settings-chat");
    if (tabParam === "permissions") setActiveSection("settings-permissions");
  }, [tabParam]);

  const [activeSection, setActiveSection] = useState<string>(SETTINGS_SECTIONS[0].id);
  const [displayName, setDisplayName] = useState(me.displayName);
  const [profileError, setProfileError] = useState<string | null>(null);
  const [targetHint, setTarget] = useState("");
  const [hours, setHours] = useState("72");
  const [activation, setActivation] = useState(false);
  const [activationNotice, setActivationNotice] = useState("");
  const registration = useQuery({
    queryKey: ["invites", "policy", me.id],
    enabled: me.role === "admin",
    queryFn: () => apiFetch<{ policy: string; canActivate: boolean }>("/api/v1/invites/policy"),
  });
  const [purpose, setPurpose] = useState("");
  const [issued, setIssued] = useState("");
  const [inviteError, setInviteError] = useState<string | null>(null);
  const [inviteBusy, setInviteBusy] = useState(false);
  const [revokeBusyId, setRevokeBusyId] = useState<string | null>(null);
  const [inviteCopyStatus, setInviteCopyStatus] = useState<"copied" | "failed" | null>(null);
  const [loggingOut, setLoggingOut] = useState(false);

  const invites = useQuery({
    queryKey: ["invites", me.id],
    enabled: me.role === "admin",
    queryFn: () => apiFetch<InviteGrantSummary[]>("/api/v1/invites"),
  });
  const snapshotQuery = useQuery({
    queryKey: ["settings", "native-connection-snapshot", host ? "native" : "web"],
    enabled: Boolean(host),
    retry: false,
    queryFn: async () => {
      if (!host) throw new Error("HOST_UNAVAILABLE");
      return host.getConnectionSnapshot();
    },
  });
  const sourceQuery = useQuery({
    queryKey: ["meta", "source"],
    retry: false,
    queryFn: () => apiFetchRawJson<SourceMeta>("/api/v1/meta/source"),
  });

  const updateProfileMutation = useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      apiFetch<CurrentUserDto>("/api/v1/members/me", {
        method: "PATCH",
        body: JSON.stringify(payload),
      }),
    onSuccess: (updated) => {
      onUserUpdated({
        ...updated,
        avatarUrl: updated.avatarUrl ? resolveApiUrl(updated.avatarUrl) : null,
      });
      void queryClient.invalidateQueries({ queryKey: ["daydream", "members"] });
    },
  });

  useEffect(() => {
    setDisplayName(me.displayName);
  }, [me.displayName]);

  const snapshot = snapshotQuery.data;
  const sourceMeta = readSourceMeta(sourceQuery.data);
  const channel = snapshot?.channel ?? "stable";
  const appVersion = snapshot?.appVersion ?? FALLBACK_APP_VERSION;

  async function handleAvatarSelect(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    setProfileError(null);
    try {
      const uploaded = await upload(file);
      await updateProfileMutation.mutateAsync({ avatarFileId: uploaded.id });
      toast.success("个人头像已更新（已自动压缩为 WebP）");
    } catch (error) {
      setProfileError(profileErrorMessage(error, "头像上传失败，请保留当前头像后重试"));
    } finally {
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  }

  async function handleRestoreAvatar() {
    setProfileError(null);
    try {
      await updateProfileMutation.mutateAsync({ avatarFileId: null });
      toast.success("已恢复首字头像");
    } catch (error) {
      setProfileError(profileErrorMessage(error, "恢复首字头像失败，请重试"));
    }
  }

  async function handleSaveDisplayName(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const next = displayName.trim();
    if (!next) {
      setProfileError("显示昵称不能为空");
      return;
    }
    setProfileError(null);
    try {
      await updateProfileMutation.mutateAsync({ displayName: next });
      setDisplayName(next);
      toast.success("显示昵称已保存");
    } catch (error) {
      setProfileError(profileErrorMessage(error, "显示昵称保存失败，请保留输入后重试"));
    }
  }

  async function issue(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inviteBusy) return;
    setInviteError(null);
    setInviteBusy(true);
    try {
      const result = await apiFetch<{ code: string; activation: string }>("/api/v1/invites", {
        method: "POST",
        body: JSON.stringify({
          targetHint:
            targetHint.includes("@") && !targetHint.startsWith("email:")
              ? `email:${targetHint.trim()}`
              : targetHint,
          purpose,
          expiresInHours: Number(hours),
          activate: activation,
        }),
      });
      setIssued(result.code);
      setActivation(false);
      setActivationNotice(
        result.activation === "requested"
          ? "开户请求已受理，请受邀人查看身份服务邮件。"
          : result.activation === "unconfirmed"
            ? "开户结果未确认。请先核查身份服务中的账号，再交付邀请码。"
            : "",
      );
      setInviteCopyStatus(null);
      void invites.refetch();
    } catch (error) {
      const message = profileErrorMessage(error, "无法签发邀请，请检查注册策略与主体标识");
      setInviteError(message);
      toast.error(message);
    } finally {
      setInviteBusy(false);
    }
  }

  async function revokeInvite(inviteId: string) {
    if (revokeBusyId) return;
    setInviteError(null);
    setRevokeBusyId(inviteId);
    try {
      await apiFetch(`/api/v1/invites/${inviteId}`, { method: "DELETE" });
      void invites.refetch();
    } catch (error) {
      const message = profileErrorMessage(error, "无法撤销邀请，请稍后重试");
      setInviteError(message);
      toast.error(message);
    } finally {
      setRevokeBusyId(null);
    }
  }

  async function copyInvite() {
    if (!issued) return;
    try {
      await navigator.clipboard.writeText(issued);
      setInviteCopyStatus("copied");
      toast.success("邀请码已复制");
    } catch {
      setInviteCopyStatus("failed");
      toast.error("复制失败，请手动选择邀请码复制");
    }
  }

  async function handleLogout() {
    if (loggingOut) return;
    if (host) {
      setLoggingOut(true);
      try {
        const snapshot = await host.getConnectionSnapshot();
        await host.logout(snapshot.connectionGeneration);
      } catch (error) {
        const code = (error as { code?: string } | null)?.code;
        toast.error(
          code === "LOGOUT_UNCONFIRMED"
            ? "本机已退出，服务端注销未确认。请在当前连接重试注销。"
            : code === "SECURE_STORAGE_UNAVAILABLE"
              ? "凭据清理未确认，请检查系统凭据库后重试"
              : "无法确认当前连接的注销状态，请重新检查账户",
        );
      } finally {
        setLoggingOut(false);
      }
      return;
    }
    setLoggingOut(true);
    try {
      await apiFetch<{ loggedOut: boolean }>("/api/v1/auth/logout", { method: "POST" });
    } catch {
      toast.error("本地已退出，服务端注销失败");
    } finally {
      setLoggingOut(false);
      onLoggedOut();
    }
  }

  return (
    <div className="mx-auto flex h-full min-h-0 w-full max-w-6xl flex-col gap-3">
      <div className="shrink-0 space-y-1">
        <h1 className="text-xl font-semibold tracking-[-0.02em]">设置</h1>
        <p className="text-xs text-muted-foreground">
          管理个人资料、连接实例、外观、成员、应用权限与开发者工具
        </p>
      </div>
      <div className="flex min-h-0 flex-1 flex-col gap-3 md:flex-row md:items-stretch md:gap-6">
        <TabList
          vertical
          aria-label="设置分区"
          selectedValue={activeSection}
          onTabSelect={(_, data) => setActiveSection(String(data.value))}
          className="-mx-4 flex shrink-0 !flex-row gap-1 overflow-x-auto border-b border-border bg-background px-4 py-2 md:mx-0 md:w-[200px] md:!flex-col md:overflow-visible md:rounded-lg md:border md:bg-card md:p-2"
        >
          {SETTINGS_SECTIONS.filter(
            (item) => item.id !== "settings-admin" || me.role === "admin",
          ).map((section) => {
            const Icon = section.icon;
            return (
              <Tab
                key={section.id}
                value={section.id}
                id={`tab-${section.id}`}
                aria-controls={`panel-${section.id}`}
                icon={<Icon />}
                className="shrink-0 justify-start text-xs"
              >
                {section.label}
              </Tab>
            );
          })}
        </TabList>

        <div className="min-h-0 min-w-0 flex-1 overflow-y-auto md:pr-1">
          {activeSection === "settings-profile" && (
            <section
              id="panel-settings-profile"
              role="tabpanel"
              aria-labelledby="tab-settings-profile"
              className="space-y-3"
            >
              <SectionHeading title="个人资料" description="管理头像、显示昵称与账号身份信息。" />
              <Card className="p-4">
                <CardContent className="space-y-4 text-sm">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-3.5">
                      <MemberAvatar
                        displayName={me.displayName}
                        avatarUrl={me.avatarUrl ? resolveApiUrl(me.avatarUrl) : null}
                        size="lg"
                      />
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-base font-semibold">{me.displayName}</span>
                          <Badge mono>@{me.username}</Badge>
                          <Badge variant={me.role === "admin" ? "accent" : "secondary"}>
                            {me.role === "admin" ? "平台管理员" : "成员"}
                          </Badge>
                        </div>
                        <p className="text-xs text-muted-foreground">
                          角色：{me.role === "admin" ? "平台管理员 (admin)" : "受邀成员 (member)"}
                        </p>
                      </div>
                    </div>
                    <Badge variant="secondary">
                      <ShieldCheck width={13} height={13} />
                      <span>账号与安全</span>
                    </Badge>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept="image/jpeg,image/png,image/webp,image/gif"
                      className="hidden"
                      aria-label="选择头像文件"
                      onChange={(event) => void handleAvatarSelect(event)}
                    />
                    <Button
                      type="button"
                      variant="secondary"
                      disabled={isUploading || updateProfileMutation.isPending}
                      onClick={() => fileInputRef.current?.click()}
                    >
                      <Upload width={14} height={14} />
                      <span>{isUploading ? "处理并上传中..." : "上传新头像"}</span>
                    </Button>
                    {me.avatarFileId && (
                      <Button
                        type="button"
                        variant="ghost"
                        disabled={updateProfileMutation.isPending}
                        onClick={() => void handleRestoreAvatar()}
                      >
                        恢复首字头像
                      </Button>
                    )}
                  </div>
                  {profileError && (
                    <MessageBar intent="error">
                      <MessageBarBody>{profileError}</MessageBarBody>
                    </MessageBar>
                  )}
                  <form
                    onSubmit={(event) => void handleSaveDisplayName(event)}
                    className="flex flex-wrap items-end gap-2 sm:flex-nowrap"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <label htmlFor="profile-display-name" className="block text-xs font-medium">
                        显示昵称
                      </label>
                      <Input
                        id="profile-display-name"
                        aria-label="显示昵称"
                        value={displayName}
                        onChange={(event) => setDisplayName(event.target.value)}
                        maxLength={48}
                        placeholder="输入成员显示昵称"
                      />
                    </div>
                    <Button
                      type="submit"
                      disabled={
                        !displayName.trim() ||
                        displayName.trim() === me.displayName ||
                        updateProfileMutation.isPending
                      }
                      className="shrink-0"
                    >
                      保存昵称
                    </Button>
                  </form>
                </CardContent>
              </Card>
            </section>
          )}

          {activeSection === "settings-connection" && (
            <section
              id="panel-settings-connection"
              role="tabpanel"
              aria-labelledby="tab-settings-connection"
              className="space-y-3"
            >
              <SectionHeading
                title="连接与实例"
                description="查看实例服务地址、自定义请求头与目录信任锚点。"
              />
              <Connection signedIn mode="settings" />
              {host && (
                <CatalogTrustCard
                  snapshot={snapshot}
                  loading={snapshotQuery.isLoading}
                  failed={snapshotQuery.isError}
                  onRetry={() => void snapshotQuery.refetch()}
                />
              )}
              <Card className="p-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-1">
                    <h3 className="text-sm font-semibold">会话与退出</h3>
                    <p className="text-xs text-muted-foreground">
                      {host
                        ? "退出后会清理本机会话并通知服务端注销。"
                        : "退出后将清除浏览器会话并返回登录页。"}
                    </p>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    disabled={loggingOut}
                    onClick={() => void handleLogout()}
                  >
                    <LogOut width={14} height={14} />
                    <span>{loggingOut ? "正在退出..." : "退出登录"}</span>
                  </Button>
                </div>
              </Card>
            </section>
          )}

          {activeSection === "settings-appearance" && (
            <section
              id="panel-settings-appearance"
              role="tabpanel"
              aria-labelledby="tab-settings-appearance"
              className="space-y-3"
            >
              <SectionHeading
                title="外观"
                description="选择界面主题，切换后立即生效并应用到整个客户端。"
              />
              <Card className="p-4">
                <CardContent className="space-y-3">
                  <RadioGroup
                    aria-label="外观主题"
                    layout="horizontal"
                    value={theme}
                    onChange={(_, data) => {
                      if (
                        data.value === "light" ||
                        data.value === "dark" ||
                        data.value === "highContrast"
                      ) {
                        setTheme(data.value);
                      }
                    }}
                  >
                    <Radio value="light" label="浅色" />
                    <Radio value="dark" label="深色" />
                    <Radio value="highContrast" label="高对比度" />
                  </RadioGroup>
                  <p className="text-xs text-muted-foreground">
                    当前主题：
                    {theme === "light" ? "浅色" : theme === "dark" ? "深色" : "高对比度"}
                  </p>
                </CardContent>
              </Card>
            </section>
          )}

          {(activeSection === "settings-chat" ||
            (activeSection === "settings-admin" && me.role === "admin")) && (
            <section
              role="tabpanel"
              id={`panel-${activeSection}`}
              aria-labelledby={`tab-${activeSection}`}
            >
              <React.Suspense fallback={<p>验证本机身份…</p>}>
                {activeSection === "settings-admin" &&
                  registration.data &&
                  registration.data.policy !== "closed" && (
                    <Card className="p-4">
                      <CardContent className="space-y-4">
                        <div className="space-y-1">
                          <h3 className="text-sm font-semibold">一次性邀请</h3>
                          <p className="text-xs text-muted-foreground">
                            请先在身份服务中创建账号或确认受邀人已有账号。邀请码只在首次加入时填写，登录仍使用身份服务密码。
                          </p>
                        </div>
                        {inviteError && (
                          <MessageBar intent="error">
                            <MessageBarBody>{inviteError}</MessageBarBody>
                          </MessageBar>
                        )}
                        <form onSubmit={(event) => void issue(event)} className="space-y-3">
                          <div className="grid gap-3 sm:grid-cols-2">
                            <Field label="受邀主体" required>
                              <Input
                                aria-label="受邀主体"
                                value={targetHint}
                                onChange={(event) => setTarget(event.target.value)}
                                placeholder="已验证邮箱或身份服务主体标识"
                                required
                              />
                            </Field>
                            <Field label="邀请用途" required>
                              <Input
                                aria-label="邀请用途"
                                value={purpose}
                                onChange={(event) => setPurpose(event.target.value)}
                                placeholder="邀请用途"
                                required
                              />
                            </Field>
                          </div>
                          <Field label="有效小时数（1–168）">
                            <Input
                              type="number"
                              min={1}
                              max={168}
                              required
                              value={hours}
                              onChange={(e) => setHours(e.target.value)}
                            />
                          </Field>
                          {registration.data?.canActivate && (
                            <label className="flex items-center gap-2 text-sm">
                              <input
                                type="checkbox"
                                checked={activation}
                                onChange={(e) => setActivation(e.target.checked)}
                              />
                              为新邮箱创建身份并发送激活邮件
                            </label>
                          )}
                          <p className="text-xs text-muted-foreground">
                            重新签发会撤销同一收件人尚未兑换的旧邀请。
                          </p>
                          {activationNotice && (
                            <output className="block text-sm">{activationNotice}</output>
                          )}
                          <Button
                            type="submit"
                            disabled={inviteBusy || !targetHint.trim() || !purpose.trim()}
                          >
                            {inviteBusy ? "正在签发..." : "签发邀请"}
                          </Button>
                        </form>
                        {issued && (
                          <div className="space-y-2 rounded-md border border-border bg-secondary/40 p-3">
                            <div className="text-xs font-medium">仅显示一次的邀请代码</div>
                            <div className="flex flex-wrap items-center gap-2">
                              <code className="break-all font-mono text-xs">{issued}</code>
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                onClick={() => void copyInvite()}
                              >
                                复制邀请码
                              </Button>
                            </div>
                            {inviteCopyStatus === "copied" && (
                              <output className="block text-xs text-muted-foreground">
                                已复制邀请码
                              </output>
                            )}
                            {inviteCopyStatus === "failed" && (
                              <output className="block text-xs text-destructive">
                                复制失败，请手动选择邀请码复制
                              </output>
                            )}
                          </div>
                        )}
                        <div className="space-y-2">
                          {(invites.data ?? []).length === 0 ? (
                            <p className="text-xs text-muted-foreground">暂无邀请记录</p>
                          ) : (
                            (invites.data ?? []).map((invite) => (
                              <div
                                key={invite.inviteId}
                                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border px-3 py-2 text-xs"
                              >
                                <div className="min-w-0 space-y-0.5">
                                  <div className="truncate font-medium">{invite.purpose}</div>
                                  <div className="truncate font-mono text-muted-foreground">
                                    {invite.targetHint} · 到期{" "}
                                    {new Date(invite.expiresAt).toLocaleString()}
                                  </div>
                                </div>
                                <div className="flex flex-wrap items-center gap-2">
                                  {invite.revokedAt ? (
                                    <Badge variant="outline">已撤销</Badge>
                                  ) : invite.consumedAt ? (
                                    <Badge variant="outline">已使用</Badge>
                                  ) : (
                                    <>
                                      <Badge variant="accent">可使用</Badge>
                                      <Button
                                        type="button"
                                        variant="ghost"
                                        size="sm"
                                        disabled={revokeBusyId === invite.inviteId}
                                        onClick={() => void revokeInvite(invite.inviteId)}
                                      >
                                        {revokeBusyId === invite.inviteId ? "正在撤销..." : "撤销"}
                                      </Button>
                                    </>
                                  )}
                                </div>
                              </div>
                            ))
                          )}
                        </div>
                      </CardContent>
                    </Card>
                  )}

                <ChatSettings
                  key={activeSection}
                  mode={activeSection === "settings-admin" ? "admin" : "backup"}
                />
              </React.Suspense>
            </section>
          )}
          {activeSection === "settings-members" && (
            <section
              id="panel-settings-members"
              role="tabpanel"
              aria-labelledby="tab-settings-members"
              className="space-y-3"
            >
              <SectionHeading title="成员管理" description="查看活跃成员名录。" />
              <Card className="p-4">
                <CardContent className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Users width={15} height={15} />
                      <span className="text-sm font-semibold">成员名录</span>
                    </div>
                    <Badge variant="secondary">
                      <span className="tabular-nums">{members.length} 位活跃成员</span>
                    </Badge>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    各小程序选人、分账与协作组件直接共享此名录
                  </p>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {members.map((member) => (
                      <div
                        key={member.id}
                        className="flex items-center justify-between gap-2 rounded-lg bg-secondary px-3 py-2.5 text-xs"
                      >
                        <div className="flex min-w-0 items-center gap-2.5">
                          <MemberAvatar
                            displayName={member.displayName}
                            avatarUrl={member.avatarUrl}
                            size="sm"
                          />
                          <div className="min-w-0">
                            <div className="truncate font-medium text-foreground">
                              {member.displayName}
                            </div>
                            <div className="truncate font-mono text-muted-foreground">
                              @{member.username}
                            </div>
                          </div>
                        </div>
                        <Badge variant={member.role === "admin" ? "accent" : "outline"}>
                          {member.role === "admin" ? "管理员" : "成员"}
                        </Badge>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </section>
          )}

          {activeSection === "settings-permissions" && (
            <section
              id="panel-settings-permissions"
              role="tabpanel"
              aria-labelledby="tab-settings-permissions"
              className="space-y-3"
            >
              <SectionHeading
                title="应用权限"
                description="管理本设备上的小程序运行时授权、定位精度、本地加密储存仓与最近 200 条本机隐私审计记录。"
              />
              <Suspense
                fallback={
                  <Card className="p-4 text-xs text-muted-foreground">
                    正在加载应用权限管理器...
                  </Card>
                }
              >
                <PermissionsSettingsView />
              </Suspense>
            </section>
          )}
          {activeSection === "settings-developer" && (
            <section
              id="panel-settings-developer"
              role="tabpanel"
              aria-labelledby="tab-settings-developer"
              className="space-y-3"
            >
              <SectionHeading
                title="开发者工具"
                description="桌面端仓库与代码托管工具，以及当前会话内的本地开发沙盒调试包管理。"
              />
              {host && <DeveloperToolsPanel />}
              <LocalPanel />
            </section>
          )}

          {activeSection === "settings-about" && (
            <section
              id="panel-settings-about"
              role="tabpanel"
              aria-labelledby="tab-settings-about"
              className="space-y-3"
            >
              <SectionHeading title="关于" description="应用版本、开源许可与源码元信息。" />
              <Card className="p-4">
                <CardContent className="space-y-4 text-sm">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-3">
                      <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary text-primary-foreground">
                        <DaydreamBrandIcon size={20} />
                      </div>
                      <div className="space-y-0.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold">Daydream Hotel</span>
                          <Badge variant={channel === "preview" ? "accent" : "secondary"}>
                            {channel === "preview" ? "Preview" : "Stable"}
                          </Badge>
                        </div>
                        <p className="text-xs text-muted-foreground">版本 {appVersion}</p>
                      </div>
                    </div>
                  </div>
                  <Divider />
                  <div className="space-y-2">
                    <h3 className="text-sm font-semibold">开源许可与源码元信息</h3>
                    {sourceQuery.isLoading ? (
                      <div className="flex items-center gap-2 text-xs text-muted-foreground">
                        <Spinner size="tiny" />
                        <span>正在读取源码元信息…</span>
                      </div>
                    ) : sourceQuery.isError || !sourceMeta ? (
                      <MessageBar intent="warning">
                        <MessageBarBody>暂时无法读取源码元信息，请稍后重试。</MessageBarBody>
                      </MessageBar>
                    ) : (
                      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 break-all text-xs">
                        <dt className="text-muted-foreground">开源许可</dt>
                        <dd>{sourceMeta.license ?? "未知"}</dd>
                        <dt className="text-muted-foreground">源码版本</dt>
                        <dd>{sourceMeta.version ?? "未知"}</dd>
                        <dt className="text-muted-foreground">源码根树</dt>
                        <dd className="font-mono">{sourceMeta.rootTreeOid ?? "未知"}</dd>
                        <dt className="text-muted-foreground">归档 SHA-256</dt>
                        <dd className="font-mono">{sourceMeta.sha256 ?? "未知"}</dd>
                        <dt className="text-muted-foreground">归档路径</dt>
                        <dd className="font-mono">{sourceMeta.url ?? "未知"}</dd>
                      </dl>
                    )}
                  </div>
                </CardContent>
              </Card>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
