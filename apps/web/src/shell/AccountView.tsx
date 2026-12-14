import type { CurrentUserDto, InviteGrantSummary } from "@daydream/contracts";
import { nativeHost } from "@daydream/sdk/host";
import {
  apiFetch,
  resolveApiUrl,
  useCurrentUser,
  useHostShellFileUpload,
  useMembers,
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
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Input,
  NumberStepper,
  toast,
} from "@daydream/ui";
import {
  SignOutRegular as LogOut,
  ShieldCheckmarkRegular as ShieldCheck,
  ArrowUploadRegular as Upload,
  PeopleRegular as Users,
} from "@fluentui/react-icons";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ChangeEvent, type FormEvent, useRef, useState } from "react";
import { ServiceOrigins } from "./AuthGate.js";
import { Connection } from "./Connection.js";
import { MemberAvatar } from "./MemberAvatar.js";
import { formatRelativeTime } from "./queries.js";
import { LocalPanel } from "./registry.js";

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

  const [displayName, setDisplayName] = useState(me.displayName);
  const [targetHint, setTarget] = useState("");
  const [purpose, setPurpose] = useState("");
  const [issued, setIssued] = useState("");
  const invites = useQuery({
    queryKey: ["invites", me.id],
    enabled: me.role === "admin",
    queryFn: () => apiFetch<InviteGrantSummary[]>("/api/v1/invites"),
  });
  async function issue(e: FormEvent) {
    e.preventDefault();
    try {
      const r = await apiFetch<{ code: string }>("/api/v1/invites", {
        method: "POST",
        body: JSON.stringify({ targetHint, purpose }),
      });
      setIssued(r.code);
      void invites.refetch();
    } catch {
      toast.error("无法签发邀请，请检查注册策略与主体标识");
    }
  }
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
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "资料更新失败");
    },
  });

  async function handleAvatarSelect(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const uploaded = await upload(file);
      await updateProfileMutation.mutateAsync({ avatarFileId: uploaded.id });
      toast.success("个人头像已更新（已自动压缩为 WebP）");
    } finally {
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  }

  async function handleSaveDisplayName(e: FormEvent) {
    e.preventDefault();
    if (!displayName.trim()) return;
    await updateProfileMutation.mutateAsync({ displayName: displayName.trim() });
    toast.success("显示昵称已保存");
  }

  async function handleLogout() {
    const host = nativeHost();
    if (host) {
      try {
        const snapshot = await host.getConnectionSnapshot();
        await host.logout(snapshot.connectionGeneration);
      } catch (error) {
        const code = (error as { code?: string })?.code;
        toast.error(
          code === "LOGOUT_UNCONFIRMED"
            ? "本机已退出，服务端注销未确认。请在当前连接重试注销。"
            : code === "SECURE_STORAGE_UNAVAILABLE"
              ? "凭据清理未确认，请检查系统凭据库后重试"
              : "无法确认当前连接的注销状态，请重新检查账户",
        );
      }
      return;
    }
    try {
      await apiFetch<{ loggedOut: boolean }>("/api/v1/auth/logout", { method: "POST" });
    } catch {
      toast.error("本地已退出，服务端注销失败");
    } finally {
      onLoggedOut();
    }
  }

  return (
    <div className="mx-auto max-w-2xl space-y-4">
      <Connection signedIn />
      <LocalPanel />
      {/* 1. 成员档案与头像设置 */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3.5">
              <MemberAvatar
                displayName={me.displayName}
                avatarUrl={me.avatarUrl ? resolveApiUrl(me.avatarUrl) : null}
                size="lg"
              />
              <div>
                <div className="flex items-center gap-2">
                  <CardTitle>{me.displayName}</CardTitle>
                  <Badge mono>@{me.username}</Badge>
                </div>
                <CardDescription>
                  角色：{me.role === "admin" ? "平台管理员 (admin)" : "受邀成员 (member)"}
                </CardDescription>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <Badge variant="secondary">
                <ShieldCheck width={13} height={13} />
                <span>账号与安全</span>
                <a className="underline" href="/api/v1/meta/source">
                  关于与源码
                </a>
              </Badge>
              <Button type="button" variant="outline" size="sm" onClick={handleLogout}>
                <LogOut width={14} height={14} />
                <span>退出登录</span>
              </Button>
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={fileInputRef}
              type="file"
              accept="image/jpeg,image/png,image/webp,image/gif"
              className="hidden"
              onChange={handleAvatarSelect}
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
                onClick={() => updateProfileMutation.mutate({ avatarFileId: null })}
              >
                恢复首字头像
              </Button>
            )}
          </div>

          <form onSubmit={handleSaveDisplayName} className="flex gap-2">
            <Input
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              maxLength={48}
              placeholder="输入成员显示昵称"
            />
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

      <ServiceOrigins />
      {/* 3. 成员名录 */}
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <CardTitle>成员名录</CardTitle>
            <Badge variant="secondary">
              <Users width={13} height={13} />
              <span className="tabular-nums">{members.length} 位活跃成员</span>
            </Badge>
          </div>
          <CardDescription>各小程序选人、分账与协作组件直接共享此名录</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {members.map((m) => (
              <div
                key={m.id}
                className="flex items-center justify-between gap-2 rounded-lg bg-secondary px-3 py-2.5 text-xs"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <MemberAvatar displayName={m.displayName} avatarUrl={m.avatarUrl} size="sm" />
                  <div className="min-w-0">
                    <div className="truncate font-medium text-foreground">{m.displayName}</div>
                    <div className="truncate font-mono text-muted-foreground">@{m.username}</div>
                  </div>
                </div>
                {m.role === "admin" && <Badge variant="outline">admin</Badge>}
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {me.role === "admin" && (
        <Card>
          <CardHeader>
            <CardTitle>一次性邀请</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <form onSubmit={issue} className="space-y-2">
              <Input
                aria-label="受邀主体"
                value={targetHint}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="身份服务中的主体标识"
                required
              />
              <Input
                aria-label="邀请用途"
                value={purpose}
                onChange={(e) => setPurpose(e.target.value)}
                placeholder="邀请用途"
                required
              />
              <Button type="submit">签发邀请</Button>
            </form>
            {issued && (
              <p className="break-all">
                仅显示一次的邀请代码 <code>{issued}</code>
              </p>
            )}
            {invites.data?.map((i) => (
              <div className="flex items-center justify-between" key={i.inviteId}>
                {i.purpose}
                {i.revokedAt ? (
                  "已撤销"
                ) : i.consumedAt ? (
                  "已使用"
                ) : (
                  <Button
                    variant="ghost"
                    onClick={async () => {
                      await apiFetch(`/api/v1/invites/${i.inviteId}`, { method: "DELETE" });
                      void invites.refetch();
                    }}
                  >
                    撤销
                  </Button>
                )}
              </div>
            ))}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
