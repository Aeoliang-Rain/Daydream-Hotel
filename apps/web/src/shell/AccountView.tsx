import type { CurrentUserDto, InviteCodeDto, PasskeyDeviceDto } from "@daydream/contracts";
import {
  apiFetch,
  passkeyAvailable,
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
  CopyRegular as Copy,
  FingerprintRegular as Fingerprint,
  KeyRegular as KeyRound,
  SignOutRegular as LogOut,
  AddRegular as Plus,
  ShieldCheckmarkRegular as ShieldCheck,
  DeleteRegular as Trash2,
  ArrowUploadRegular as Upload,
  PeopleRegular as Users,
} from "@fluentui/react-icons";
import {
  type PublicKeyCredentialCreationOptionsJSON,
  startRegistration,
} from "@simplewebauthn/browser";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ChangeEvent, type FormEvent, useRef, useState } from "react";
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
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [passkeyName, setPasskeyName] = useState("");
  const [isBindingPasskey, setIsBindingPasskey] = useState(false);

  // Admin 邀请码创建状态
  const [inviteMaxUses, setInviteMaxUses] = useState(4);
  const [inviteHours, setInviteHours] = useState(72);
  const [inviteNote, setInviteNote] = useState("");

  const invitesQuery = useQuery({
    queryKey: ["daydream", "invites"],
    enabled: me.role === "admin",
    queryFn: () => apiFetch<InviteCodeDto[]>("/api/v1/invites"),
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

  async function handleChangePassword(e: FormEvent) {
    e.preventDefault();
    if (!currentPassword || newPassword.length < 8) {
      toast.error("请输入当前密码，且新密码不少于 8 位");
      return;
    }
    const { strongPassword } = await import("@daydream/contracts/password-policy");
    if (
      newPassword === currentPassword ||
      !strongPassword(newPassword, me.username, me.displayName, import.meta.env.VITE_APP_NAME)
    )
      return toast.error("请设置与旧密码不同且更难猜的新密码");
    await updateProfileMutation.mutateAsync({
      currentPassword,
      newPassword,
    });
    setCurrentPassword("");
    setNewPassword("");
    toast.success("密码已更新，其他设备旧会话已安全下线");
  }

  async function handleBindPasskey() {
    if (!passkeyAvailable()) return;
    setIsBindingPasskey(true);
    try {
      const options = await apiFetch<PublicKeyCredentialCreationOptionsJSON>(
        "/api/v1/auth/passkey/generate-register-options",
        { method: "POST", body: "{}" },
      );
      const regResp = await startRegistration({ optionsJSON: options });
      await apiFetch<PasskeyDeviceDto>("/api/v1/auth/passkey/verify-registration", {
        method: "POST",
        body: JSON.stringify({
          name: passkeyName.trim() || `${me.displayName} 的生物识别设备`,
          response: regResp,
        }),
      });
      const refreshed = await apiFetch<CurrentUserDto>("/api/v1/auth/me");
      onUserUpdated({
        ...refreshed,
        avatarUrl: refreshed.avatarUrl ? resolveApiUrl(refreshed.avatarUrl) : null,
      });
      setPasskeyName("");
      toast.success("Passkey 生物识别密钥绑定成功");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Passkey 绑定已取消或设备不支持");
    } finally {
      setIsBindingPasskey(false);
    }
  }

  async function handleRemovePasskey(passkeyId: string) {
    try {
      await apiFetch<{ deleted: boolean }>(
        `/api/v1/auth/passkey/${encodeURIComponent(passkeyId)}`,
        {
          method: "DELETE",
        },
      );
      const refreshed = await apiFetch<CurrentUserDto>("/api/v1/auth/me");
      onUserUpdated({
        ...refreshed,
        avatarUrl: refreshed.avatarUrl ? resolveApiUrl(refreshed.avatarUrl) : null,
      });
      toast.success("已解绑该 Passkey 设备");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "解绑失败");
    }
  }

  async function handleCreateInvite(e: FormEvent) {
    e.preventDefault();
    try {
      const created = await apiFetch<InviteCodeDto>("/api/v1/invites", {
        method: "POST",
        body: JSON.stringify({
          maxUses: inviteMaxUses,
          expiresInHours: inviteHours,
          note: inviteNote.trim() || undefined,
        }),
      });
      setInviteNote("");
      void queryClient.invalidateQueries({ queryKey: ["daydream", "invites"] });
      toast.success(`已生成邀请码 ${created.code}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "生成邀请码失败");
    }
  }

  async function handleRevokeInvite(id: string) {
    try {
      await apiFetch<{ revoked: boolean }>(`/api/v1/invites/${encodeURIComponent(id)}`, {
        method: "DELETE",
      });
      void queryClient.invalidateQueries({ queryKey: ["daydream", "invites"] });
      toast.success("邀请码已作废");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "作废邀请码失败");
    }
  }

  async function handleLogout() {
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

      {/* 2. WebAuthn Passkey 免密设备与密码修改 */}
      <Card>
        <CardHeader>
          <CardTitle>Passkey 生物识别与密码安全</CardTitle>
          <CardDescription>
            推荐绑定当前手机指纹/面容或电脑 Touch ID / Windows Hello，后续一键免密进入大堂
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-5">
          <div className="space-y-2.5">
            <div className="flex flex-wrap gap-2">
              <Input
                value={passkeyName}
                onChange={(e) => setPasskeyName(e.target.value)}
                placeholder="设备备注（如 iPhone 16 / 家用电脑）"
                className="flex-1"
              />
              <Button
                type="button"
                disabled={isBindingPasskey || !passkeyAvailable()}
                onClick={handleBindPasskey}
                className="shrink-0"
              >
                <Fingerprint width={15} height={15} />
                <span>{isBindingPasskey ? "等待设备确认..." : "绑定当前设备 Passkey"}</span>
              </Button>
            </div>

            {me.passkeys.length > 0 && (
              <div className="space-y-2 pt-1">
                {me.passkeys.map((pk) => (
                  <div
                    key={pk.id}
                    className="flex items-center justify-between gap-3 rounded-lg bg-secondary px-3.5 py-2.5 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="truncate font-medium text-foreground">{pk.name}</div>
                      <div className="text-muted-foreground tabular-nums">
                        登记于 {formatRelativeTime(pk.createdAt)} · {pk.deviceType}
                      </div>
                    </div>
                    <AlertDialog>
                      <AlertDialogTrigger asChild>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon"
                          aria-label={`解绑 ${pk.name}`}
                        >
                          <Trash2 width={15} height={15} />
                        </Button>
                      </AlertDialogTrigger>
                      <AlertDialogContent>
                        <AlertDialogHeader>
                          <AlertDialogTitle>解绑该通行密钥？</AlertDialogTitle>
                          <AlertDialogDescription>
                            解绑后该设备无法再使用此 Passkey 免密登录，仍可使用密码登录。
                          </AlertDialogDescription>
                        </AlertDialogHeader>
                        <AlertDialogFooter>
                          <AlertDialogCancel>取消</AlertDialogCancel>
                          <AlertDialogAction onClick={() => handleRemovePasskey(pk.id)}>
                            确认解绑
                          </AlertDialogAction>
                        </AlertDialogFooter>
                      </AlertDialogContent>
                    </AlertDialog>
                  </div>
                ))}
              </div>
            )}
          </div>

          <form onSubmit={handleChangePassword} className="space-y-3 border-t border-border pt-4">
            <div className="text-xs font-medium text-foreground">修改登录密码（Argon2id）</div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <Input
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                autoComplete="current-password"
                placeholder="当前密码"
              />
              <Input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                autoComplete="new-password"
                placeholder="新密码（至少 8 位）"
              />
            </div>
            <Button
              type="submit"
              variant="secondary"
              disabled={
                !currentPassword || newPassword.length < 8 || updateProfileMutation.isPending
              }
            >
              <KeyRound width={14} height={14} />
              <span>更新密码</span>
            </Button>
          </form>
        </CardContent>
      </Card>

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

      {/* 4. 管理员专属：邀请码签发与作废 */}
      {me.role === "admin" && (
        <Card>
          <CardHeader>
            <CardTitle>邀请码管理（Admin）</CardTitle>
            <CardDescription>平台不开放公开注册，仅凭有效邀请码核销创建成员账号</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <form onSubmit={handleCreateInvite} className="space-y-3 rounded-lg bg-secondary p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-1">
                  <div className="text-xs font-medium">可用人数上限</div>
                  <NumberStepper
                    value={inviteMaxUses}
                    onChange={setInviteMaxUses}
                    min={1}
                    max={50}
                    step={1}
                    ariaLabel="邀请码可用人数"
                  />
                </div>
                <div className="space-y-1">
                  <div className="text-xs font-medium">有效时长（小时）</div>
                  <NumberStepper
                    value={inviteHours}
                    onChange={setInviteHours}
                    min={1}
                    max={720}
                    step={24}
                    ariaLabel="邀请码有效小时数"
                  />
                </div>
              </div>
              <div className="flex gap-2">
                <Input
                  value={inviteNote}
                  onChange={(e) => setInviteNote(e.target.value)}
                  placeholder="备注（如：新成员）"
                />
                <Button type="submit" className="shrink-0">
                  <Plus width={15} height={15} />
                  <span>签发邀请码</span>
                </Button>
              </div>
            </form>

            <div className="space-y-2">
              {(invitesQuery.data ?? []).map((inv) => (
                <div
                  key={inv.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border px-3.5 py-2.5 text-xs"
                >
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-semibold tabular-nums">{inv.code}</span>
                      <Badge variant={inv.isUsable ? "accent" : "outline"}>
                        {inv.revokedAt
                          ? "已作废"
                          : inv.isUsable
                            ? `可用 (${inv.usedCount}/${inv.maxUses})`
                            : `已满或过期 (${inv.usedCount}/${inv.maxUses})`}
                      </Badge>
                    </div>
                    {inv.note && <div className="text-muted-foreground">{inv.note}</div>}
                  </div>

                  <div className="flex items-center gap-2">
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        void navigator.clipboard?.writeText(inv.code);
                        toast.success(`已复制邀请码 ${inv.code}`);
                      }}
                    >
                      <Copy width={13} height={13} />
                      <span>复制</span>
                    </Button>
                    {inv.isUsable && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() => handleRevokeInvite(inv.id)}
                      >
                        作废
                      </Button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
