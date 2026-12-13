import {
  type CurrentUserDto,
  type LoginRequest,
  LoginRequestSchema,
  type RegisterWithInviteRequest,
  RegisterWithInviteRequestSchema,
} from "@daydream/contracts";
import { apiFetch, passkeyAvailable } from "@daydream/sdk/host";
import { Badge, Button, Card, DaydreamBrandIcon, Input, toast } from "@daydream/ui";
import { zodResolver } from "@hookform/resolvers/zod";
import {
  type PublicKeyCredentialRequestOptionsJSON,
  startAuthentication,
} from "@simplewebauthn/browser";
import { Fingerprint, KeyRound, Moon, ShieldCheck, Sun, UserPlus } from "lucide-react";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { Connection } from "./Connection.js";
import { useShellStore } from "./store.js";

export function AuthGate({ onAuthenticated }: { onAuthenticated: (user: CurrentUserDto) => void }) {
  const [mode, setMode] = useState<"login" | "invite">("login");
  const [isPasskeyBusy, setIsPasskeyBusy] = useState(false);
  const { theme, toggleTheme } = useShellStore();

  const loginForm = useForm<LoginRequest>({
    resolver: zodResolver(LoginRequestSchema),
    defaultValues: { username: "", password: "" },
  });

  const inviteForm = useForm<RegisterWithInviteRequest>({
    resolver: zodResolver(RegisterWithInviteRequestSchema),
    defaultValues: {
      inviteCode: "",
      username: "",
      displayName: "",
      password: "",
    },
  });

  async function onSubmitLogin(values: LoginRequest) {
    try {
      const user = await apiFetch<CurrentUserDto>("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify(values),
      });
      toast.success(`欢迎回来，${user.displayName}`);
      onAuthenticated(user);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "登录失败，请检查账号密码");
    }
  }

  async function onSubmitInvite(values: RegisterWithInviteRequest) {
    try {
      const { strongPassword } = await import("@daydream/contracts/password-policy");
      if (
        !strongPassword(
          values.password,
          values.username.toLowerCase(),
          values.displayName,
          import.meta.env.VITE_APP_NAME,
        )
      )
        return toast.error("请使用更难猜的密码");
      const user = await apiFetch<CurrentUserDto>("/api/v1/auth/register-with-invite", {
        method: "POST",
        body: JSON.stringify(values),
      });
      toast.success("账号激活成功，欢迎加入 Daydream Hotel");
      onAuthenticated(user);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "邀请码注册失败");
    }
  }

  async function handlePasskeySignIn() {
    if (!passkeyAvailable()) return;
    setIsPasskeyBusy(true);
    try {
      const usernameHint = loginForm.getValues("username")?.trim();
      const options = await apiFetch<PublicKeyCredentialRequestOptionsJSON>(
        "/api/v1/auth/passkey/generate-authenticate-options",
        { method: "POST", body: JSON.stringify({ username: usernameHint }) },
      );
      const assertion = await startAuthentication({ optionsJSON: options });
      const user = await apiFetch<CurrentUserDto>("/api/v1/auth/passkey/verify-authentication", {
        method: "POST",
        body: JSON.stringify({ response: assertion }),
      });
      toast.success(`Passkey 验证通过，欢迎 ${user.displayName}`);
      onAuthenticated(user);
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : "未完成 Passkey 生物识别登录，可改用密码登录",
      );
    } finally {
      setIsPasskeyBusy(false);
    }
  }

  return (
    <div className="relative flex min-h-dvh flex-col items-center justify-center bg-background p-4">
      <div className="fixed right-4 top-4">
        <Button
          type="button"
          variant="outline"
          size="icon"
          onClick={toggleTheme}
          aria-label={theme === "dark" ? "切换至浅色模式" : "切换至深色模式"}
        >
          {theme === "dark" ? (
            <Sun size={16} strokeWidth={1.75} />
          ) : (
            <Moon size={16} strokeWidth={1.75} />
          )}
        </Button>
      </div>

      <Card className="w-full max-w-md p-6 sm:p-7">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary text-primary-foreground">
              <DaydreamBrandIcon size={20} />
            </div>
            <div>
              <h1 className="text-xl font-semibold tracking-[-0.022em]">Daydream Hotel</h1>
              <p className="text-xs text-muted-foreground">可自托管的跨平台创意小程序平台</p>
            </div>
          </div>
          <Badge variant="secondary" className="shrink-0">
            <ShieldCheck size={13} strokeWidth={1.75} />
            <a className="underline" href="/api/v1/meta/source">
              关于与源码
            </a>
          </Badge>
        </div>

        <div className="mt-5 grid grid-cols-2 gap-2 rounded-lg bg-secondary p-1">
          <button
            type="button"
            onClick={() => setMode("login")}
            className={`min-h-10 rounded-md px-3 text-xs font-medium transition-colors cursor-pointer ${
              mode === "login"
                ? "bg-card text-foreground shadow-xs"
                : "text-muted-foreground hover:text-foreground"
            }`}
          >
            成员登录
          </button>
          <button
            type="button"
            onClick={() => setMode("invite")}
            className={`min-h-10 rounded-md px-3 text-xs font-medium transition-colors cursor-pointer ${
              mode === "invite"
                ? "bg-card text-foreground shadow-xs"
                : "text-muted-foreground hover:text-foreground"
            }`}
          >
            凭邀请码加入
          </button>
        </div>

        {mode === "login" ? (
          <form onSubmit={loginForm.handleSubmit(onSubmitLogin)} className="mt-5 space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="login-username" className="text-xs font-medium text-foreground">
                成员用户名
              </label>
              <Input
                id="login-username"
                autoComplete="username webauthn"
                placeholder="例如 admin"
                {...loginForm.register("username")}
              />
              {loginForm.formState.errors.username && (
                <p className="text-xs text-destructive">
                  {loginForm.formState.errors.username.message}
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <label htmlFor="login-password" className="text-xs font-medium text-foreground">
                登录密码
              </label>
              <Input
                id="login-password"
                type="password"
                autoComplete="current-password"
                placeholder="输入账号密码"
                {...loginForm.register("password")}
              />
              {loginForm.formState.errors.password && (
                <p className="text-xs text-destructive">
                  {loginForm.formState.errors.password.message}
                </p>
              )}
            </div>

            <div className="space-y-2.5 pt-1">
              <Button
                type="submit"
                size="lg"
                className="w-full"
                disabled={loginForm.formState.isSubmitting}
              >
                <KeyRound size={15} strokeWidth={1.75} />
                <span>{loginForm.formState.isSubmitting ? "验证会话中..." : "密码登录大堂"}</span>
              </Button>

              <Button
                type="button"
                variant="secondary"
                size="lg"
                className="w-full"
                disabled={isPasskeyBusy || !passkeyAvailable()}
                onClick={handlePasskeySignIn}
              >
                <Fingerprint size={16} strokeWidth={1.75} />
                <span>
                  {isPasskeyBusy ? "等待设备生物识别..." : "使用 Passkey 指纹 / 面容登录"}
                </span>
              </Button>
            </div>
          </form>
        ) : (
          <form onSubmit={inviteForm.handleSubmit(onSubmitInvite)} className="mt-5 space-y-3.5">
            <div className="space-y-1.5">
              <label htmlFor="reg-invite" className="text-xs font-medium text-foreground">
                邀请码
              </label>
              <Input
                id="reg-invite"
                placeholder="例如 DH-TEST-INVITE"
                className="font-mono"
                {...inviteForm.register("inviteCode")}
              />
              {inviteForm.formState.errors.inviteCode && (
                <p className="text-xs text-destructive">
                  {inviteForm.formState.errors.inviteCode.message}
                </p>
              )}
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label htmlFor="reg-username" className="text-xs font-medium text-foreground">
                  登录用户名
                </label>
                <Input
                  id="reg-username"
                  autoComplete="username"
                  placeholder="小写字母或数字"
                  {...inviteForm.register("username")}
                />
                {inviteForm.formState.errors.username && (
                  <p className="text-xs text-destructive">
                    {inviteForm.formState.errors.username.message}
                  </p>
                )}
              </div>

              <div className="space-y-1.5">
                <label htmlFor="reg-display" className="text-xs font-medium text-foreground">
                  成员显示昵称
                </label>
                <Input
                  id="reg-display"
                  placeholder="例如 成员甲"
                  {...inviteForm.register("displayName")}
                />
                {inviteForm.formState.errors.displayName && (
                  <p className="text-xs text-destructive">
                    {inviteForm.formState.errors.displayName.message}
                  </p>
                )}
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="reg-password" className="text-xs font-medium text-foreground">
                设置密码（至少 8 位）
              </label>
              <Input
                id="reg-password"
                type="password"
                autoComplete="new-password"
                placeholder="至少 8 位字符"
                {...inviteForm.register("password")}
              />
              {inviteForm.formState.errors.password && (
                <p className="text-xs text-destructive">
                  {inviteForm.formState.errors.password.message}
                </p>
              )}
            </div>

            <Button
              type="submit"
              size="lg"
              className="mt-1 w-full"
              disabled={inviteForm.formState.isSubmitting}
            >
              <UserPlus size={15} strokeWidth={1.75} />
              <span>
                {inviteForm.formState.isSubmitting ? "正在核销邀请码..." : "激活账号并进入大堂"}
              </span>
            </Button>
          </form>
        )}
        <Connection />
      </Card>
    </div>
  );
}
