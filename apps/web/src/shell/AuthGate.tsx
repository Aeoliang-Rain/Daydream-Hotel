import type {
  CurrentUserDto,
  InstanceServiceOrigins,
  RegistrationPolicy,
} from "@daydream/contracts";
import { apiFetch, nativeHost } from "@daydream/sdk/host";
import { Button, Card, CardContent, CardHeader, CardTitle, Input, toast } from "@daydream/ui";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Connection } from "./Connection.js";

function useServices() {
  return useQuery({
    queryKey: ["instance", location.origin],
    queryFn: async () => {
      const profile = await apiFetch<{
        instanceId: string;
        services: InstanceServiceOrigins;
        oidcIssuerUrl: string;
        registrationPolicy: RegistrationPolicy;
      }>("/api/v1/auth/instance");
      if (nativeHost()) return profile;
      const { platformOrigin, authOrigin, gitOrigin } = profile.services;
      const hosts = [platformOrigin, authOrigin, gitOrigin].map((value) => {
        const u = new URL(value);
        if (u.protocol !== "https:" || u.origin !== value || u.hostname.endsWith("."))
          throw Error("INVALID_INSTANCE_TOPOLOGY");
        return u.hostname;
      });
      if (
        new Set(hosts).size !== 3 ||
        profile.oidcIssuerUrl !== `${authOrigin}/auth/v1/` ||
        platformOrigin !== location.origin
      )
        throw Error("INVALID_INSTANCE_TOPOLOGY");
      return profile;
    },
  });
}
export function ServiceOrigins() {
  const { data, error } = useServices();
  if (!data) return <output>{error ? "无法验证实例服务地址" : "正在核对服务地址…"}</output>;
  return (
    <Card>
      <CardHeader>
        <CardTitle>实例服务</CardTitle>
      </CardHeader>
      <CardContent>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 break-all text-sm">
          <dt>平台</dt>
          <dd>{data.services.platformOrigin}</dd>
          <dt>代码托管</dt>
          <dd>{data.services.gitOrigin}</dd>
          <dt>身份服务</dt>
          <dd>{data.services.authOrigin}</dd>
          <dt>OIDC 签发者</dt>
          <dd>{data.oidcIssuerUrl}</dd>
        </dl>
      </CardContent>
    </Card>
  );
}
export function AuthGate(_props: { onAuthenticated: (user: CurrentUserDto) => void }) {
  const { data } = useServices();
  const host = nativeHost();
  const [invite, setInvite] = useState("");
  const [busy, setBusy] = useState(false);
  async function login() {
    if (!data || busy) return;
    if (!host) {
      if (window.top === window)
        location.assign(
          `/api/v1/auth/oidc/login${invite ? `?invite=${encodeURIComponent(invite.trim())}` : ""}`,
        );
      return;
    }
    setBusy(true);
    try {
      const snapshot = await host.getConnectionSnapshot();
      await host.startOidcLogin(snapshot.instanceId, snapshot.connectionGeneration);
    } catch (error) {
      const code = (error as { code?: string })?.code;
      toast.error(
        code === "EXTERNAL_BROWSER_INCOMPATIBLE"
          ? "当前身份源配置不支持在客户端内完成登录。"
          : "登录未完成，请检查实例配置和系统凭据库",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <main className="mx-auto flex min-h-dvh max-w-md flex-col justify-center gap-4 px-4 py-8">
      <Connection signedIn={false} />
      <Card>
        <CardHeader>
          <CardTitle>Daydream Hotel · 成员登录</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <p className="text-sm text-muted-foreground">
            在本实例的身份服务完成验证后，将自动返回大堂。
          </p>
          {data?.registrationPolicy === "invite_only" && (
            <Input
              aria-label="邀请代码"
              placeholder="首次加入时填写邀请代码"
              value={invite}
              onChange={(e) => setInvite(e.target.value)}
            />
          )}
          <Button
            className="w-full"
            disabled={!data || busy || (!host && window.top !== window)}
            onClick={() => void login()}
          >
            前往身份服务登录
          </Button>
        </CardContent>
      </Card>
      <ServiceOrigins />
    </main>
  );
}
