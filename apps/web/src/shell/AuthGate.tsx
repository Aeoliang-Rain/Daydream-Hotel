import type {
  CurrentUserDto,
  InstanceServiceOrigins,
  RegistrationPolicy,
} from "@daydream/contracts";
import { apiFetch } from "@daydream/sdk/host";
import { Button, Card, CardContent, CardHeader, CardTitle, Input } from "@daydream/ui";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Connection } from "./Connection.js";

function useServices() {
  return useQuery({
    queryKey: ["instance", location.origin],
    queryFn: async () => {
      const profile = await apiFetch<{
        services: InstanceServiceOrigins;
        oidcIssuerUrl: string;
        registrationPolicy: RegistrationPolicy;
      }>("/api/v1/auth/instance");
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
  const [invite, setInvite] = useState("");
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
            disabled={!data || window.top !== window}
            onClick={() => {
              if (data && window.top === window)
                location.assign(
                  `/api/v1/auth/oidc/login${invite ? `?invite=${encodeURIComponent(invite.trim())}` : ""}`,
                );
            }}
          >
            前往身份服务登录
          </Button>
        </CardContent>
      </Card>
      <ServiceOrigins />
    </main>
  );
}
