import type {
  AppChannel,
  CatalogRootKeyPin,
  CurrentUserDto,
  InstanceServiceOrigins,
  RegistrationPolicy,
} from "@daydream/contracts";
import { apiFetch, nativeHost } from "@daydream/sdk/host";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  DaydreamBrandIcon,
  Input,
} from "@daydream/ui";
import { MessageBar, MessageBarBody, MessageBarTitle } from "@fluentui/react-components";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Connection } from "./Connection.js";

type InstanceInfo = {
  instanceId: string;
  services: InstanceServiceOrigins;
  oidcIssuerUrl: string;
  registrationPolicy?: RegistrationPolicy;
  catalogRootPublicKeys?: CatalogRootKeyPin[];
  channel?: AppChannel;
  appVersion?: string;
};

function useServices() {
  return useQuery({
    queryKey: ["instance", nativeHost() ? "native" : location.origin],
    queryFn: async (): Promise<InstanceInfo> => {
      const host = nativeHost();
      if (host) {
        const snapshot = await host.getConnectionSnapshot();
        return {
          instanceId: snapshot.instanceId,
          services: snapshot.profile.services,
          oidcIssuerUrl: snapshot.profile.oidcIssuerUrl,
          catalogRootPublicKeys: snapshot.profile.catalogRootPublicKeys ?? [],
          channel: snapshot.channel,
          appVersion: snapshot.appVersion,
        };
      }
      const profile = await apiFetch<{
        instanceId: string;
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

export function AuthGate(_props: { onAuthenticated: (user: CurrentUserDto) => void }) {
  const { data, error } = useServices();
  const host = nativeHost();
  const [invite, setInvite] = useState("");
  const [busy, setBusy] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(() => {
    const result = new URLSearchParams(location.search).get("login");
    return result === "invite"
      ? "加入失败。请检查邀请码、有效期和身份服务的已验证邮箱。已有成员请留空邀请码。"
      : result === "retry"
        ? "身份验证未完成，请重新登录。"
        : null;
  });

  async function loginWeb() {
    if (!data || busy) return;
    if (window.top !== window) return;
    setBusy(true);
    try {
      if (!invite.trim()) return location.assign("/api/v1/auth/oidc/login");
      const { url } = await apiFetch<{ url: string }>("/api/v1/auth/oidc/login", {
        method: "POST",
        body: JSON.stringify({ invite: invite.trim() }),
      });
      if (new URL(url).origin !== new URL(data.oidcIssuerUrl).origin) throw Error();
      setInvite("");
      location.assign(url);
    } catch {
      setLoginError("无法开始登录，请检查邀请码和身份服务。");
      setBusy(false);
    }
  }

  const channel = data?.channel;
  return (
    <main className="grid min-h-dvh bg-background px-4 py-6 md:place-items-center md:px-8">
      <div className="mx-auto my-auto grid w-full max-w-6xl overflow-hidden rounded-2xl bg-card shadow-xs md:grid-cols-2">
        <aside className="hidden min-h-[70dvh] flex-col items-center justify-center gap-8 bg-secondary p-8 text-center md:flex">
          <img src="./icons/icon.svg" alt="" width="256" height="256" />
          <p className="text-2xl font-semibold">夜深了，灯还亮着。</p>
        </aside>
        <div className="flex min-w-0 flex-col justify-center gap-4 px-4 py-8 md:px-8">
          <header className="flex flex-col items-center gap-2 text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-primary text-primary-foreground">
              <DaydreamBrandIcon size={48} />
            </div>
            <div className="flex flex-wrap items-center justify-center gap-2">
              <h1 className="text-xl font-semibold tracking-[-0.02em]">Daydream Hotel</h1>
              {channel === "preview" && <Badge variant="accent">Preview</Badge>}
            </div>
            <p className="text-sm text-muted-foreground">欢迎回来，连接你的旅馆</p>
          </header>
          {host ? (
            <>
              {loginError && (
                <MessageBar intent="error">
                  <MessageBarBody>
                    <MessageBarTitle>登录未完成</MessageBarTitle>
                    {loginError}
                  </MessageBarBody>
                </MessageBar>
              )}
              <Connection signedIn={false} onLoginError={setLoginError} />
            </>
          ) : (
            <>
              {loginError && <p role="alert">{loginError}</p>}
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>
                    <MessageBarTitle>无法验证实例服务地址</MessageBarTitle>
                    请检查部署拓扑配置，或稍后重试。
                  </MessageBarBody>
                </MessageBar>
              )}
              <Card>
                <CardHeader>
                  <CardTitle>通过身份服务登录</CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  <p className="text-sm text-muted-foreground">
                    {data?.registrationPolicy === "open"
                      ? "首次加入可在身份服务注册账号，验证后自动进入大堂。"
                      : data?.registrationPolicy === "invite_only"
                        ? "首次加入请填写邀请码，再用身份服务账号登录。已有成员直接登录。"
                        : "仅已有成员可登录。"}
                  </p>
                  {data?.registrationPolicy === "invite_only" && (
                    <Input
                      type="password"
                      autoComplete="off"
                      aria-label="邀请代码"
                      placeholder="首次加入时填写邀请代码"
                      value={invite}
                      onChange={(e) => setInvite(e.target.value)}
                    />
                  )}
                  <Button
                    className="w-full"
                    disabled={!data || busy || window.top !== window}
                    onClick={() => void loginWeb()}
                  >
                    {data?.registrationPolicy === "open" ? "登录或注册" : "前往身份服务登录"}
                  </Button>
                </CardContent>
              </Card>
            </>
          )}
        </div>
      </div>
    </main>
  );
}
