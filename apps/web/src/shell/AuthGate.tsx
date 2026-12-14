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

export function ServiceOrigins() {
  const { data, error } = useServices();
  if (!data)
    return (
      <output className="block text-xs text-muted-foreground">
        {error ? "无法验证实例服务地址" : "正在核对服务地址…"}
      </output>
    );
  const native = Boolean(nativeHost());
  const pins = data.catalogRootPublicKeys ?? [];
  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle>实例服务</CardTitle>
          {data.channel && (
            <Badge variant={data.channel === "preview" ? "accent" : "secondary"}>
              {data.channel === "preview" ? "Preview" : "Stable"}
            </Badge>
          )}
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 break-all text-xs">
          {native && (
            <>
              <dt>实例 ID</dt>
              <dd>{data.instanceId || "尚未配置"}</dd>
            </>
          )}
          <dt>平台</dt>
          <dd>{data.services.platformOrigin || "尚未配置"}</dd>
          <dt>代码托管</dt>
          <dd>{data.services.gitOrigin || "尚未配置"}</dd>
          <dt>身份服务</dt>
          <dd>{data.services.authOrigin || "尚未配置"}</dd>
          <dt>OIDC 签发者</dt>
          <dd>{data.oidcIssuerUrl || "尚未配置"}</dd>
        </dl>
        {native && (
          <div className="space-y-1 text-xs">
            <div className="font-medium">目录公钥指纹</div>
            {pins.length === 0 ? (
              <p className="text-muted-foreground">尚未配置</p>
            ) : (
              <ul className="space-y-1">
                {pins.map((pin) => (
                  <li key={`${pin.kid}-${pin.sha256Fingerprint}`} className="break-all font-mono">
                    {pin.kid} · {pin.sha256Fingerprint}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
        {native && (data.channel || data.appVersion) && (
          <p className="text-xs text-muted-foreground">
            客户端通道：
            {data.channel === "preview"
              ? "Preview"
              : data.channel === "stable"
                ? "Stable"
                : "未标注"}
            {data.appVersion ? ` · 版本 ${data.appVersion}` : ""}
          </p>
        )}
      </CardContent>
    </Card>
  );
}

export function AuthGate(_props: { onAuthenticated: (user: CurrentUserDto) => void }) {
  const { data, error } = useServices();
  const host = nativeHost();
  const [invite, setInvite] = useState("");
  const [busy, setBusy] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);

  async function loginWeb() {
    if (!data || busy) return;
    if (window.top !== window) return;
    setBusy(true);
    location.assign(
      `/api/v1/auth/oidc/login${invite ? `?invite=${encodeURIComponent(invite.trim())}` : ""}`,
    );
  }

  const channel = data?.channel;
  return (
    <main className="mx-auto flex min-h-dvh w-full max-w-2xl flex-col justify-center gap-4 px-4 py-8">
      <header className="flex flex-col items-center gap-2 text-center">
        <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-primary text-primary-foreground">
          <DaydreamBrandIcon size={24} />
        </div>
        <div className="flex flex-wrap items-center justify-center gap-2">
          <h1 className="text-xl font-semibold tracking-[-0.02em]">Daydream Hotel</h1>
          {channel === "preview" && <Badge variant="accent">Preview</Badge>}
        </div>
        <p className="text-sm text-muted-foreground">自托管小程序平台 · 成员登录</p>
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
          <ServiceOrigins />
        </>
      ) : (
        <>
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
                disabled={!data || busy || window.top !== window}
                onClick={() => void loginWeb()}
              >
                前往身份服务登录
              </Button>
            </CardContent>
          </Card>
          <ServiceOrigins />
        </>
      )}
    </main>
  );
}
