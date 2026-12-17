import type {
  AppChannel,
  CatalogRootKeyPin,
  CurrentUserDto,
  InstanceServiceOrigins,
  RegistrationPolicy,
} from "@daydream/contracts";
import { apiFetch, nativeHost } from "@daydream/sdk/host";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Connection, loginErrorMessage } from "./Connection.js";
import { EntryForm, EntryStatus, MoonGate, registrationFrom } from "./MoonGate.js";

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
  const { data, error, refetch, isFetching } = useServices();
  const [register, setRegister] = useState(false);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [problem, setProblem] = useState(() => {
    const result = new URLSearchParams(location.search).get("login");
    return result === "invite"
      ? "此账号尚未加入，请先完成受邀注册。"
      : result === "retry"
        ? "身份验证未完成，请重试。"
        : "";
  });
  if (nativeHost()) return <Connection />;
  return (
    <MoonGate>
      {!data ? (
        isFetching ? (
          <EntryStatus>正在连接酒店…</EntryStatus>
        ) : (
          <>
            <p role="alert">{error ? "无法读取服务器配置，请检查网络。" : "暂时无法连接。"}</p>
            <button type="button" className="moon-action" onClick={() => void refetch()}>
              重新连接
            </button>
          </>
        )
      ) : (
        <>
          <EntryForm
            feedback={
              (problem || done || busy) && (
                <>
                  {problem && <p role="alert">{problem}</p>}
                  {done && (
                    <output className="moon-success">
                      注册成功。请使用刚设置的邮箱和密码登录。
                    </output>
                  )}
                  {busy && (
                    <EntryStatus>{register ? "正在创建账号…" : "正在前往身份验证…"}</EntryStatus>
                  )}
                </>
              )
            }
            register={register}
            busy={busy}
            canSubmit={window.top === window}
            inviteAvailable={data.registrationPolicy === "invite_only"}
            change={(value) => {
              setRegister(value);
              setProblem("");
              setDone(false);
            }}
            address={
              <div className="moon-origin">
                <span>当前服务器</span>
                <strong>{new URL(data.services.platformOrigin).host}</strong>
              </div>
            }
            primary={data.registrationPolicy === "open" ? "登录或注册" : "登录"}
            submit={async (element) => {
              if (busy || window.top !== window) return;
              setBusy(true);
              setProblem("");
              try {
                if (!register) {
                  location.assign("/api/v1/auth/oidc/login");
                  return;
                }
                await apiFetch("/api/v1/auth/invite-registration", {
                  method: "POST",
                  body: JSON.stringify(registrationFrom(element)),
                });
                setDone(true);
                setRegister(false);
              } catch (e) {
                setProblem(loginErrorMessage(e));
              }
              setBusy(false);
            }}
          />
        </>
      )}
    </MoonGate>
  );
}
