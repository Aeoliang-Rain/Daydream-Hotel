import {
  type SafeConnectionSnapshot,
  nativeHost,
  validateDistinctHttpsServices,
} from "@daydream/sdk/host";
import { Button, Card, CardContent, CardHeader, CardTitle, Input, toast } from "@daydream/ui";
import { useEffect, useState } from "react";

export function Connection({ signedIn = false }: { signedIn?: boolean }) {
  const host = nativeHost();
  const [snapshot, setSnapshot] = useState<SafeConnectionSnapshot>();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState("");
  const [repo, setRepo] = useState("");
  const [slug, setSlug] = useState("");
  const [dir, setDir] = useState("");
  const [expires, setExpires] = useState("");
  useEffect(() => {
    let alive = true;
    host
      ?.getConnectionSnapshot()
      .then((value) => {
        if (alive)
          setSnapshot((previous) =>
            previous && previous.connectionGeneration > value.connectionGeneration
              ? previous
              : value,
          );
      })
      .catch(() => toast.error("无法读取连接配置"));
    return () => {
      alive = false;
    };
  }, [host]);
  useEffect(() => {
    if (!expires) return;
    const timer = setTimeout(
      () => {
        setResult("");
        setExpires("");
      },
      Math.max(0, Date.parse(expires) - Date.now()),
    );
    return () => clearTimeout(timer);
  }, [expires]);
  if (!host || !snapshot) return null;
  const { profile, instanceId, connectionGeneration: g } = snapshot;
  const pin = profile.catalogRootPublicKeys[0];
  const run = async (fn: () => Promise<unknown>) => {
    if (busy) return;
    setBusy(true);
    setResult("");
    try {
      await fn();
    } catch (e) {
      const code = (e as { code?: string })?.code;
      if (code === "LOGOUT_UNCONFIRMED") {
        toast.error("本机已退出，服务端注销未确认，请重试");
        return;
      }
      if (code === "DESKTOP_REPOSITORY_REQUIRED") {
        toast.error("此实例需要 Git 网关凭据，请在 Windows 客户端的独立仓库窗口中打开。");
        return;
      }
      toast.error(
        code === "CONNECTION_CHANGED"
          ? "连接已变更，请重试"
          : "操作未完成，请检查实例配置、系统凭据库和网络",
      );
    } finally {
      setBusy(false);
    }
  };
  const names = { platform: "平台", git: "Git", auth: "身份源" };
  const authBlocked = profile.hasCustomHeaders?.auth;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{profile.displayName || "配置实例"}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {instanceId && (
          <div className="space-y-2">
            {(["platform", "git", "auth"] as const).map((service) => (
              <div key={service} className="flex flex-wrap items-center justify-between gap-2">
                <span className="break-all">
                  {names[service]} · {profile.services[`${service}Origin`]}
                </span>
                <Button
                  variant="outline"
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    run(() => host.openNativeSecretHeaderEditor(g, instanceId, service))
                  }
                >
                  {profile.hasCustomHeaders?.[service] ? "管理" : "设置"}
                  {names[service]}网关凭据
                </Button>
              </div>
            ))}
            {authBlocked && (
              <p role="alert">身份源要求自定义请求头，系统浏览器无法附加。请更改网关配置后登录。</p>
            )}
            {!signedIn && (
              <Button
                type="button"
                disabled={busy || authBlocked}
                onClick={() => run(() => host.startOidcLogin(instanceId, g))}
              >
                使用系统浏览器登录
              </Button>
            )}
            {!signedIn && (
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() =>
                  run(async () => {
                    await host.logout(g);
                    toast.success("已完成本机清理");
                  })
                }
              >
                重试注销和本机清理
              </Button>
            )}
          </div>
        )}
        <details open={!instanceId}>
          <summary>添加、更新或切换实例</summary>
          <form
            className="space-y-2 pt-2"
            onSubmit={(event) => {
              event.preventDefault();
              const data = new FormData(event.currentTarget);
              const value = (k: string) => String(data.get(k) ?? "").trim();
              void run(async () => {
                const services = {
                  platformOrigin: value("platform"),
                  gitOrigin: value("git"),
                  authOrigin: value("auth"),
                };
                validateDistinctHttpsServices(services, value("issuer"));
                const key = value("key");
                const sha256Fingerprint = Array.from(
                  new Uint8Array(
                    await crypto.subtle.digest(
                      "SHA-256",
                      Uint8Array.from(atob(key), (c) => c.charCodeAt(0)),
                    ),
                  ),
                  (b) => b.toString(16).padStart(2, "0"),
                ).join("");
                if (sha256Fingerprint !== value("pin")) {
                  toast.error("目录公钥与可信指纹不符");
                  return;
                }
                await host.saveInstanceProfile(g, {
                  instanceId: value("id"),
                  displayName: value("name"),
                  services,
                  oidcIssuerUrl: value("issuer"),
                  catalogRootPublicKeys: [
                    { kid: value("kid"), publicKeyBase64: key, sha256Fingerprint },
                  ],
                });
              });
            }}
          >
            {(
              [
                ["id", "实例 ID", instanceId],
                ["name", "实例名称", profile.displayName],
                ["platform", "平台 HTTPS 源", profile.services.platformOrigin],
                ["git", "Git HTTPS 源", profile.services.gitOrigin],
                ["auth", "身份 HTTPS 源", profile.services.authOrigin],
                ["issuer", "完整发行者 URL（含尾斜杠）", profile.oidcIssuerUrl],
                ["kid", "目录密钥 ID", pin?.kid],
                ["key", "目录公钥（Base64）", pin?.publicKeyBase64],
                ["pin", "从可信渠道核对的 SHA-256 指纹", pin?.sha256Fingerprint],
              ] as const
            ).map(([key, label, value]) => (
              <label htmlFor={key} key={key} className="block">
                {label}
                <Input id={key} name={key} required defaultValue={value} />
              </label>
            ))}
            <p>更改配置会结束当前会话。</p>
            <Button disabled={busy} type="submit">
              保存并连接
            </Button>
            <Button
              variant="outline"
              disabled={busy}
              type="button"
              onClick={(e) => {
                const form = e.currentTarget.form;
                if (form)
                  void run(() => host.switchInstance(String(new FormData(form).get("id")), g));
              }}
            >
              按 ID 切换
            </Button>
          </form>
        </details>
        {signedIn && (
          <details>
            <summary>小程序开发</summary>
            <div className="mt-3 space-y-2">
              <Input
                aria-label="小程序标识"
                placeholder="hello-app"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
              />
              <Input
                aria-label="仓库父目录"
                placeholder="留空使用应用专属目录"
                value={dir}
                onChange={(e) => setDir(e.target.value)}
              />
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  disabled={busy || !slug}
                  onClick={() =>
                    run(async () => {
                      const v = await host.createAndCloneMiniAppRepo(g, slug, dir);
                      setExpires("");
                      setRepo(v.immutableRepoId);
                      setResult(v.worktreePath);
                    })
                  }
                >
                  创建并克隆
                </Button>
                <Button
                  variant="outline"
                  type="button"
                  disabled={busy}
                  onClick={() => run(() => host.openIsolatedRepoWindow(g))}
                >
                  打开仓库
                </Button>
                {(["new-miniapp", "wasi-worker"] as const).map((k) => (
                  <Button
                    key={k}
                    variant="outline"
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      run(async () => setResult(await host.generateZeroSecretAiPrompt(g, k)))
                    }
                  >
                    {k} 提示词
                  </Button>
                ))}
              </div>
              {repo && (
                <>
                  <p>
                    回环代理仅供本机同账户使用。写入仅允许 feat/
                    分支，限一次操作。退出登录将关闭代理。
                  </p>
                  <Button
                    type="button"
                    variant="outline"
                    disabled={busy}
                    onClick={() =>
                      run(async () => {
                        const v = await host.enableLoopbackGitRelay(g, repo, "read");
                        setExpires(v.expiresAt);
                        setResult(v.loopbackUrl);
                      })
                    }
                  >
                    开启临时只读代理
                  </Button>
                  <Button
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      run(async () => {
                        const v = await host.enableLoopbackGitRelay(
                          g,
                          repo,
                          "write",
                          "refs/heads/feat/",
                        );
                        setExpires(v.expiresAt);
                        setResult(v.loopbackUrl);
                      })
                    }
                  >
                    开启临时写入代理
                  </Button>
                </>
              )}
              {result && <output className="block break-all select-all">{result}</output>}
            </div>
          </details>
        )}
      </CardContent>
    </Card>
  );
}
