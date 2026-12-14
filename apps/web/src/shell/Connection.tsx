import type { InstanceProfile } from "@daydream/contracts";
import {
  type SafeConnectionSnapshot,
  nativeHost,
  validateDistinctHttpsServices,
} from "@daydream/sdk/host";
import { Button, Card, CardContent, CardHeader, CardTitle, Input, toast } from "@daydream/ui";
import {
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
} from "@fluentui/react-components";
import { useEffect, useState } from "react";

const names = { platform: "平台", git: "Git", auth: "身份源" };
type HttpWarningEntry = { label: string; url: string };
type PendingHttpSave = {
  generation: number;
  profile: InstanceProfile;
  entries: HttpWarningEntry[];
};
type DismissedHttp = { key: string; generation: number };

function isHttpUrl(raw: string) {
  try {
    return new URL(raw).protocol === "http:";
  } catch {
    return false;
  }
}

function insecureServices(profile: Pick<InstanceProfile, "services" | "oidcIssuerUrl">) {
  const targets: [string, string][] = [
    [names.platform, profile.services.platformOrigin],
    [names.git, profile.services.gitOrigin],
    [names.auth, profile.services.authOrigin],
    ["OIDC 发行者", profile.oidcIssuerUrl],
  ];
  return targets
    .filter(([, url]) => isHttpUrl(url))
    .map(([label, url]): HttpWarningEntry => ({ label, url }));
}

function profileKey(profile: InstanceProfile) {
  return JSON.stringify([
    profile.instanceId,
    profile.services.platformOrigin,
    profile.services.gitOrigin,
    profile.services.authOrigin,
    profile.oidcIssuerUrl,
  ]);
}

const confirmedHttpStorageKey = "daydream.confirmed-http.v1";
const confirmedHttpFallback = new Set<string>();

function storedConfirmedHttp() {
  try {
    if (typeof window === "undefined") return { values: [] as string[], available: false };
    const raw = window.localStorage.getItem(confirmedHttpStorageKey);
    if (!raw) return { values: [] as string[], available: true };
    const parsed: unknown = JSON.parse(raw);
    return {
      values: Array.isArray(parsed)
        ? parsed.filter((value): value is string => typeof value === "string")
        : [],
      available: true,
    };
  } catch {
    return { values: [] as string[], available: false };
  }
}

function isHttpConfirmed(profile: InstanceProfile) {
  const key = profileKey(profile);
  return confirmedHttpFallback.has(key) || storedConfirmedHttp().values.includes(key);
}

function rememberHttpConfirmation(profile: InstanceProfile) {
  const key = profileKey(profile);
  const stored = storedConfirmedHttp();
  if (!stored.available) {
    confirmedHttpFallback.add(key);
    return;
  }
  try {
    const values = [...new Set([...stored.values, key])].slice(-32);
    window.localStorage.setItem(confirmedHttpStorageKey, JSON.stringify(values));
  } catch {
    confirmedHttpFallback.add(key);
  }
}

export function needsHttpConfirmation(profile: InstanceProfile) {
  return insecureServices(profile).length > 0 && !isHttpConfirmed(profile);
}

export function Connection({
  signedIn = false,
  onHttpConfirmed,
}: {
  signedIn?: boolean;
  onHttpConfirmed?: () => void;
}) {
  const host = nativeHost();
  const [snapshot, setSnapshot] = useState<SafeConnectionSnapshot>();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState("");
  const [repo, setRepo] = useState("");
  const [slug, setSlug] = useState("");
  const [dir, setDir] = useState("");
  const [expires, setExpires] = useState("");
  const [pendingHttp, setPendingHttp] = useState<PendingHttpSave | null>(null);
  const [confirmedHttp, setConfirmedHttp] = useState("");
  const [dismissedHttp, setDismissedHttp] = useState<DismissedHttp | null>(null);
  const generation = snapshot?.connectionGeneration;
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
    setPendingHttp((pending) => (pending && pending.generation !== generation ? null : pending));
    setDismissedHttp((dismissed) =>
      dismissed && dismissed.generation !== generation ? null : dismissed,
    );
    setConfirmedHttp("");
  }, [generation]);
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
  const oldHttpEntries = insecureServices(profile);
  const oldHttpKey = profileKey(profile);
  const oldHttpUnconfirmed =
    oldHttpEntries.length > 0 && confirmedHttp !== oldHttpKey && !isHttpConfirmed(profile);
  const oldHttpWarningOpen =
    oldHttpUnconfirmed &&
    !busy &&
    !(dismissedHttp && dismissedHttp.key === oldHttpKey && dismissedHttp.generation === g);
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
      if (
        code === "INVALID_INSTANCE_TOPOLOGY" ||
        (e instanceof Error && e.message === "INVALID_INSTANCE_TOPOLOGY")
      ) {
        toast.error("服务地址格式无效，请填写有效的 HTTP 或 HTTPS URL");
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
  const warning = pendingHttp
    ? {
        title: "确认保存 HTTP 服务地址？",
        entries: pendingHttp.entries,
        confirmLabel: "确认并保存",
        onCancel: () => setPendingHttp(null),
        onConfirm: () => {
          if (pendingHttp.generation !== g) {
            setPendingHttp(null);
            return;
          }
          setPendingHttp(null);
          rememberHttpConfirmation(pendingHttp.profile);
          setConfirmedHttp(profileKey(pendingHttp.profile));
          void run(async () => {
            const saved: SafeConnectionSnapshot | undefined = await host.saveInstanceProfile(
              pendingHttp.generation,
              pendingHttp.profile,
            );
            if (saved)
              setSnapshot((previous) =>
                previous && previous.connectionGeneration > saved.connectionGeneration
                  ? previous
                  : saved,
              );
          });
        },
      }
    : oldHttpWarningOpen
      ? {
          title: "确认使用 HTTP 服务？",
          entries: oldHttpEntries,
          confirmLabel: "确认使用 HTTP",
          onCancel: () => setDismissedHttp({ key: oldHttpKey, generation: g }),
          onConfirm: () => {
            rememberHttpConfirmation(profile);
            setConfirmedHttp(oldHttpKey);
            onHttpConfirmed?.();
          },
        }
      : null;
  return (
    <>
      {warning && (
        <Dialog
          open
          modalType="alert"
          onOpenChange={(_: unknown, data: { open: boolean }) => {
            if (!data.open) warning.onCancel();
          }}
        >
          <DialogSurface>
            <DialogBody>
              <DialogTitle>{warning.title}</DialogTitle>
              <DialogContent>
                <p>以下服务地址使用未加密的 HTTP：</p>
                <ul>
                  {warning.entries.map((entry) => (
                    <li key={entry.label} className="break-all">
                      {entry.label}：{entry.url}
                    </li>
                  ))}
                </ul>
                <p>
                  HTTP 流量可能被窃听或篡改。请确认你信任该服务器与网络后再继续，建议改用 HTTPS。
                </p>
              </DialogContent>
              <DialogActions>
                <Button type="button" variant="outline" onClick={warning.onCancel}>
                  取消
                </Button>
                <Button type="button" onClick={warning.onConfirm}>
                  {warning.confirmLabel}
                </Button>
              </DialogActions>
            </DialogBody>
          </DialogSurface>
        </Dialog>
      )}
      <Card>
        <CardHeader>
          <CardTitle>{profile.displayName || "配置实例"}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          {oldHttpUnconfirmed && !oldHttpWarningOpen && (
            <div role="alert" className="space-y-2 rounded-md bg-secondary p-3">
              <p>当前配置使用未加密的 HTTP 服务地址，确认风险后才能继续使用：</p>
              <ul>
                {oldHttpEntries.map((entry) => (
                  <li key={entry.label} className="break-all">
                    {entry.label}：{entry.url}
                  </li>
                ))}
              </ul>
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => setDismissedHttp(null)}
              >
                查看 HTTP 风险并确认
              </Button>
            </div>
          )}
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
                    disabled={busy || oldHttpUnconfirmed}
                    onClick={() =>
                      run(() => host.openNativeSecretHeaderEditor(g, instanceId, service))
                    }
                  >
                    {profile.hasCustomHeaders?.[service] ? "管理" : "设置"}
                    {names[service]}网关凭据
                  </Button>
                </div>
              ))}
              {profile.hasCustomHeaders?.auth && (
                <p className="text-muted-foreground">
                  身份源网关凭据会由客户端用于登录请求，可在客户端内完成登录。
                </p>
              )}
              {!signedIn && (
                <Button
                  type="button"
                  disabled={busy || oldHttpUnconfirmed}
                  onClick={() => run(() => host.startOidcLogin(instanceId, g))}
                >
                  使用系统浏览器登录
                </Button>
              )}
              {!signedIn && (
                <Button
                  type="button"
                  variant="outline"
                  disabled={busy || oldHttpUnconfirmed}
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
                  const oidcIssuerUrl = value("issuer");
                  validateDistinctHttpsServices(services, oidcIssuerUrl);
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
                  const next: InstanceProfile = {
                    instanceId: value("id"),
                    displayName: value("name"),
                    services,
                    oidcIssuerUrl,
                    catalogRootPublicKeys: [
                      { kid: value("kid"), publicKeyBase64: key, sha256Fingerprint },
                    ],
                  };
                  const entries = insecureServices(next);
                  if (entries.length > 0) {
                    setPendingHttp({ generation: g, profile: next, entries });
                    return;
                  }
                  await host.saveInstanceProfile(g, next);
                });
              }}
            >
              <p className="text-muted-foreground">
                服务地址支持 HTTP 或 HTTPS、路径前缀、内网与 IP 地址；使用 HTTP 将在保存前确认风险。
              </p>
              {(
                [
                  ["id", "实例 ID", instanceId],
                  ["name", "实例名称", profile.displayName],
                  ["platform", "平台服务 URL", profile.services.platformOrigin],
                  ["git", "Git 服务 URL", profile.services.gitOrigin],
                  ["auth", "身份源服务 URL", profile.services.authOrigin],
                  ["issuer", "OIDC 发行者 URL", profile.oidcIssuerUrl],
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
                    disabled={busy || oldHttpUnconfirmed || !slug}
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
                    disabled={busy || oldHttpUnconfirmed}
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
                      disabled={busy || oldHttpUnconfirmed}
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
                      disabled={busy || oldHttpUnconfirmed}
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
    </>
  );
}
