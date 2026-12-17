import type { CatalogRootKeyPin, InstanceProbeResult } from "@daydream/contracts";
import { type SafeConnectionSnapshot, nativeHost } from "@daydream/sdk/host";
import {
  AppIconContainer,
  Badge,
  Button,
  Card,
  CardDescription,
  CardTitle,
  Field,
  Input,
  MessageBar,
  MessageBarActions,
  MessageBarBody,
  MessageBarTitle,
  Skeleton,
  Spinner,
  Tab,
  TabList,
} from "@daydream/ui";
import {
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
} from "@fluentui/react-components";
import {
  ArrowUpRightRegular as ArrowUpRight,
  BookmarkRegular as Bookmark,
  CompassNorthwestRegular as Compass,
  SearchRegular as Search,
  ShieldCheckmarkRegular as ShieldCheck,
} from "@fluentui/react-icons";
import { type FormEvent, useEffect, useState } from "react";
import { useNavigate } from "react-router";
import {
  catalogErrorCode,
  currentGrants,
  grantCapabilities,
  resetCatalogTrustAnchor,
} from "./catalog.js";
import { useLobbyMetaQuery, useToggleFavoriteMutation } from "./queries.js";
import { pluginIcon, useLocal, useRegistry } from "./registry.js";
import { useShellStore } from "./store.js";

type RefetchCatalog = () => Promise<unknown>;

function errorCodeOf(error: unknown): string | undefined {
  if (
    error &&
    typeof error === "object" &&
    "code" in error &&
    typeof (error as { code?: unknown }).code === "string"
  ) {
    return (error as { code: string }).code;
  }
  return undefined;
}

function catalogSecurityCode(code: string | undefined, message: string) {
  for (const value of [code, message]) {
    if (
      value === "CATALOG_SIGNATURE_INVALID" ||
      value === "ANCHOR_RESET_REQUIRED" ||
      value === "KEY_PIN_MISMATCH"
    ) {
      return value;
    }
  }
  return undefined;
}

function CatalogDisabledState() {
  const navigate = useNavigate();
  return (
    <Card className="flex flex-col items-center justify-center gap-3 p-8 text-center sm:p-10">
      <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-secondary text-muted-foreground">
        <Compass width={24} height={24} />
      </div>
      <CardTitle>当前实例未启用小程序目录</CardTitle>
      <CardDescription className="block max-w-md leading-relaxed">
        平台管理员可在服务端开启目录服务；开发者也可以在“成员与设置”中导入本地调试包继续体验。
      </CardDescription>
      <Button type="button" variant="outline" onClick={() => navigate("/account")}>
        前往成员与设置
      </Button>
    </Card>
  );
}

function CatalogNetworkError({ onRetry }: { onRetry: () => void }) {
  return (
    <MessageBar intent="warning">
      <MessageBarBody>
        <MessageBarTitle>小程序目录加载失败</MessageBarTitle>
        无法连接目录服务或返回异常，请检查网络与实例连接后重试。
      </MessageBarBody>
      <MessageBarActions>
        <Button type="button" onClick={onRetry}>
          清单加载失败，点击重试
        </Button>
      </MessageBarActions>
    </MessageBar>
  );
}

function CatalogTrustGate({ refetch }: { refetch: RefetchCatalog }) {
  const [host] = useState(() => nativeHost());
  const [snapshot, setSnapshot] = useState<SafeConnectionSnapshot>();
  const [probe, setProbe] = useState<InstanceProbeResult>();
  const [loading, setLoading] = useState(!!host);
  const [probeError, setProbeError] = useState("");
  const [reloadToken, setReloadToken] = useState(0);
  const [manualOpen, setManualOpen] = useState(false);
  const [manualKid, setManualKid] = useState("");
  const [manualPublicKey, setManualPublicKey] = useState("");
  const [manualFingerprint, setManualFingerprint] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState("");

  useEffect(() => {
    if (!host) {
      setLoading(false);
      return;
    }
    const activeHost = host;
    let active = true;
    setLoading(true);
    setProbeError("");
    setProbe(undefined);
    if (reloadToken > 0) {
      setActionError("");
    }
    void (async () => {
      try {
        const nextSnapshot = await activeHost.getConnectionSnapshot();
        if (!active) return;
        setSnapshot(nextSnapshot);
        const result = await activeHost.probeInstance(nextSnapshot.connectionGeneration, {
          entryUrl: nextSnapshot.profile.services.platformOrigin,
          customHeaders: nextSnapshot.profile.customHeaders,
          checkServices: false,
        });
        if (!active) return;
        setProbe(result);
      } catch (error) {
        if (!active) return;
        setProbeError(
          errorCodeOf(error) === "CONNECTION_CHANGED"
            ? "连接已变更，请重新读取目录公钥后再确认。"
            : "无法从当前实例读取目录公钥，请检查网络或手动填写公钥信息。",
        );
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [host, reloadToken]);

  const catalogInfo = probe?.catalog;
  const catalogDisabled = catalogInfo?.enabled === false;
  const probePin = catalogInfo?.enabled ? catalogInfo.rootPublicKey : undefined;
  const sourceOrigin = snapshot?.profile.services.platformOrigin;

  async function trustPin(pin: CatalogRootKeyPin) {
    if (busy) return;
    if (!host) {
      setActionError("当前环境不支持更新目录信任，请在桌面客户端中确认目录公钥。");
      return;
    }
    const activeHost = host;
    setBusy(true);
    setActionError("");
    try {
      const current = snapshot ?? (await activeHost.getConnectionSnapshot());
      if (!snapshot) setSnapshot(current);
      await activeHost.updateCatalogTrustPins(current.connectionGeneration, current.instanceId, [
        pin,
      ]);
      await refetch();
    } catch (error) {
      setActionError(
        errorCodeOf(error) === "CONNECTION_CHANGED"
          ? "连接已变更，请重新读取目录公钥后再确认。"
          : "目录信任更新失败，请确认当前连接后重试。",
      );
    } finally {
      setBusy(false);
    }
  }

  function submitManual(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const pin: CatalogRootKeyPin = {
      kid: manualKid.trim(),
      publicKeyBase64: manualPublicKey.trim(),
      sha256Fingerprint: manualFingerprint.trim(),
    };
    if (!pin.kid || !pin.publicKeyBase64 || !pin.sha256Fingerprint) {
      setActionError("请完整填写 kid、publicKeyBase64 与 sha256Fingerprint");
      return;
    }
    void trustPin(pin);
  }

  function confirmProbePin() {
    if (probePin) void trustPin(probePin);
  }

  const showManualForm = !loading && !catalogDisabled && (manualOpen || !probePin);

  return (
    <Card className="min-w-0 space-y-4 p-5 sm:p-6">
      <div className="flex items-start justify-between gap-3">
        <div className="flex min-w-0 items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-secondary text-accent">
            <ShieldCheck width={20} height={20} />
          </div>
          <div className="min-w-0 space-y-1">
            <CardTitle>确认目录信任公钥</CardTitle>
            <CardDescription className="block leading-relaxed">
              首次连接或尚未固定目录公钥时，需要核对来源实例与指纹后显式确认信任。
            </CardDescription>
          </div>
        </div>
        <Badge variant="outline" className="shrink-0">
          首次信任确认
        </Badge>
      </div>

      {loading ? (
        <div className="flex items-center gap-2 rounded-lg bg-secondary p-3 text-xs text-muted-foreground">
          <Spinner size="tiny" />
          <span>正在从当前实例读取目录公钥…</span>
        </div>
      ) : null}

      {catalogDisabled ? (
        <MessageBar intent="info">
          <MessageBarBody>
            <MessageBarTitle>当前实例未启用小程序目录服务</MessageBarTitle>
            管理员开启目录服务后，可重新读取目录公钥并加载小程序卡片。
          </MessageBarBody>
        </MessageBar>
      ) : null}

      {!loading && !catalogDisabled && probeError ? (
        <MessageBar intent="warning">
          <MessageBarBody>
            <MessageBarTitle>未能自动读取目录公钥</MessageBarTitle>
            {probeError}
          </MessageBarBody>
          <MessageBarActions>
            <Button
              type="button"
              variant="outline"
              onClick={() => setReloadToken((value) => value + 1)}
            >
              重新读取目录公钥
            </Button>
          </MessageBarActions>
        </MessageBar>
      ) : null}

      {!loading && !catalogDisabled && !probePin && !probeError && host ? (
        <MessageBar intent="warning">
          <MessageBarBody>
            <MessageBarTitle>实例未返回目录公钥</MessageBarTitle>
            请重试自动读取，或展开下方表单手动填写公钥信息。
          </MessageBarBody>
        </MessageBar>
      ) : null}

      {!host && !loading ? (
        <MessageBar intent="info">
          <MessageBarBody>
            <MessageBarTitle>当前环境无法自动读取目录公钥</MessageBarTitle>
            请在桌面客户端中完成目录信任确认，或由管理员在实例配置中提供目录根公钥。
          </MessageBarBody>
        </MessageBar>
      ) : null}

      {probePin ? (
        <dl className="space-y-3 rounded-lg bg-secondary p-4 text-xs">
          <div className="space-y-1">
            <dt className="text-muted-foreground">来源实例地址</dt>
            <dd className="break-all font-mono text-foreground">
              {sourceOrigin ?? "等待读取来源地址"}
            </dd>
          </div>
          <div className="space-y-1">
            <dt className="text-muted-foreground">公钥标识 kid</dt>
            <dd className="break-all font-mono text-foreground">{probePin.kid}</dd>
          </div>
          <div className="space-y-1">
            <dt className="text-muted-foreground">SHA-256 指纹</dt>
            <dd className="break-all font-mono text-foreground">{probePin.sha256Fingerprint}</dd>
          </div>
        </dl>
      ) : null}

      {probePin && !manualOpen ? (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" disabled={busy} onClick={confirmProbePin}>
            确认并信任此目录公钥
          </Button>
          <Button type="button" variant="ghost" size="sm" onClick={() => setManualOpen(true)}>
            展开手动填写公钥
          </Button>
        </div>
      ) : null}

      {probePin && manualOpen ? (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="ghost" size="sm" onClick={() => setManualOpen(false)}>
            收起手动填写
          </Button>
        </div>
      ) : null}

      {actionError ? (
        <MessageBar intent="error">
          <MessageBarBody>{actionError}</MessageBarBody>
        </MessageBar>
      ) : null}

      {showManualForm ? (
        <form className="space-y-3 border-t border-border pt-4" onSubmit={submitManual}>
          <div className="space-y-1">
            <CardTitle>手动填写目录公钥</CardTitle>
            <CardDescription className="block">
              仅当自动读取不可用或需要覆盖时使用，请从可信渠道核对完整指纹。
            </CardDescription>
          </div>
          <Field label="密钥标识（kid）">
            <Input
              name="kid"
              aria-label="kid"
              value={manualKid}
              onChange={(_, data) => setManualKid(data.value)}
              placeholder="kid（目录根公钥标识）"
            />
          </Field>
          <Field label="目录公钥（publicKeyBase64）">
            <Input
              name="publicKeyBase64"
              aria-label="publicKeyBase64"
              value={manualPublicKey}
              onChange={(_, data) => setManualPublicKey(data.value)}
              placeholder="publicKeyBase64（Base64 编码的 Ed25519 公钥）"
            />
          </Field>
          <Field label="SHA-256 指纹（sha256Fingerprint）">
            <Input
              name="sha256Fingerprint"
              aria-label="sha256Fingerprint"
              value={manualFingerprint}
              onChange={(_, data) => setManualFingerprint(data.value)}
              placeholder="sha256Fingerprint（64 位小写十六进制指纹）"
            />
          </Field>
          <Button type="submit" disabled={busy}>
            确认并信任此目录公钥
          </Button>
        </form>
      ) : null}
    </Card>
  );
}

function CatalogSecurityBlock({ code, refetch }: { code: string; refetch: RefetchCatalog }) {
  const [host] = useState(() => nativeHost());
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [resetError, setResetError] = useState("");
  const detail =
    code === "ANCHOR_RESET_REQUIRED"
      ? "本机保存的目录信任锚点缺失或已损坏，需要重新核对公钥后才能继续加载。"
      : code === "KEY_PIN_MISMATCH"
        ? "目录公钥与本地已钉扎的信任记录不一致，可能发生了非预期密钥变更。"
        : "请确认当前实例的目录根公钥指纹来自可信渠道，再决定是否重置信任锚点。";

  async function resetAnchor() {
    if (busy || !host) return;
    const activeHost = host;
    setBusy(true);
    setResetError("");
    try {
      const current = await activeHost.getConnectionSnapshot();
      await resetCatalogTrustAnchor(current.instanceId);
      setOpen(false);
      await refetch();
    } catch (error) {
      setResetError(
        errorCodeOf(error) === "CONNECTION_CHANGED"
          ? "连接已变更，请重新读取连接后再试。"
          : "重置目录信任锚点未完成，请稍后重试或前往成员与设置手动处理。",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <MessageBar intent="error">
        <MessageBarBody>
          <MessageBarTitle>目录安全校验未通过，已阻断加载</MessageBarTitle>
          <div className="space-y-1">
            <p>目录签名校验失败或公钥发生非预期变更，已出于安全阻断加载。</p>
            <p>{detail}</p>
            <p className="break-all font-mono text-xs">错误标识：{code}</p>
          </div>
        </MessageBarBody>
        {host ? (
          <MessageBarActions>
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                setResetError("");
                setOpen(true);
              }}
            >
              重新核对并重置目录信任锚点
            </Button>
          </MessageBarActions>
        ) : null}
      </MessageBar>

      {host ? (
        <Dialog
          open={open}
          onOpenChange={(_: unknown, data: { open: boolean }) => {
            if (!busy) setOpen(data.open);
          }}
        >
          <DialogSurface>
            <DialogBody>
              <DialogTitle>重新核对并重置目录信任锚点？</DialogTitle>
              <DialogContent>
                <div className="space-y-2">
                  <p>此操作会清除本机保存的目录信任锚点与目录游标，不会删除任何成员数据。</p>
                  <p>
                    重置后需要重新核对实例公开的目录公钥并显式确认信任，未确认前不会加载目录内容。
                  </p>
                  {resetError ? (
                    <p role="alert" className="text-destructive">
                      {resetError}
                    </p>
                  ) : null}
                </div>
              </DialogContent>
              <DialogActions>
                <Button
                  type="button"
                  variant="outline"
                  disabled={busy}
                  onClick={() => setOpen(false)}
                >
                  取消
                </Button>
                <Button type="button" disabled={busy} onClick={() => void resetAnchor()}>
                  确认重置并重新核对
                </Button>
              </DialogActions>
            </DialogBody>
          </DialogSurface>
        </Dialog>
      ) : null}
    </>
  );
}

export function LobbyView() {
  const registry = useRegistry();
  const MINIAPP_LIST = registry.data?.plugins ?? [];
  const local = useLocal();
  const navigate = useNavigate();
  const { theme, lobbyFilter, searchQuery, setLobbyFilter, setSearchQuery } = useShellStore();
  const isDark = theme === "dark";

  const lobbyMeta = useLobbyMetaQuery();
  const toggleFav = useToggleFavoriteMutation();

  const favorites = lobbyMeta.data?.favorites ?? [];

  const catalogCode = catalogErrorCode(registry.error);
  const errorMessage = registry.error instanceof Error ? registry.error.message : "";
  const securityCode = catalogSecurityCode(catalogCode, errorMessage);

  let catalogStatusText = "正在确认小程序目录状态…";
  if (registry.isLoading || registry.isPending) {
    catalogStatusText = "正在连接并校验小程序目录…";
  } else if (registry.isError) {
    if (catalogCode === "CATALOG_TRUST_UNAVAILABLE") {
      catalogStatusText = "目录信任待确认 · 核对公钥指纹后加载小程序";
    } else if (catalogCode === "CATALOG_DISABLED_ON_SERVER") {
      catalogStatusText = "当前实例未开放目录服务";
    } else if (securityCode) {
      catalogStatusText = "目录安全校验未通过，已阻断加载";
    } else {
      catalogStatusText = "目录暂时无法加载，请检查网络后重试";
    }
  } else if (registry.isSuccess) {
    catalogStatusText = `共收录 ${MINIAPP_LIST.length} 个创意小程序 · 点击卡片直接进入房间`;
  }

  const filteredApps = MINIAPP_LIST.filter((app) => {
    if (lobbyFilter === "pinned" && !favorites.includes(app.slug)) {
      return false;
    }
    const q = searchQuery.trim().toLowerCase();
    if (!q) return true;
    return (
      app.name.toLowerCase().includes(q) ||
      app.description.toLowerCase().includes(q) ||
      app.category.toLowerCase().includes(q) ||
      app.author.toLowerCase().includes(q) ||
      app.roomCode.toLowerCase().includes(q)
    );
  });

  // 在“常用”视图中按用户收藏顺序排序
  const orderedApps =
    lobbyFilter === "pinned"
      ? [...filteredApps].sort((a, b) => favorites.indexOf(a.slug) - favorites.indexOf(b.slug))
      : filteredApps;

  return (
    <div className="dh-lobby min-w-0 space-y-5">
      <div className="dh-page-heading">
        <div className="min-w-0">
          <h1 className="text-lg font-semibold tracking-[-0.020em]">灵感大堂</h1>
          <p className="mt-0.5 text-xs text-muted-foreground tabular-nums">{catalogStatusText}</p>
        </div>
      </div>
      <div className="dh-catalog-tools">
        <Input
          contentBefore={<Search aria-hidden="true" />}
          value={searchQuery}
          onChange={(_, data) => setSearchQuery(data.value)}
          aria-label="搜索小程序、门牌或作者"
          placeholder="搜索小程序、门牌或作者"
          className="sm:w-64"
        />

        <TabList
          aria-label="筛选小程序"
          selectedValue={lobbyFilter}
          onTabSelect={(_, data) => setLobbyFilter(data.value as "all" | "pinned")}
          className="shrink-0"
        >
          <Tab value="all">全部</Tab>
          <Tab value="pinned">常用 ({favorites.length})</Tab>
        </TabList>
      </div>

      {local.enabled && local.boxes.length > 0 ? (
        <div className="flex flex-wrap gap-2">
          {local.boxes.map((b) => (
            <Button
              key={b.item.slug}
              type="button"
              variant="secondary"
              disabled={!!b.clear || !!b.partition.pendingDeletes}
              className="justify-start"
              onClick={() => navigate(`/app/${b.item.slug}?sandbox=1`)}
            >
              开发沙盒 · {b.item.name}
            </Button>
          ))}
        </div>
      ) : null}

      {registry.isLoading || registry.isPending ? (
        <div className="dh-catalog-grid" aria-busy="true" aria-label="正在加载小程序">
          <Skeleton className="h-44 w-full rounded-lg" />
          <Skeleton className="h-44 w-full rounded-lg" />
          <Skeleton className="h-44 w-full rounded-lg" />
          <Skeleton className="h-44 w-full rounded-lg" />
        </div>
      ) : registry.isError ? (
        catalogCode === "CATALOG_TRUST_UNAVAILABLE" ? (
          <CatalogTrustGate refetch={() => registry.refetch()} />
        ) : catalogCode === "CATALOG_DISABLED_ON_SERVER" ? (
          <CatalogDisabledState />
        ) : securityCode ? (
          <CatalogSecurityBlock code={securityCode} refetch={() => registry.refetch()} />
        ) : (
          <CatalogNetworkError
            onRetry={() => {
              void registry.refetch();
            }}
          />
        )
      ) : orderedApps.length === 0 ? (
        <Card className="flex flex-col items-center justify-center gap-2.5 p-8 text-center sm:p-10">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-secondary text-muted-foreground">
            <Compass width={24} height={24} />
          </div>
          <CardTitle>{MINIAPP_LIST.length ? "未找到匹配的小程序" : "暂时没有上架的房间"}</CardTitle>
          <CardDescription className="block max-w-md leading-relaxed">
            {MINIAPP_LIST.length
              ? "尝试清空搜索关键词，或切回「全部」查看所有小程序。"
              : "目录当前为空。可在成员与设置中导入本地调试包，或等待管理员上架新的创意小程序。"}
          </CardDescription>
          {MINIAPP_LIST.length ? (
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                setSearchQuery("");
                setLobbyFilter("all");
              }}
            >
              清空筛选条件
            </Button>
          ) : (
            <Button type="button" variant="outline" onClick={() => navigate("/account")}>
              前往成员与设置
            </Button>
          )}
        </Card>
      ) : (
        <div className="dh-catalog-grid">
          {orderedApps.map((app) => {
            const IconComp = pluginIcon(app);
            const isPinned = favorites.includes(app.slug);

            return (
              <Card
                key={app.slug}
                className={`dh-room group flex min-w-0 flex-col justify-between gap-4 p-4 transition-shadow hover:shadow-[var(--shadow-card-hover)] sm:p-5 ${
                  app.disabled ? "cursor-not-allowed opacity-60" : "cursor-pointer"
                }`}
              >
                <div className="min-w-0 space-y-3">
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-3">
                      <AppIconContainer preset={app.accentPreset} isDark={isDark}>
                        <IconComp size={20} />
                      </AppIconContainer>
                      <div className="min-w-0">
                        <div className="flex min-w-0 items-center gap-2">
                          <h2 className="truncate text-base font-semibold">{app.name}</h2>
                          {app.displayMode === "immersive" && <Badge variant="outline">沉浸</Badge>}
                        </div>
                        <div className="mt-0.5 flex min-w-0 flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                          <span className="truncate">{app.author}</span>
                          <span>·</span>
                          <span>{app.category}</span>
                        </div>
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      <Badge mono>RM-{app.roomCode}</Badge>
                      {/* 收藏与启动操作拥有独立的键盘焦点和触控区域。 */}
                      <button
                        type="button"
                        aria-pressed={isPinned}
                        aria-label={isPinned ? `取消收藏 ${app.name}` : `收藏 ${app.name}`}
                        onClick={(event) => {
                          event.stopPropagation();
                          toggleFav.mutate({ appSlug: app.slug, pinned: !isPinned });
                        }}
                        className={`inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-md transition-colors cursor-pointer ${
                          isPinned ? "text-accent" : "text-muted-foreground hover:text-foreground"
                        }`}
                      >
                        <Bookmark
                          width={15}
                          height={15}
                          fill={isPinned ? "currentColor" : "none"}
                        />
                      </button>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 text-xs empty:hidden">
                    {app.disabledReason && (
                      <output className="text-muted-foreground">{app.disabledReason}</output>
                    )}
                    {[
                      ...app.summaryItem.capabilities.required,
                      ...app.summaryItem.capabilities.optional,
                    ]
                      .filter((c) => c === "wasi.compute" || c === "wasi.vfs")
                      .map((c) => {
                        const id = app.summaryItem.localAppUuid;
                        const selected = currentGrants(id).has(c);
                        return (
                          <Button
                            type="button"
                            key={c}
                            variant="outline"
                            size="sm"
                            className="h-auto min-h-8 rounded-lg px-2.5 py-1 text-xs"
                            aria-pressed={selected}
                            onClick={(event) => {
                              event.stopPropagation();
                              if (!event.nativeEvent.isTrusted) return;
                              const next = new Set(currentGrants(id));
                              if (selected) next.delete(c);
                              else next.add(c);
                              grantCapabilities(id, [...next]);
                              void registry.refetch();
                            }}
                          >
                            {selected ? "撤销" : "允许"}
                            {c === "wasi.compute" ? "计算" : "虚拟目录"}
                          </Button>
                        );
                      })}
                  </div>
                  <p className="break-words text-sm leading-relaxed text-muted-foreground">
                    {app.description}
                  </p>
                </div>

                <div className="flex items-center justify-between gap-2 border-t border-border pt-3">
                  <button
                    type="button"
                    className="dh-open-room inline-flex items-center gap-1 text-sm font-medium text-accent"
                    aria-label={`打开 ${app.name}`}
                    disabled={app.disabled}
                    onClick={() => navigate(`/app/${app.slug}`)}
                  >
                    <span>{app.disabled ? "暂不可用" : "打开"}</span>
                    <ArrowUpRight width={16} height={16} />
                  </button>
                </div>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
