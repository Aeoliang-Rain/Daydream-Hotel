import type {
  CatalogRootKeyPin,
  CustomHeader,
  InstanceProbeResult,
  InstanceProfile,
  ManagedForgeRepoSummary,
  RepoOperationStage,
  ServiceCustomHeaders,
  ServiceProbeState,
  ServiceProbeStatus,
} from "@daydream/contracts";
import {
  type SafeConnectionSnapshot,
  apiFetch,
  nativeHost,
  validateDistinctHttpsServices,
} from "@daydream/sdk/host";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Input,
  Textarea,
  toast,
} from "@daydream/ui";
import {
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Divider,
  Field,
  MessageBar,
  MessageBarBody,
  MessageBarTitle,
  ProgressBar,
  Spinner,
} from "@fluentui/react-components";
import { type FormEvent, useEffect, useRef, useState } from "react";

const names = { platform: "平台", git: "Git", auth: "身份源" };
const SERVICE_KEYS = ["platform", "auth", "git"] as const;
type ServiceKey = (typeof SERVICE_KEYS)[number];
const SERVICE_LABELS: Record<ServiceKey, string> = {
  platform: "平台服务",
  auth: "身份服务",
  git: "代码托管",
};

type HttpWarningEntry = { label: string; url: string };
type PendingHttpSave = {
  generation: number;
  profile: InstanceProfile;
  entries: HttpWarningEntry[];
};
type DismissedHttp = { key: string; generation: number };
type HeaderRow = CustomHeader & { id: string };
type HeaderMap = Record<ServiceKey, HeaderRow[]>;
let headerRowCounter = 0;

function createHeaderRow(name = "", value = ""): HeaderRow {
  headerRowCounter += 1;
  return { id: `header-row-${headerRowCounter}`, name, value };
}
type FormValues = {
  id: string;
  name: string;
  platform: string;
  git: string;
  auth: string;
  issuer: string;
  kid: string;
  key: string;
  pin: string;
};
type RepoProgressState = {
  taskId: string;
  stage: RepoOperationStage;
  message?: string;
  worktreePath?: string;
  immutableRepoId?: string;
};

const EMPTY_FORM: FormValues = {
  id: "",
  name: "",
  platform: "",
  git: "",
  auth: "",
  issuer: "",
  kid: "",
  key: "",
  pin: "",
};

const PROBE_STATUS_LABELS: Record<ServiceProbeState, string> = {
  ok: "连通",
  network_unreachable: "网络不可达",
  tls_error: "TLS 校验失败",
  gateway_rejected: "网关拒绝",
  timeout: "超时",
  invalid_payload: "响应无效",
  unprobed_external_origin: "外部源未自动探测",
};

const REPO_STAGE_LABELS: Record<RepoOperationStage, string> = {
  provisioning: "准备账号",
  creating_remote: "创建远程仓库",
  issuing_credential: "签发临时凭据",
  cloning: "克隆仓库",
  revoking_credential: "回收凭据",
  done: "已完成",
  cancelled: "已取消",
  failed: "失败",
};

const REPO_STAGE_PROGRESS: Record<RepoOperationStage, number> = {
  provisioning: 0.12,
  creating_remote: 0.32,
  issuing_credential: 0.5,
  cloning: 0.72,
  revoking_credential: 0.9,
  done: 1,
  cancelled: 1,
  failed: 1,
};

function isActiveRepoStage(stage: RepoOperationStage) {
  return stage !== "done" && stage !== "cancelled" && stage !== "failed";
}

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

function newerSnapshot(previous: SafeConnectionSnapshot | undefined, next: SafeConnectionSnapshot) {
  return previous && previous.connectionGeneration > next.connectionGeneration ? previous : next;
}

function errorCodeOf(error: unknown): string | undefined {
  if (typeof error === "string") return error;
  if (error && typeof error === "object" && "code" in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "string") return code;
  }
  if (error instanceof Error) {
    const match = /^[A-Z][A-Z0-9_]+$/.exec(error.message);
    if (match) return error.message;
  }
  return undefined;
}

export function loginErrorMessage(error: unknown): string {
  const code = errorCodeOf(error);
  switch (code) {
    case "LOGIN_CANCELLED":
      return "已取消登录";
    case "LOGIN_TIMEOUT":
      return "登录超时，请重试";
    case "OIDC_DISCOVERY_FAILED":
      return "无法读取身份服务配置";
    case "GATEWAY_ERROR":
      return "网关拒绝或上游不可达";
    case "AUTH_FAILED":
      return "身份验证失败";
    case "EXTERNAL_BROWSER_INCOMPATIBLE":
      return "当前身份源配置不支持在客户端内完成登录";
    case "CONNECTION_CHANGED":
      return "连接已变更，请重试";
    default:
      return "登录未完成，请检查实例配置和系统凭据库";
  }
}

function connectionErrorMessage(error: unknown, fallback: string): string {
  const code = errorCodeOf(error);
  switch (code) {
    case "LOGOUT_UNCONFIRMED":
      return "本机已退出，服务端注销未确认，请重试";
    case "SECURE_STORAGE_UNAVAILABLE":
      return "凭据清理未确认，请检查系统凭据库后重试";
    case "DESKTOP_REPOSITORY_REQUIRED":
      return "此实例需要 Git 网关凭据，请在 Windows 客户端的独立仓库窗口中打开。";
    case "INVALID_INSTANCE_TOPOLOGY":
      return "服务地址格式无效，请填写有效的 HTTP 或 HTTPS URL";
    case "CONNECTION_CHANGED":
      return "连接已变更，请重试";
    case "FORBIDDEN":
      return "操作被拒绝，请检查实例配置与目录公钥";
    case "CANCELLED":
      return "操作已取消";
    default:
      return fallback;
  }
}

function repoOperationErrorMessage(error: unknown): string {
  const code = errorCodeOf(error);
  switch (code) {
    case "CANCELLED":
      return "仓库操作已取消";
    case "FORGE_DISABLED":
      return "当前实例未启用代码托管服务";
    case "REPO_ALREADY_EXISTS":
      return "同名仓库已存在，请更换小程序标识";
    case "FORGE_UNAVAILABLE":
      return "代码托管服务暂时不可用，请稍后重试";
    case "DESKTOP_REPOSITORY_REQUIRED":
      return "此实例需要 Git 网关凭据，请在独立仓库窗口中打开";
    case "CONNECTION_CHANGED":
      return "连接已变更，请重试";
    case "UNSUPPORTED":
      return "当前平台不支持该操作，请手动输入仓库父目录";
    case "FORBIDDEN":
      return "操作被拒绝，请检查仓库名称、目录与账号权限";
    case "SECURE_STORAGE_UNAVAILABLE":
      return "系统凭据库不可用，请检查后重试";
    default:
      return "操作未完成，请检查仓库配置、目标目录和网络";
  }
}

function formFromProfile(profile: InstanceProfile): FormValues {
  const pin = profile.catalogRootPublicKeys?.[0];
  return {
    id: profile.instanceId ?? "",
    name: profile.displayName ?? "",
    platform: profile.services?.platformOrigin ?? "",
    git: profile.services?.gitOrigin ?? "",
    auth: profile.services?.authOrigin ?? "",
    issuer: profile.oidcIssuerUrl ?? "",
    kid: pin?.kid ?? "",
    key: pin?.publicKeyBase64 ?? "",
    pin: pin?.sha256Fingerprint ?? "",
  };
}

function cloneHeaders(source?: ServiceCustomHeaders | null): HeaderMap {
  return {
    platform: (source?.platform ?? []).map((header) => createHeaderRow(header.name, header.value)),
    auth: (source?.auth ?? []).map((header) => createHeaderRow(header.name, header.value)),
    git: (source?.git ?? []).map((header) => createHeaderRow(header.name, header.value)),
  };
}

function buildCustomHeaders(
  headers: HeaderMap,
): { headers: ServiceCustomHeaders } | { error: string } {
  const result: ServiceCustomHeaders = { platform: [], auth: [], git: [] };
  for (const service of SERVICE_KEYS) {
    const seen = new Set<string>();
    for (const header of headers[service]) {
      const name = header.name.trim();
      const value = header.value.trim();
      if (!name || !value) {
        return { error: "请填写每个自定义请求头的名称和值，或移除空白请求头" };
      }
      const lower = name.toLowerCase();
      if (seen.has(lower)) {
        return { error: `同一服务内不能重复配置请求头 ${name}` };
      }
      seen.add(lower);
      result[service].push({ name, value });
    }
  }
  return { headers: result };
}

function probeStatusLabel(status: ServiceProbeState) {
  return PROBE_STATUS_LABELS[status] ?? status;
}

function formatRemaining(seconds: number) {
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  return minutes > 0 ? `${minutes} 分 ${rest} 秒` : `${rest} 秒`;
}

function targetWorktreePreview(parent: string, slug: string) {
  const trimmed = parent.trim();
  if (!trimmed) return `应用专属目录 / ${slug}`;
  const normalized = trimmed.replace(/[\\/]+$/, "");
  const separator = trimmed.includes("\\") ? "\\" : "/";
  return `${normalized}${separator}${slug}`;
}

export type ConnectionMode = "onboarding" | "settings" | "developer";

export function Connection({
  signedIn = false,
  mode,
  onHttpConfirmed,
  onLoginError,
}: {
  signedIn?: boolean;
  mode?: ConnectionMode;
  onHttpConfirmed?: () => void;
  onLoginError?: (message: string | null) => void;
}) {
  const resolvedMode = mode ?? (signedIn ? "settings" : "onboarding");
  if (resolvedMode === "developer") return <DeveloperToolsPanel />;
  return (
    <ConnectionSettings
      signedIn={signedIn}
      mode={resolvedMode}
      onHttpConfirmed={onHttpConfirmed}
      onLoginError={onLoginError}
    />
  );
}

function ConnectionSettings({
  signedIn,
  mode,
  onHttpConfirmed,
  onLoginError,
}: {
  signedIn: boolean;
  mode: "onboarding" | "settings";
  onHttpConfirmed?: () => void;
  onLoginError?: (message: string | null) => void;
}) {
  const host = nativeHost();
  const [snapshot, setSnapshot] = useState<SafeConnectionSnapshot>();
  const [loadFailed, setLoadFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [form, setForm] = useState<FormValues>(EMPTY_FORM);
  const [headers, setHeaders] = useState<HeaderMap>(() => cloneHeaders());
  const [showAdvanced, setShowAdvanced] = useState(true);
  const [showHeaders, setShowHeaders] = useState(true);
  const [probeResult, setProbeResult] = useState<InstanceProbeResult | null>(null);
  const [pendingHttp, setPendingHttp] = useState<PendingHttpSave | null>(null);
  const [confirmedHttp, setConfirmedHttp] = useState("");
  const [dismissedHttp, setDismissedHttp] = useState<DismissedHttp | null>(null);

  useEffect(() => {
    if (!host || typeof host.getConnectionSnapshot !== "function") return;
    let alive = true;
    host
      .getConnectionSnapshot()
      .then((value) => {
        if (!alive) return;
        setSnapshot((previous) => newerSnapshot(previous, value));
        setLoadFailed(false);
      })
      .catch(() => {
        if (!alive) return;
        setLoadFailed(true);
        toast.error("无法读取连接配置");
      });
    return () => {
      alive = false;
    };
  }, [host]);

  useEffect(() => {
    if (!snapshot) return;
    setForm(formFromProfile(snapshot.profile));
    setHeaders(cloneHeaders(snapshot.profile.customHeaders));
    setShowAdvanced(!snapshot.instanceId);
    setShowHeaders(true);
    setProbeResult(null);
    setActionError(null);
  }, [snapshot]);

  if (!host) return null;
  if (!snapshot) {
    return loadFailed ? (
      <MessageBar intent="error">
        <MessageBarBody>无法读取当前连接配置，请重新打开客户端后重试。</MessageBarBody>
      </MessageBar>
    ) : (
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <Spinner size="tiny" />
        <span>正在读取连接配置…</span>
      </div>
    );
  }

  const { profile, instanceId, connectionGeneration: generation } = snapshot;
  const pin = profile.catalogRootPublicKeys?.[0];
  const oldHttpEntries = insecureServices(profile);
  const oldHttpKey = profileKey(profile);
  const oldHttpUnconfirmed =
    oldHttpEntries.length > 0 && confirmedHttp !== oldHttpKey && !isHttpConfirmed(profile);
  const oldHttpWarningOpen =
    oldHttpUnconfirmed &&
    !busy &&
    !(dismissedHttp && dismissedHttp.key === oldHttpKey && dismissedHttp.generation === generation);
  const migrationWarnings = [
    ...new Set([...(snapshot.migrationWarnings ?? []), ...(profile.migrationWarnings ?? [])]),
  ];

  function updateForm(field: keyof FormValues, value: string) {
    setForm((previous) => ({ ...previous, [field]: value }) as FormValues);
  }

  function updateHeader(
    service: ServiceKey,
    rowId: string,
    field: "name" | "value",
    value: string,
  ) {
    setHeaders(
      (previous) =>
        ({
          ...previous,
          [service]: previous[service].map((header) => {
            if (header.id !== rowId) return header;
            return field === "name" ? { ...header, name: value } : { ...header, value };
          }),
        }) as HeaderMap,
    );
  }

  function addHeaderRow(service: ServiceKey) {
    setHeaders(
      (previous) =>
        ({
          ...previous,
          [service]: [...previous[service], createHeaderRow()],
        }) as HeaderMap,
    );
  }

  function removeHeaderRow(service: ServiceKey, rowId: string) {
    setHeaders(
      (previous) =>
        ({
          ...previous,
          [service]: previous[service].filter((header) => header.id !== rowId),
        }) as HeaderMap,
    );
  }

  function applyGatewayRoutePreset(service: ServiceKey) {
    setHeaders((previous) => {
      const rows = previous[service];
      const hasRoute = rows.some(
        (header) => header.name.trim().toLowerCase() === "x-gateway-route",
      );
      if (hasRoute) {
        return {
          ...previous,
          [service]: rows.map((header) =>
            header.name.trim().toLowerCase() === "x-gateway-route"
              ? { ...header, name: "X-Gateway-Route", value: service }
              : header,
          ),
        } as HeaderMap;
      }
      return {
        ...previous,
        [service]: [...rows, createHeaderRow("X-Gateway-Route", service)],
      } as HeaderMap;
    });
    setShowHeaders(true);
  }

  function applyProbeResult(result: InstanceProbeResult, entryUrl: string) {
    const discovered = result.discoveredServices;
    const rootPin = result.catalog?.rootPublicKey;
    const clearPin = Boolean(result.catalog && !rootPin);
    const normalizeBase = (value?: string) => value?.trim().replace(/\/+$/, "") ?? "";
    const isSingleOriginMapped =
      Boolean(entryUrl) &&
      Boolean(discovered) &&
      discovered?.platformOrigin === discovered?.authOrigin &&
      discovered?.authOrigin === discovered?.gitOrigin &&
      normalizeBase(entryUrl) !== normalizeBase(discovered?.platformOrigin);
    setForm((previous) => ({
      id: result.instanceId ?? previous.id,
      name: previous.name.trim() || result.instanceId || entryUrl || previous.name,
      platform: isSingleOriginMapped
        ? entryUrl
        : (discovered?.platformOrigin ?? (entryUrl || previous.platform)),
      git: isSingleOriginMapped
        ? previous.git.trim() || entryUrl
        : (discovered?.gitOrigin ?? previous.git),
      auth: isSingleOriginMapped
        ? previous.auth.trim() || entryUrl
        : (discovered?.authOrigin ?? previous.auth),
      issuer: result.oidcIssuerUrl ?? previous.issuer,
      kid: rootPin?.kid ?? (clearPin ? "" : previous.kid),
      key: rootPin?.publicKeyBase64 ?? (clearPin ? "" : previous.key),
      pin: rootPin?.sha256Fingerprint ?? (clearPin ? "" : previous.pin),
    }));
  }

  async function saveProfile(next: InstanceProfile, expectedGeneration: number) {
    if (!host || busy) return;
    setBusy(true);
    setActionError(null);
    try {
      const saved = await host.saveInstanceProfile(expectedGeneration, next);
      if (saved) setSnapshot((previous) => newerSnapshot(previous, saved));
      toast.success("实例配置已保存");
    } catch (error) {
      const message = connectionErrorMessage(error, "操作未完成，请检查实例配置、系统凭据库和网络");
      setActionError(message);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const id = form.id.trim();
    const displayName = form.name.trim();
    const services = {
      platformOrigin: form.platform.trim(),
      gitOrigin: form.git.trim(),
      authOrigin: form.auth.trim(),
    };
    const oidcIssuerUrl = form.issuer.trim();
    if (!id) {
      setActionError("请填写实例 ID");
      return;
    }
    if (!displayName) {
      setActionError("请填写实例名称");
      return;
    }
    if (!services.platformOrigin || !services.gitOrigin || !services.authOrigin || !oidcIssuerUrl) {
      setActionError("请完整填写平台、Git、身份服务地址与 OIDC 发行者 URL，或先测试连接并自动发现");
      return;
    }
    try {
      validateDistinctHttpsServices(services, oidcIssuerUrl);
    } catch {
      setActionError("服务地址格式无效，请填写有效的 HTTP 或 HTTPS URL");
      return;
    }
    const built = buildCustomHeaders(headers);
    if ("error" in built) {
      setActionError(built.error);
      return;
    }
    const kid = form.kid.trim();
    const key = form.key.trim();
    const pinValue = form.pin.trim();
    let catalogRootPublicKeys: CatalogRootKeyPin[] = [];
    if (kid || key || pinValue) {
      if (!kid || !key || !pinValue) {
        setActionError("请完整填写目录密钥 ID、公钥与 SHA-256 指纹，或全部留空");
        return;
      }
      let fingerprint: string;
      try {
        const bytes = Uint8Array.from(atob(key), (ch) => ch.charCodeAt(0));
        const digest = await crypto.subtle.digest("SHA-256", bytes);
        fingerprint = Array.from(new Uint8Array(digest), (b) =>
          b.toString(16).padStart(2, "0"),
        ).join("");
      } catch {
        setActionError("目录公钥不是有效的 Base64 编码");
        return;
      }
      if (fingerprint !== pinValue) {
        setActionError("目录公钥与可信指纹不符");
        toast.error("目录公钥与可信指纹不符");
        return;
      }
      catalogRootPublicKeys = [{ kid, publicKeyBase64: key, sha256Fingerprint: fingerprint }];
    }
    const next: InstanceProfile = {
      instanceId: id,
      displayName,
      services,
      oidcIssuerUrl,
      catalogRootPublicKeys,
      customHeaders: built.headers,
    };
    const entries = insecureServices(next);
    if (entries.length > 0) {
      setPendingHttp({ generation, profile: next, entries });
      return;
    }
    await saveProfile(next, generation);
  }

  async function handleProbe() {
    if (!host || busy) return;
    const entryUrl = form.platform.trim();
    if (!entryUrl) {
      setActionError("请先输入入口 URL（平台服务地址）");
      return;
    }
    const built = buildCustomHeaders(headers);
    if ("error" in built) {
      setActionError(built.error);
      return;
    }
    setBusy(true);
    setActionError(null);
    setProbeResult(null);
    try {
      const overrides: { authOrigin?: string; gitOrigin?: string; oidcIssuerUrl?: string } = {};
      if (form.auth.trim()) overrides.authOrigin = form.auth.trim();
      if (form.git.trim()) overrides.gitOrigin = form.git.trim();
      if (form.issuer.trim()) overrides.oidcIssuerUrl = form.issuer.trim();
      const result = await host.probeInstance(generation, {
        entryUrl,
        overrides,
        customHeaders: built.headers,
        checkServices: true,
      });
      setProbeResult(result);
      if (result.ok) {
        applyProbeResult(result, entryUrl);
        toast.success("连接测试完成，已回填发现结果");
      }
    } catch (error) {
      const message = connectionErrorMessage(
        error,
        "连接测试失败，请检查入口 URL、网络与自定义请求头",
      );
      setActionError(message);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  }

  async function handleSwitchById() {
    if (!host || busy) return;
    const id = form.id.trim();
    if (!id) {
      setActionError("请填写要切换的实例 ID");
      return;
    }
    setBusy(true);
    setActionError(null);
    try {
      const saved = await host.switchInstance(id, generation);
      if (saved) setSnapshot((previous) => newerSnapshot(previous, saved));
    } catch (error) {
      const message = connectionErrorMessage(error, "无法切换到指定实例，请检查实例 ID");
      setActionError(message);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  }

  async function handleLogin() {
    if (!host || busy || !instanceId) return;
    setBusy(true);
    setActionError(null);
    onLoginError?.(null);
    try {
      const saved = await host.startOidcLogin(instanceId, generation);
      if (saved) setSnapshot((previous) => newerSnapshot(previous, saved));
    } catch (error) {
      const message = loginErrorMessage(error);
      if (onLoginError) onLoginError(message);
      else setActionError(message);
    } finally {
      setBusy(false);
    }
  }

  async function handleLocalCleanup() {
    if (!host || busy) return;
    setBusy(true);
    setActionError(null);
    try {
      await host.logout(generation);
      toast.success("已完成本机清理");
    } catch (error) {
      const message = connectionErrorMessage(error, "操作未完成，请检查实例配置、系统凭据库和网络");
      setActionError(message);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  }

  const warning = pendingHttp
    ? {
        title: "确认保存 HTTP 服务地址？",
        entries: pendingHttp.entries,
        confirmLabel: "确认并保存",
        onCancel: () => setPendingHttp(null),
        onConfirm: () => {
          if (pendingHttp.generation !== generation) {
            setPendingHttp(null);
            return;
          }
          const nextProfile = pendingHttp.profile;
          const nextGeneration = pendingHttp.generation;
          setPendingHttp(null);
          rememberHttpConfirmation(nextProfile);
          setConfirmedHttp(profileKey(nextProfile));
          void saveProfile(nextProfile, nextGeneration);
        },
      }
    : oldHttpWarningOpen
      ? {
          title: "确认使用 HTTP 服务？",
          entries: oldHttpEntries,
          confirmLabel: "确认使用 HTTP",
          onCancel: () => setDismissedHttp({ key: oldHttpKey, generation }),
          onConfirm: () => {
            rememberHttpConfirmation(profile);
            setConfirmedHttp(oldHttpKey);
            onHttpConfirmed?.();
          },
        }
      : null;

  const probeChecks: { label: string; status?: ServiceProbeStatus }[] = probeResult
    ? [
        { label: "平台", status: probeResult.checks.platform },
        { label: "身份服务", status: probeResult.checks.auth },
        { label: "代码托管", status: probeResult.checks.git },
      ]
    : [];
  const hasUnprobed = probeResult
    ? [probeResult.checks.auth, probeResult.checks.git].some(
        (status) => status?.status === "unprobed_external_origin",
      )
    : false;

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
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <CardTitle>配置实例</CardTitle>
              <Badge variant="secondary">{mode === "settings" ? "连接与实例" : "首次引导"}</Badge>
            </div>
            {profile.displayName && <Badge variant="outline">{profile.displayName}</Badge>}
          </div>
          <CardDescription>
            {instanceId
              ? `当前实例：${profile.displayName || instanceId}`
              : "输入入口 URL，测试连接并自动发现，或手动填写后保存并连接。"}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4 text-sm">
          {migrationWarnings.length > 0 && (
            <MessageBar intent="warning">
              <MessageBarBody>
                <MessageBarTitle>请核对已迁移的自定义请求头</MessageBarTitle>
                <ul className="list-disc space-y-1 pl-4 text-xs">
                  {migrationWarnings.map((item) => (
                    <li key={item} className="break-all">
                      {item}
                    </li>
                  ))}
                </ul>
              </MessageBarBody>
            </MessageBar>
          )}
          {oldHttpUnconfirmed && !oldHttpWarningOpen && (
            <MessageBar intent="warning">
              <MessageBarBody>
                <MessageBarTitle>当前配置使用未加密的 HTTP 服务地址</MessageBarTitle>
                <p>确认风险后才能继续使用：</p>
                <ul className="list-disc space-y-1 pl-4 text-xs">
                  {oldHttpEntries.map((entry) => (
                    <li key={entry.label} className="break-all">
                      {entry.label}：{entry.url}
                    </li>
                  ))}
                </ul>
                <div className="pt-2">
                  <Button
                    type="button"
                    variant="outline"
                    disabled={busy}
                    onClick={() => setDismissedHttp(null)}
                  >
                    查看 HTTP 风险并确认
                  </Button>
                </div>
              </MessageBarBody>
            </MessageBar>
          )}
          {actionError && (
            <MessageBar intent="error">
              <MessageBarBody>{actionError}</MessageBarBody>
            </MessageBar>
          )}
          {instanceId && (
            <div className="space-y-2 rounded-md border border-border bg-secondary/40 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold">当前实例</span>
                <div className="flex flex-wrap items-center gap-2">
                  {snapshot.channel && (
                    <Badge variant="outline">
                      {snapshot.channel === "preview" ? "Preview" : "Stable"}
                    </Badge>
                  )}
                  {snapshot.appVersion && (
                    <Badge variant="secondary">版本 {snapshot.appVersion}</Badge>
                  )}
                </div>
              </div>
              <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
                <dt className="text-muted-foreground">实例 ID</dt>
                <dd className="break-all">{instanceId}</dd>
                <dt className="text-muted-foreground">平台服务</dt>
                <dd className="break-all">{profile.services.platformOrigin}</dd>
                <dt className="text-muted-foreground">代码托管</dt>
                <dd className="break-all">{profile.services.gitOrigin}</dd>
                <dt className="text-muted-foreground">身份服务</dt>
                <dd className="break-all">{profile.services.authOrigin}</dd>
                <dt className="text-muted-foreground">OIDC 签发者</dt>
                <dd className="break-all">{profile.oidcIssuerUrl}</dd>
                <dt className="text-muted-foreground">目录公钥</dt>
                <dd className="break-all">
                  {pin ? `${pin.kid} · ${pin.sha256Fingerprint}` : "尚未配置"}
                </dd>
              </dl>
            </div>
          )}
          {!signedIn && (
            <div className="space-y-3 rounded-md border border-border p-3">
              <div className="space-y-1">
                <h3 className="text-sm font-semibold">应用内登录</h3>
                <p className="text-xs text-muted-foreground">
                  在当前客户端窗口内前往身份服务完成登录，凭据仅保存在系统凭据库。
                </p>
              </div>
              <Button
                type="button"
                disabled={busy || oldHttpUnconfirmed || !instanceId}
                onClick={() => void handleLogin()}
              >
                前往身份服务登录（应用内窗口）
              </Button>
              {!instanceId && (
                <p className="text-xs text-muted-foreground">
                  请先保存并连接一个实例，再前往身份服务登录。
                </p>
              )}
            </div>
          )}
          {!signedIn && instanceId && (
            <div className="space-y-2 rounded-md border border-border bg-secondary/40 p-3">
              <h3 className="text-sm font-semibold">本机凭据</h3>
              <p className="text-xs text-muted-foreground">
                如果本机残留凭据或上次注销未确认，可在此独立重试注销和本机清理，不影响上方登录操作。
              </p>
              <Button
                type="button"
                variant="outline"
                disabled={busy || oldHttpUnconfirmed}
                onClick={() => void handleLocalCleanup()}
              >
                清理本机凭据 / 重试注销
              </Button>
            </div>
          )}
          <form className="space-y-4" onSubmit={(event) => void handleSubmit(event)}>
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold">连接服务器</h3>
                  <p className="text-xs text-muted-foreground">
                    输入入口 URL 后测试连接并自动发现平台、身份服务、代码托管与目录公钥信息。
                  </p>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  disabled={busy || !form.platform.trim()}
                  onClick={() => void handleProbe()}
                >
                  测试连接并自动发现
                </Button>
              </div>
              <div className="space-y-1">
                <label htmlFor="platform" className="block text-xs font-medium">
                  入口 URL（平台服务地址）
                </label>
                <Input
                  id="platform"
                  name="platform"
                  placeholder="https://app.example.com"
                  value={form.platform}
                  onChange={(event) => updateForm("platform", event.target.value)}
                />
              </div>
              {probeResult && (
                <MessageBar intent={probeResult.ok ? "success" : "error"}>
                  <MessageBarBody>
                    <MessageBarTitle>
                      {probeResult.ok ? "连接探测完成" : "连接探测未通过"}
                    </MessageBarTitle>
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      {probeChecks.map(({ label, status }) => (
                        <Badge key={label} variant={status?.status === "ok" ? "accent" : "outline"}>
                          {`${label}：${status ? probeStatusLabel(status.status) : "未检查"}`}
                        </Badge>
                      ))}
                    </div>
                    {hasUnprobed && (
                      <p className="pt-1 text-xs">
                        身份服务或代码托管位于外部源，未自动发起探测。可在下方高级区填写独立地址后重新测试连接。
                      </p>
                    )}
                    {probeResult.ok && probeResult.discoveredServices && (
                      <p className="pt-1 text-xs">
                        已发现服务地址，并自动回填实例 ID、服务地址、OIDC 发行者与目录公钥信息。
                      </p>
                    )}
                    {probeResult.ok && (
                      <p className="pt-1 break-all text-xs">
                        {probeResult.catalog?.rootPublicKey
                          ? `目录根公钥：${probeResult.catalog.rootPublicKey.kid} · ${probeResult.catalog.rootPublicKey.sha256Fingerprint}`
                          : "未发现目录根公钥，可留空目录公钥直接保存并登录。"}
                      </p>
                    )}
                  </MessageBarBody>
                </MessageBar>
              )}
            </div>
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold">自定义请求头</h3>
                  <p className="text-xs text-muted-foreground">
                    URL 高阶额外信息：按服务分组管理不限数量的请求头，可用于同域单入口网关路由。
                  </p>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  aria-expanded={showHeaders}
                  onClick={() => setShowHeaders((value) => !value)}
                >
                  {showHeaders ? "收起自定义请求头" : "展开自定义请求头"}
                </Button>
              </div>
              <div hidden={!showHeaders} className="space-y-3">
                {SERVICE_KEYS.map((service) => (
                  <div
                    key={service}
                    className="space-y-2 rounded-md border border-border bg-secondary/40 p-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold">
                        {SERVICE_LABELS[service]}请求头（{service}）
                      </span>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => applyGatewayRoutePreset(service)}
                        >
                          {`填充 X-Gateway-Route（${service}）`}
                        </Button>
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          onClick={() => addHeaderRow(service)}
                        >
                          添加请求头
                        </Button>
                      </div>
                    </div>
                    {headers[service].length === 0 ? (
                      <p className="text-xs text-muted-foreground">未配置请求头</p>
                    ) : (
                      <div className="space-y-2">
                        {headers[service].map((header) => (
                          <div key={header.id} className="flex flex-wrap items-center gap-2">
                            <div className="min-w-40 flex-1">
                              <Input
                                aria-label={`${SERVICE_LABELS[service]}请求头名称`}
                                placeholder="Header 名称"
                                value={header.name}
                                onChange={(event) =>
                                  updateHeader(service, header.id, "name", event.target.value)
                                }
                              />
                            </div>
                            <div className="min-w-40 flex-1">
                              <Input
                                aria-label={`${SERVICE_LABELS[service]}请求头值`}
                                placeholder="Header 值"
                                value={header.value}
                                onChange={(event) =>
                                  updateHeader(service, header.id, "value", event.target.value)
                                }
                              />
                            </div>
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              onClick={() => removeHeaderRow(service, header.id)}
                            >
                              移除
                            </Button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold">添加、更新或切换实例</h3>
                  <p className="text-xs text-muted-foreground">
                    高级独立地址与目录信任锚点配置；更改配置会结束当前会话。
                  </p>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  aria-expanded={showAdvanced}
                  onClick={() => setShowAdvanced((value) => !value)}
                >
                  {showAdvanced ? "收起高级配置" : "展开高级配置"}
                </Button>
              </div>
              <div hidden={!showAdvanced} className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label htmlFor="id" className="block text-xs font-medium">
                    实例 ID
                  </label>
                  <Input
                    id="id"
                    name="id"
                    value={form.id}
                    onChange={(event) => updateForm("id", event.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="name" className="block text-xs font-medium">
                    实例名称
                  </label>
                  <Input
                    id="name"
                    name="name"
                    value={form.name}
                    onChange={(event) => updateForm("name", event.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="git" className="block text-xs font-medium">
                    Git 服务 URL
                  </label>
                  <Input
                    id="git"
                    name="git"
                    value={form.git}
                    onChange={(event) => updateForm("git", event.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="auth" className="block text-xs font-medium">
                    身份源服务 URL
                  </label>
                  <Input
                    id="auth"
                    name="auth"
                    value={form.auth}
                    onChange={(event) => updateForm("auth", event.target.value)}
                  />
                </div>
                <div className="space-y-1 sm:col-span-2">
                  <label htmlFor="issuer" className="block text-xs font-medium">
                    OIDC 发行者 URL
                  </label>
                  <Input
                    id="issuer"
                    name="issuer"
                    value={form.issuer}
                    onChange={(event) => updateForm("issuer", event.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="kid" className="block text-xs font-medium">
                    目录密钥 ID
                  </label>
                  <Input
                    id="kid"
                    name="kid"
                    value={form.kid}
                    onChange={(event) => updateForm("kid", event.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="key" className="block text-xs font-medium">
                    目录公钥（Base64）
                  </label>
                  <Input
                    id="key"
                    name="key"
                    value={form.key}
                    onChange={(event) => updateForm("key", event.target.value)}
                  />
                </div>
                <div className="space-y-1 sm:col-span-2">
                  <label htmlFor="pin" className="block text-xs font-medium">
                    从可信渠道核对的 SHA-256 指纹
                  </label>
                  <Input
                    id="pin"
                    name="pin"
                    value={form.pin}
                    onChange={(event) => updateForm("pin", event.target.value)}
                  />
                </div>
                <p className="text-xs text-muted-foreground sm:col-span-2">
                  目录公钥可以留空后直接保存并登录；填写时请完整填写密钥 ID、公钥与 SHA-256
                  指纹。服务地址支持 HTTP 或 HTTPS、路径前缀、内网与 IP 地址；使用 HTTP
                  将在保存前确认风险。
                </p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button type="submit" disabled={busy}>
                保存并连接
              </Button>
              <Button
                type="button"
                variant="outline"
                disabled={busy || !form.id.trim()}
                onClick={() => void handleSwitchById()}
              >
                按 ID 切换
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">更改配置会结束当前会话。</p>
          </form>
        </CardContent>
      </Card>
    </>
  );
}

export function DeveloperToolsPanel({ disabled = false }: { disabled?: boolean } = {}) {
  const host = nativeHost();
  const [snapshot, setSnapshot] = useState<SafeConnectionSnapshot>();
  const [snapshotFailed, setSnapshotFailed] = useState(false);
  const [slug, setSlug] = useState("");
  const [dir, setDir] = useState("");
  const [pendingCreate, setPendingCreate] = useState<{ slug: string; dir: string } | null>(null);
  const [creating, setCreating] = useState(false);
  const [cloningId, setCloningId] = useState<string | null>(null);
  const [picking, setPicking] = useState(false);
  const [opening, setOpening] = useState(false);
  const [relayMode, setRelayMode] = useState<"read" | "write" | null>(null);
  const [promptBusy, setPromptBusy] = useState<"new-miniapp" | "wasi-worker" | null>(null);
  const [promptText, setPromptText] = useState("");
  const [promptKind, setPromptKind] = useState<"new-miniapp" | "wasi-worker" | null>(null);
  const [promptCopyStatus, setPromptCopyStatus] = useState<"copied" | "failed" | null>(null);
  const [repoId, setRepoId] = useState("");
  const [loopbackUrl, setLoopbackUrl] = useState("");
  const [expires, setExpires] = useState("");
  const [remainingSeconds, setRemainingSeconds] = useState(0);
  const [progress, setProgress] = useState<RepoProgressState | null>(null);
  const [runningTaskId, setRunningTaskId] = useState<string | null>(null);
  const [canceling, setCanceling] = useState(false);
  const [toolError, setToolError] = useState<string | null>(null);
  const [toolNotice, setToolNotice] = useState<string | null>(null);
  const [repos, setRepos] = useState<ManagedForgeRepoSummary[]>([]);
  const [reposLoading, setReposLoading] = useState(false);
  const [reposFetching, setReposFetching] = useState(false);
  const [reposError, setReposError] = useState<unknown>(null);
  const trackedTaskRef = useRef<string | null>(null);

  useEffect(() => {
    if (!host || typeof host.getConnectionSnapshot !== "function") return;
    let alive = true;
    host
      .getConnectionSnapshot()
      .then((value) => {
        if (!alive) return;
        setSnapshot(value);
        setSnapshotFailed(false);
      })
      .catch(() => {
        if (alive) setSnapshotFailed(true);
      });
    return () => {
      alive = false;
    };
  }, [host]);

  useEffect(() => {
    if (!host || !snapshot || typeof host.apiRequest !== "function") {
      setRepos([]);
      setReposError(null);
      setReposLoading(false);
      setReposFetching(false);
      return;
    }
    let active = true;
    setReposLoading(true);
    setReposFetching(true);
    setReposError(null);
    apiFetch<ManagedForgeRepoSummary[]>("/api/v1/forgejo/repos")
      .then((list) => {
        if (active) setRepos(Array.isArray(list) ? list : []);
      })
      .catch((error) => {
        if (active) setReposError(error);
      })
      .finally(() => {
        if (active) {
          setReposLoading(false);
          setReposFetching(false);
        }
      });
    return () => {
      active = false;
    };
  }, [host, snapshot]);

  useEffect(() => {
    if (!host || !snapshot || typeof host.subscribeHostEvents !== "function") return;
    const expectedGeneration = snapshot.connectionGeneration;
    let subscribed = true;
    let subscriptionId: string | null = null;
    host
      .subscribeHostEvents(expectedGeneration, (event) => {
        if (!subscribed || event.kind !== "repo_op_progress") return;
        if (event.generation !== expectedGeneration) return;
        if (trackedTaskRef.current && event.taskId !== trackedTaskRef.current) return;
        setProgress({
          taskId: event.taskId,
          stage: event.stage,
          message: event.message,
          worktreePath: event.worktreePath,
          immutableRepoId: event.immutableRepoId,
        });
      })
      .then(({ subscriptionId: id }) => {
        if (!subscribed) {
          if (typeof host.unsubscribeHostEvents === "function") {
            void host.unsubscribeHostEvents(id, expectedGeneration).catch(() => {});
          }
          return;
        }
        subscriptionId = id;
      })
      .catch(() => {});
    return () => {
      subscribed = false;
      if (subscriptionId && typeof host.unsubscribeHostEvents === "function") {
        void host.unsubscribeHostEvents(subscriptionId, expectedGeneration).catch(() => {});
      }
    };
  }, [host, snapshot]);

  useEffect(() => {
    if (!expires) {
      setRemainingSeconds(0);
      return;
    }
    const expiry = Date.parse(expires);
    if (Number.isNaN(expiry)) {
      setRemainingSeconds(0);
      return;
    }
    const update = () => {
      const remaining = Math.max(0, Math.ceil((expiry - Date.now()) / 1000));
      setRemainingSeconds(remaining);
      if (remaining <= 0) {
        setLoopbackUrl("");
        setExpires("");
      }
    };
    update();
    const timer = setInterval(update, 1000);
    return () => clearInterval(timer);
  }, [expires]);

  if (!host) return null;

  const profile = snapshot?.profile;
  const instanceId = snapshot?.instanceId ?? "";
  const generation = snapshot?.connectionGeneration;
  const httpUnconfirmed = snapshot ? needsHttpConfirmation(snapshot.profile) : false;
  const actionsDisabled = disabled || !snapshot || httpUnconfirmed || generation === undefined;
  const progressRunning =
    Boolean(runningTaskId) && Boolean(progress && isActiveRepoStage(progress.stage));
  const reposErrorCode = reposError ? errorCodeOf(reposError) : undefined;
  const forgeDisabled = reposErrorCode === "FORGE_DISABLED";

  async function refreshRepos() {
    if (!host || !snapshot || reposFetching || typeof host.apiRequest !== "function") return;
    setReposFetching(true);
    setReposError(null);
    try {
      const list = await apiFetch<ManagedForgeRepoSummary[]>("/api/v1/forgejo/repos");
      setRepos(Array.isArray(list) ? list : []);
    } catch (error) {
      setReposError(error);
    } finally {
      setReposFetching(false);
    }
  }

  function requestCreate() {
    const targetSlug = slug.trim();
    if (!targetSlug) {
      setToolError("请输入小程序标识（slug）");
      return;
    }
    setToolError(null);
    setToolNotice(null);
    setPendingCreate({ slug: targetSlug, dir: dir.trim() });
  }

  async function confirmCreate() {
    if (!host || !snapshot || !pendingCreate || creating || runningTaskId || actionsDisabled)
      return;
    const targetSlug = pendingCreate.slug;
    const targetDir = pendingCreate.dir;
    const taskId = crypto.randomUUID();
    setPendingCreate(null);
    setCreating(true);
    setToolError(null);
    setToolNotice(null);
    trackedTaskRef.current = taskId;
    setRunningTaskId(taskId);
    setProgress({ taskId, stage: "provisioning", message: "正在准备仓库操作" });
    try {
      const result = await host.createAndCloneMiniAppRepo(
        snapshot.connectionGeneration,
        targetSlug,
        targetDir,
        taskId,
      );
      setRepoId(result.immutableRepoId);
      setProgress({
        taskId,
        stage: "done",
        message: "仓库已创建并克隆完成",
        worktreePath: result.worktreePath,
        immutableRepoId: result.immutableRepoId,
      });
      toast.success("仓库已创建并克隆完成");
      void refreshRepos();
    } catch (error) {
      const code = errorCodeOf(error);
      if (code === "CANCELLED") {
        setProgress((previous) =>
          previous && previous.taskId === taskId
            ? { ...previous, stage: "cancelled", message: "仓库操作已取消" }
            : { taskId, stage: "cancelled", message: "仓库操作已取消" },
        );
        toast.info("仓库操作已取消");
      } else {
        const message = repoOperationErrorMessage(error);
        setToolError(message);
        setProgress((previous) =>
          previous && previous.taskId === taskId
            ? { ...previous, stage: "failed", message }
            : { taskId, stage: "failed", message },
        );
        toast.error(message);
      }
    } finally {
      if (trackedTaskRef.current === taskId) trackedTaskRef.current = null;
      setRunningTaskId((current) => (current === taskId ? null : current));
      setCreating(false);
    }
  }

  async function cloneExisting(repo: ManagedForgeRepoSummary) {
    if (!host || !snapshot || cloningId || runningTaskId || actionsDisabled) return;
    const taskId = crypto.randomUUID();
    setCloningId(repo.immutableRepoId);
    setRepoId(repo.immutableRepoId);
    setToolError(null);
    setToolNotice(null);
    setPromptCopyStatus(null);
    trackedTaskRef.current = taskId;
    setRunningTaskId(taskId);
    setProgress({
      taskId,
      stage: "provisioning",
      message: "正在准备仓库操作",
      immutableRepoId: repo.immutableRepoId,
    });
    try {
      const result = await host.cloneExistingMiniAppRepo(
        snapshot.connectionGeneration,
        repo.immutableRepoId,
        dir.trim(),
        taskId,
      );
      setRepoId(result.immutableRepoId);
      setProgress({
        taskId,
        stage: "done",
        message: "仓库已克隆完成",
        worktreePath: result.worktreePath,
        immutableRepoId: result.immutableRepoId,
      });
      toast.success("仓库已克隆到本地目录");
    } catch (error) {
      const code = errorCodeOf(error);
      if (code === "CANCELLED") {
        setProgress((previous) =>
          previous && previous.taskId === taskId
            ? { ...previous, stage: "cancelled", message: "仓库操作已取消" }
            : {
                taskId,
                stage: "cancelled",
                message: "仓库操作已取消",
                immutableRepoId: repo.immutableRepoId,
              },
        );
        toast.info("仓库操作已取消");
      } else {
        const message = repoOperationErrorMessage(error);
        setToolError(message);
        setProgress((previous) =>
          previous && previous.taskId === taskId
            ? { ...previous, stage: "failed", message }
            : {
                taskId,
                stage: "failed",
                message,
                immutableRepoId: repo.immutableRepoId,
              },
        );
        toast.error(message);
      }
    } finally {
      if (trackedTaskRef.current === taskId) trackedTaskRef.current = null;
      setRunningTaskId((current) => (current === taskId ? null : current));
      setCloningId((current) => (current === repo.immutableRepoId ? null : current));
    }
  }

  async function chooseDirectory() {
    if (!host || !snapshot || picking) return;
    setPicking(true);
    setToolError(null);
    setToolNotice(null);
    try {
      const chosen = await host.pickDirectory(
        snapshot.connectionGeneration,
        dir.trim() || undefined,
      );
      if (chosen) setDir(chosen);
    } catch (error) {
      const code = errorCodeOf(error);
      if (code === "UNSUPPORTED") {
        setToolNotice("当前平台不支持系统目录选择器，请手动输入目录。");
      } else {
        const message = repoOperationErrorMessage(error);
        setToolError(message);
        toast.error(message);
      }
    } finally {
      setPicking(false);
    }
  }

  async function openRepoWindow(subpath?: string) {
    if (!host || !snapshot || opening || actionsDisabled) return;
    setOpening(true);
    setToolError(null);
    try {
      if (subpath) {
        await host.openIsolatedRepoWindow(snapshot.connectionGeneration, subpath);
      } else {
        await host.openIsolatedRepoWindow(snapshot.connectionGeneration);
      }
    } catch (error) {
      const message = repoOperationErrorMessage(error);
      setToolError(message);
      toast.error(message);
    } finally {
      setOpening(false);
    }
  }

  async function cancelActiveOperation() {
    if (!host || !snapshot || !runningTaskId || canceling) return;
    setCanceling(true);
    try {
      await host.cancelRepoOperation(snapshot.connectionGeneration, runningTaskId);
      setToolNotice("已请求取消正在进行的仓库操作");
    } catch (error) {
      const message = repoOperationErrorMessage(error);
      setToolError(message);
      toast.error(message);
    } finally {
      setCanceling(false);
    }
  }

  async function enableRelay(mode: "read" | "write") {
    if (!host || !snapshot || relayMode || actionsDisabled || !repoId) return;
    setRelayMode(mode);
    setToolError(null);
    try {
      const result =
        mode === "read"
          ? await host.enableLoopbackGitRelay(snapshot.connectionGeneration, repoId, "read")
          : await host.enableLoopbackGitRelay(
              snapshot.connectionGeneration,
              repoId,
              "write",
              "refs/heads/feat/",
            );
      setLoopbackUrl(result.loopbackUrl);
      setExpires(result.expiresAt);
      toast.success(mode === "read" ? "已开启临时只读代理" : "已开启临时写入代理");
    } catch (error) {
      const message = repoOperationErrorMessage(error);
      setToolError(message);
      toast.error(message);
    } finally {
      setRelayMode(null);
    }
  }

  async function generatePrompt(kind: "new-miniapp" | "wasi-worker") {
    if (!host || !snapshot || promptBusy || actionsDisabled) return;
    setPromptBusy(kind);
    setToolError(null);
    setPromptCopyStatus(null);
    try {
      const text = await host.generateZeroSecretAiPrompt(snapshot.connectionGeneration, kind);
      setPromptText(text);
      setPromptKind(kind);
    } catch (error) {
      const message = repoOperationErrorMessage(error);
      setToolError(message);
      toast.error(message);
    } finally {
      setPromptBusy(null);
    }
  }

  async function copyPrompt() {
    if (!promptText) return;
    try {
      await navigator.clipboard.writeText(promptText);
      setPromptCopyStatus("copied");
      toast.success("提示词已复制");
    } catch {
      setPromptCopyStatus("failed");
      toast.error("复制失败，请检查剪贴板权限");
    }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle>开发者工具</CardTitle>
          <Badge variant="secondary">代码托管与克隆</Badge>
        </div>
        <CardDescription>
          创建或继续克隆小程序仓库、打开独立仓库窗口、开启临时回环 Git 代理，并生成零秘密 AI
          提示词。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        {toolError && (
          <MessageBar intent="error">
            <MessageBarBody>{toolError}</MessageBarBody>
          </MessageBar>
        )}
        {toolNotice && (
          <MessageBar intent="info">
            <MessageBarBody>{toolNotice}</MessageBarBody>
          </MessageBar>
        )}
        {snapshotFailed && !snapshot ? (
          <MessageBar intent="error">
            <MessageBarBody>无法读取当前连接配置，请稍后重试。</MessageBarBody>
          </MessageBar>
        ) : !snapshot ? (
          <div className="flex items-center gap-2 text-xs text-muted-foreground">
            <Spinner size="tiny" />
            <span>正在读取连接配置…</span>
          </div>
        ) : (
          <>
            <div className="space-y-1 rounded-md border border-border bg-secondary/40 p-3 text-xs">
              <div>
                目标实例：
                {profile?.displayName
                  ? `${profile.displayName}（${instanceId}）`
                  : instanceId || "尚未配置"}
              </div>
              <div className="break-all text-muted-foreground">
                平台服务：{profile?.services.platformOrigin || "尚未配置"}
              </div>
            </div>
            {httpUnconfirmed && (
              <MessageBar intent="warning">
                <MessageBarBody>
                  请先确认当前实例的 HTTP 风险后再使用开发者仓库工具。
                </MessageBarBody>
              </MessageBar>
            )}
            {progress && (
              <div className="space-y-2 rounded-md border border-border p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold">{REPO_STAGE_LABELS[progress.stage]}</span>
                  {progressRunning && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={canceling}
                      onClick={() => void cancelActiveOperation()}
                    >
                      取消操作
                    </Button>
                  )}
                </div>
                <ProgressBar
                  value={REPO_STAGE_PROGRESS[progress.stage]}
                  aria-label="仓库操作进度"
                />
                {progress.message && progress.message !== REPO_STAGE_LABELS[progress.stage] && (
                  <p className="text-xs text-muted-foreground">{progress.message}</p>
                )}
                {progress.worktreePath && (
                  <output className="block break-all text-xs select-all">
                    {progress.worktreePath}
                  </output>
                )}
              </div>
            )}
            <div className="space-y-3">
              <div>
                <h3 className="text-sm font-semibold">创建并克隆仓库</h3>
                <p className="text-xs text-muted-foreground">
                  输入小程序标识与仓库父目录，确认后创建远程仓库并克隆到本地。
                </p>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="小程序标识（slug）">
                  <Input
                    aria-label="小程序标识"
                    placeholder="hello-app"
                    value={slug}
                    onChange={(event) => setSlug(event.target.value)}
                  />
                </Field>
                <Field label="仓库父目录">
                  <Input
                    aria-label="仓库父目录"
                    placeholder="留空使用应用专属目录"
                    value={dir}
                    onChange={(event) => setDir(event.target.value)}
                  />
                </Field>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  disabled={picking}
                  onClick={() => void chooseDirectory()}
                >
                  选择目录
                </Button>
                <Button
                  type="button"
                  disabled={creating || !slug.trim() || Boolean(runningTaskId) || actionsDisabled}
                  onClick={requestCreate}
                >
                  创建并克隆仓库
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  disabled={opening || actionsDisabled}
                  onClick={() => void openRepoWindow()}
                >
                  打开代码仓库窗口
                </Button>
              </div>
            </div>
            <Divider />
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold">已有仓库与续传克隆</h3>
                  <p className="text-xs text-muted-foreground">
                    当前账号可访问的小程序仓库；克隆中断后可重新选择目录继续克隆。
                  </p>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={reposFetching || !snapshot}
                  onClick={() => void refreshRepos()}
                >
                  刷新仓库列表
                </Button>
              </div>
              {reposLoading ? (
                <div className="flex items-center gap-2 text-xs text-muted-foreground">
                  <Spinner size="tiny" />
                  <span>正在加载可访问仓库…</span>
                </div>
              ) : forgeDisabled ? (
                <MessageBar intent="info">
                  <MessageBarBody>当前实例未启用代码托管服务</MessageBarBody>
                </MessageBar>
              ) : reposError ? (
                <MessageBar intent="error">
                  <MessageBarBody>无法加载可访问仓库列表，请稍后重试。</MessageBarBody>
                </MessageBar>
              ) : repos.length === 0 ? (
                <p className="text-xs text-muted-foreground">
                  当前账号暂无可访问的仓库，可先创建并克隆新仓库。
                </p>
              ) : (
                <div className="space-y-2">
                  {repos.map((repo) => (
                    <div
                      key={repo.immutableRepoId}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border p-3 text-xs"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium">{repo.slug}</span>
                          <Badge variant="outline">{repo.defaultBranch}</Badge>
                          {repoId === repo.immutableRepoId && (
                            <Badge variant="accent">当前仓库</Badge>
                          )}
                        </div>
                        <div className="truncate font-mono text-muted-foreground">
                          {repo.owner}/{repo.repoName} · #{repo.immutableRepoId}
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          type="button"
                          size="sm"
                          disabled={Boolean(cloningId) || Boolean(runningTaskId) || actionsDisabled}
                          onClick={() => void cloneExisting(repo)}
                        >
                          继续克隆
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={opening || actionsDisabled}
                          onClick={() => void openRepoWindow(`/${repo.owner}/${repo.repoName}`)}
                        >
                          打开仓库
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
            <Divider />
            <div className="space-y-3">
              <div>
                <h3 className="text-sm font-semibold">临时回环 Git 代理</h3>
                <p className="text-xs text-muted-foreground">
                  回环代理仅供本机同账户使用。写入仅允许 feat/
                  分支，限一次操作。退出登录将关闭代理。
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  disabled={Boolean(relayMode) || actionsDisabled || !repoId}
                  onClick={() => void enableRelay("read")}
                >
                  开启临时只读代理
                </Button>
                <Button
                  type="button"
                  disabled={Boolean(relayMode) || actionsDisabled || !repoId}
                  onClick={() => void enableRelay("write")}
                >
                  开启临时写入代理
                </Button>
              </div>
              {!repoId && (
                <p className="text-xs text-muted-foreground">
                  请先创建或继续克隆一个仓库，再开启临时回环 Git 代理。
                </p>
              )}
              {loopbackUrl && (
                <div className="space-y-1 rounded-md border border-border p-3 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant="accent">本机回环代理</Badge>
                    <span className="text-muted-foreground tabular-nums">
                      剩余有效期：{formatRemaining(remainingSeconds)}
                    </span>
                  </div>
                  <output className="block break-all select-all">{loopbackUrl}</output>
                </div>
              )}
            </div>
            <Divider />
            <div className="space-y-3">
              <div>
                <h3 className="text-sm font-semibold">零秘密 AI 提示词</h3>
                <p className="text-xs text-muted-foreground">
                  生成不包含任何凭据或部署地址的提示词模板，生成后可一键复制。
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  disabled={Boolean(promptBusy) || actionsDisabled}
                  onClick={() => void generatePrompt("new-miniapp")}
                >
                  new-miniapp 提示词
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  disabled={Boolean(promptBusy) || actionsDisabled}
                  onClick={() => void generatePrompt("wasi-worker")}
                >
                  wasi-worker 提示词
                </Button>
              </div>
              {promptText && (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Badge variant="secondary">
                      {promptKind === "wasi-worker" ? "wasi-worker 提示词" : "new-miniapp 提示词"}
                    </Badge>
                    <Button type="button" size="sm" onClick={() => void copyPrompt()}>
                      复制提示词
                    </Button>
                  </div>
                  <Textarea
                    aria-label="AI 提示词内容"
                    readOnly
                    value={promptText}
                    className="min-h-24 w-full text-xs"
                  />
                  {promptCopyStatus === "copied" && (
                    <output className="block text-xs text-muted-foreground">已复制到剪贴板</output>
                  )}
                  {promptCopyStatus === "failed" && (
                    <output className="block text-xs text-destructive">
                      复制失败，请检查剪贴板权限后重试
                    </output>
                  )}
                </div>
              )}
            </div>
          </>
        )}
      </CardContent>
      {pendingCreate && (
        <Dialog
          open
          modalType="alert"
          onOpenChange={(_, data) => {
            if (!data.open) setPendingCreate(null);
          }}
        >
          <DialogSurface>
            <DialogBody>
              <DialogTitle>确认创建并克隆仓库</DialogTitle>
              <DialogContent>
                <div className="space-y-3 text-sm">
                  <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-xs">
                    <dt>目标实例</dt>
                    <dd className="break-all">
                      {profile?.displayName
                        ? `${profile.displayName}（${instanceId}）`
                        : instanceId || "当前实例"}
                    </dd>
                    <dt>仓库名称</dt>
                    <dd className="break-all font-mono">{pendingCreate.slug}</dd>
                    <dt>完整目标目录</dt>
                    <dd className="break-all">
                      {targetWorktreePreview(pendingCreate.dir, pendingCreate.slug)}
                    </dd>
                  </dl>
                  <p>确认后将创建远程仓库并克隆到目标目录，进行中可在进度区域取消操作。</p>
                </div>
              </DialogContent>
              <DialogActions>
                <Button type="button" variant="outline" onClick={() => setPendingCreate(null)}>
                  取消
                </Button>
                <Button type="button" onClick={() => void confirmCreate()}>
                  确认创建并克隆
                </Button>
              </DialogActions>
            </DialogBody>
          </DialogSurface>
        </Dialog>
      )}
    </Card>
  );
}
