import { PluginAppSlugSchema } from "@daydream/contracts";
import type {
  CatalogRootKeyPin,
  CustomHeader,
  InstanceProbeResult,
  InstanceProfile,
  InviteRegistration,
  ManagedForgeRepoSummary,
  RepoOperationStage,
  ServiceCustomHeaders,
  ServiceProbeState,
  ServiceProbeStatus,
} from "@daydream/contracts";
import {
  type NativeAdapter,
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
  Switch,
} from "@fluentui/react-components";
import { EyeOffRegular, EyeRegular, GlobeRegular, OptionsRegular } from "@fluentui/react-icons";
import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { AdvancedConnection, type ConnectionPart } from "./AdvancedConnection.js";
import { DataManager } from "./DataManager.js";

import { EntryForm, EntryStatus, MoonGate, registrationFrom } from "./MoonGate.js";
const names = { platform: "平台", git: "Git", auth: "身份源" };
const SERVICE_KEYS = ["platform", "auth", "git"] as const;
type ServiceKey = (typeof SERVICE_KEYS)[number];
const SERVICE_LABELS: Record<ServiceKey, string> = {
  platform: "平台服务",
  auth: "身份服务",
  git: "代码托管",
};

function maskDiscoveredHeaderValue(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length <= 4) return "••••";
  return `${trimmed.slice(0, 2)}••••${trimmed.slice(-2)}`;
}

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
    case "INVITE_TARGET_MISMATCH":
      return "此账号尚未加入，请先完成受邀注册。";
    case "INVITE_INVALID":
      return "邀请码已使用、过期或被撤销，请联系管理员。";
    case "PASSWORD_MISMATCH":
      return "两次输入的密码不一致。";
    case "VALIDATION_FAILED":
      return "请检查账号和邮箱，使用 15–128 个字符的强密码。";
    case "DUPLICATE_ENTRY":
      return "用户名或邮箱已被使用，请更换或直接登录。";
    case "FORBIDDEN_ROLE":
      return "此实例未启用受邀注册。";
    case "CONFLICT_VERSION":
      return "开户结果尚未确认，请先尝试登录，或请管理员核查。";
    case "LOGIN_CANCELLED":
      return "已取消登录";
    case "LOGIN_TIMEOUT":
      return "登录超时，请重试";
    case "OIDC_DISCOVERY_FAILED":
      return "无法读取身份服务配置";
    case "GATEWAY_ERROR":
      return "网关拒绝或上游不可达";
    case "LOGIN_CLOCK_SKEW":
      return "设备时间与身份服务不一致，请同步系统时间后重试";
    case "AUTH_FAILED":
    case "TOKEN_PAIR_MISMATCH":
      return "身份验证失败，未建立登录会话";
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
    case "REPO_SETUP_PENDING":
      return "远端已创建，初始化尚未完成。用同一标识重试即可继续。";
    case "FORGE_DISABLED":
      return "当前实例未启用代码托管服务";
    case "REPO_ALREADY_EXISTS":
      return "同名仓库已存在。若已完成创建，请从下方仓库列表继续克隆";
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

// Saving a profile changes the native connection generation and remounts the
// form. Keep just the pending state and a safe error on the adapter, never
// credentials, and ignore results belonging to a different connection.
type LoginState = {
  generation: number;
  pending: boolean;
  registering?: boolean;
  registered?: boolean;
  error?: string;
};
const loginStates = new WeakMap<NativeAdapter, LoginState>();
const loginListeners = new Set<() => void>();
function watchLogin(listener: () => void) {
  loginListeners.add(listener);
  return () => {
    loginListeners.delete(listener);
  };
}
function publishLogin(host: NativeAdapter, state?: LoginState) {
  if (state) loginStates.set(host, state);
  else loginStates.delete(host);
  for (const listener of loginListeners) listener();
}

async function saveAndLogin(
  host: NativeAdapter,
  generation: number,
  profile: InstanceProfile,
  registration?: InviteRegistration,
) {
  const saved = await host.saveInstanceProfile(generation, profile);
  const current = saved.connectionGeneration;
  if (saved.instanceId !== profile.instanceId) throw Error("CONNECTION_CHANGED");
  const attempt = { generation: current, pending: true, registering: !!registration };
  publishLogin(host, attempt);
  try {
    if (registration) {
      if (!(await host.registerWithInvite(saved.instanceId, current, registration)))
        throw Error("CONFLICT_VERSION");
      if (loginStates.get(host) === attempt)
        publishLogin(host, { generation: current, pending: false, registered: true });
      return;
    }
    const session = await host.startOidcLogin(saved.instanceId, current);
    if (session.instanceId !== saved.instanceId || !session.authenticatedUserId)
      throw Error("AUTH_FAILED");
    // bindNativeHost reconciles the new generation with the root observer.
    if (loginStates.get(host) === attempt) publishLogin(host);
  } catch (error) {
    if (loginStates.get(host) !== attempt) return;
    if (errorCodeOf(error) === "LOGIN_CANCELLED") {
      publishLogin(host);
      requestAnimationFrame(() => {
        if (!loginStates.get(host))
          document.getElementById("platform")?.focus({ preventScroll: true });
      });
      return;
    }
    publishLogin(host, {
      generation: current,
      pending: false,
      registering: !!registration,
      error: loginErrorMessage(error),
    });
  }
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
  const settings = (
    <ConnectionSettings
      signedIn={signedIn}
      mode={resolvedMode}
      onHttpConfirmed={onHttpConfirmed}
      onLoginError={onLoginError}
    />
  );
  return signedIn ? settings : <MoonGate>{settings}</MoonGate>;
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
  const [working, setBusy] = useState(false);
  const state = useSyncExternalStore(watchLogin, () => (host ? loginStates.get(host) : undefined));
  const login =
    !signedIn && state?.generation === snapshot?.connectionGeneration ? state : undefined;
  const busy = working || !!login?.pending;
  const [actionError, setActionError] = useState<string | null>(null);
  const [register, setRegister] = useState(false);
  useEffect(() => {
    if (login?.registered) setRegister(false);
    else if (login?.registering) setRegister(true);
  }, [login]);
  const [form, setForm] = useState<FormValues>(EMPTY_FORM);
  const [headers, setHeaders] = useState<HeaderMap>(() => cloneHeaders());

  const [probeResult, setProbeResult] = useState<InstanceProbeResult | null>(null);
  const [discoveredHeaders, setDiscoveredHeaders] = useState<ServiceCustomHeaders | null>(null);
  const [probedUrl, setProbedUrl] = useState("");
  const [overrideAuth, setOverrideAuth] = useState(false);
  const [overrideGit, setOverrideGit] = useState(false);
  const [overrideIssuer, setOverrideIssuer] = useState(false);
  const [revealedHeaders, setRevealedHeaders] = useState<Set<string>>(() => new Set());
  const editable = { form, headers, overrideAuth, overrideGit, overrideIssuer };
  const [draft, setDraft] = useState<{
    values: typeof editable;
    result: InstanceProbeResult | null;
    discovered: ServiceCustomHeaders | null;
    url: string;
    error: string | null;
  } | null>(null);
  const [section, select] = useState<ConnectionPart | null>(null);
  const [scope, setScope] = useState(0);
  const opener = useRef<HTMLButtonElement>(null);
  const showAdvanced = !!draft;
  const [manualPin, setManualPin] = useState(false);
  useEffect(() => {
    if (
      !draft &&
      probeResult?.ok &&
      probeResult.registrationPolicy &&
      probeResult.registrationPolicy !== "invite_only"
    )
      setRegister(false);
  }, [draft, probeResult]);
  function edit() {
    setDraft({
      values: editable,
      result: probeResult,
      discovered: discoveredHeaders,
      url: probedUrl,
      error: actionError,
    });
    setActionError(null);
    setRevealedHeaders(new Set());
    select(null);
  }
  function restoreFocus() {
    setDraft(null);
    setRevealedHeaders(new Set());
    requestAnimationFrame(() => opener.current?.focus({ preventScroll: true }));
  }
  function cancelAdvanced() {
    if (!draft) return;
    const base = draft.values;
    setForm(base.form);
    setHeaders(base.headers);
    setOverrideAuth(base.overrideAuth);
    setOverrideGit(base.overrideGit);
    setOverrideIssuer(base.overrideIssuer);
    setProbeResult(draft.result);
    setDiscoveredHeaders(draft.discovered);
    setProbedUrl(draft.url);
    setActionError(draft.error);
    restoreFocus();
  }
  function issue(part: ConnectionPart, text: string, field?: string) {
    setActionError(text);
    if (!draft) return;
    select(part);
    requestAnimationFrame(() => {
      const input = field
        ? document.getElementById(field)
        : document.querySelector<HTMLElement>(".lake-edit input:not([disabled])");
      input?.focus();
    });
  }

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
    setDraft(null);
    setManualPin(false);
    setProbeResult(null);
    setDiscoveredHeaders(null);
    setProbedUrl("");
    setOverrideAuth(false);
    setOverrideGit(false);
    setOverrideIssuer(false);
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
    if (field === "platform" && value !== form.platform) {
      setForm({ ...EMPTY_FORM, platform: value });
      setHeaders(cloneHeaders());
      setOverrideAuth(false);
      setOverrideGit(false);
      setOverrideIssuer(false);
    }
    if (field === "platform" || field === "auth" || field === "git" || field === "issuer") {
      setProbeResult(null);
      setDiscoveredHeaders(null);
      setProbedUrl("");
    }
  }

  function invalidateProbe() {
    setProbeResult(null);
    setProbedUrl("");
    setDiscoveredHeaders(null);
  }
  function updateHeader(
    service: ServiceKey,
    rowId: string,
    field: "name" | "value",
    value: string,
  ) {
    invalidateProbe();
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
    invalidateProbe();
    setHeaders(
      (previous) =>
        ({
          ...previous,
          [service]: [...previous[service], createHeaderRow()],
        }) as HeaderMap,
    );
  }

  function removeHeaderRow(service: ServiceKey, rowId: string) {
    invalidateProbe();
    setHeaders(
      (previous) =>
        ({
          ...previous,
          [service]: previous[service].filter((header) => header.id !== rowId),
        }) as HeaderMap,
    );
  }

  function applyGatewayRoutePreset(service: ServiceKey) {
    invalidateProbe();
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
  }

  function mergeProbeForm(
    previous: FormValues,
    result: InstanceProbeResult,
    entryUrl: string,
  ): FormValues {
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
    return {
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
    };
  }

  function applyProbeResult(result: InstanceProbeResult, entryUrl: string): FormValues {
    const found = mergeProbeForm(form, result, entryUrl);
    const merged = {
      ...found,
      auth: overrideAuth ? form.auth : found.auth,
      git: overrideGit ? form.git : found.git,
      issuer: overrideIssuer ? form.issuer : found.issuer,
      ...((manualPin && (!draft || draft.values.form.platform === form.platform)) ||
      (draft &&
        draft.values.form.platform === form.platform &&
        (draft.values.form.kid !== form.kid ||
          draft.values.form.key !== form.key ||
          draft.values.form.pin !== form.pin))
        ? { kid: form.kid, key: form.key, pin: form.pin }
        : {}),
    };
    setForm(merged);
    setDiscoveredHeaders(result.discoveredCustomHeaders ?? null);
    setProbedUrl(entryUrl.trim());
    return merged;
  }

  async function saveProfile(next: InstanceProfile, expectedGeneration: number) {
    if (!host || busy) return;
    setBusy(true);
    setActionError(null);
    try {
      const saved = await host.saveInstanceProfile(expectedGeneration, next);
      if (saved && draft) restoreFocus();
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

  async function handleSubmit() {
    if (busy) return;
    const id = form.id.trim();
    const displayName = form.name.trim();
    const services = {
      platformOrigin: form.platform.trim(),
      gitOrigin: form.git.trim(),
      authOrigin: form.auth.trim(),
    };
    const oidcIssuerUrl = form.issuer.trim();
    if (signedIn && !id) {
      issue("instance", "请填写实例 ID", "id");
      return;
    }
    if (signedIn && !displayName) {
      issue("instance", "请填写实例名称", "name");
      return;
    }
    if (!services.platformOrigin)
      return issue("instance", "请先输入服务器 URL", "advanced-platform");
    try {
      const url = services.platformOrigin;
      validateDistinctHttpsServices({ platformOrigin: url, authOrigin: url, gitOrigin: url }, url);
    } catch {
      return issue("instance", "请填写有效的 HTTP 或 HTTPS 服务器 URL", "advanced-platform");
    }
    if (
      ((signedIn || overrideGit) && !services.gitOrigin) ||
      ((signedIn || overrideAuth) && !services.authOrigin) ||
      ((signedIn || overrideIssuer) && !oidcIssuerUrl)
    ) {
      issue(
        "services",
        "请完整填写平台、Git、身份服务地址与 OIDC 发行者 URL，或先测试连接并自动发现",
      );
      return;
    }
    try {
      validateDistinctHttpsServices(
        {
          platformOrigin: services.platformOrigin,
          gitOrigin: services.gitOrigin || services.platformOrigin,
          authOrigin: services.authOrigin || services.platformOrigin,
        },
        oidcIssuerUrl || services.platformOrigin,
      );
    } catch {
      issue("services", "服务地址格式无效，请填写有效的 HTTP 或 HTTPS URL");
      return;
    }
    const built = buildCustomHeaders(headers);
    if ("error" in built) {
      issue("headers", built.error);
      return;
    }
    const kid = form.kid.trim();
    const key = form.key.trim();
    const pinValue = form.pin.trim();
    let catalogRootPublicKeys: CatalogRootKeyPin[] = [];
    if (kid || key || pinValue) {
      if (!kid || !key || !pinValue) {
        issue("trust", "请完整填写目录密钥 ID、公钥与 SHA-256 指纹，或全部留空", "kid");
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
        issue("trust", "目录公钥不是有效的 Base64 编码", "key");
        return;
      }
      if (fingerprint !== pinValue) {
        issue("trust", "目录公钥与可信指纹不符", "pin");
        toast.error("目录公钥与可信指纹不符");
        return;
      }
      catalogRootPublicKeys = [{ kid, publicKeyBase64: key, sha256Fingerprint: fingerprint }];
    }
    if (!signedIn && draft) {
      const original = draft.values.form;
      if (
        original.platform !== form.platform ||
        (original.id && original.id !== form.id) ||
        (overrideAuth && original.auth !== form.auth) ||
        (overrideIssuer && original.issuer !== form.issuer) ||
        (overrideGit && original.git !== form.git) ||
        draft.values.overrideAuth !== overrideAuth ||
        draft.values.overrideIssuer !== overrideIssuer ||
        draft.values.overrideGit !== overrideGit
      ) {
        setScope((n) => n + 1);
      }
      setManualPin(!!kid);
      setActionError(null);
      restoreFocus();
      return;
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
      issue("instance", "请先输入入口 URL（平台服务地址）", "advanced-platform");
      return;
    }
    const built = buildCustomHeaders(headers);
    if ("error" in built) {
      issue("headers", built.error);
      return;
    }
    setBusy(true);
    setActionError(null);
    setProbeResult(null);
    setDiscoveredHeaders(null);
    setProbedUrl("");
    try {
      const overrides: { authOrigin?: string; gitOrigin?: string; oidcIssuerUrl?: string } = {};
      if (overrideAuth && form.auth.trim()) overrides.authOrigin = form.auth.trim();
      if (overrideGit && form.git.trim()) overrides.gitOrigin = form.git.trim();
      if (overrideIssuer && form.issuer.trim()) overrides.oidcIssuerUrl = form.issuer.trim();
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

  async function handlePrimary(element: HTMLFormElement) {
    if (!host || busy) return;
    const entryUrl = form.platform.trim();
    if (!entryUrl) {
      setActionError("请先输入服务器 URL");
      return;
    }
    const built = buildCustomHeaders(headers);
    if ("error" in built) {
      issue("headers", built.error);
      return;
    }
    setBusy(true);
    setActionError(null);
    publishLogin(host);
    onLoginError?.(null);
    try {
      const registration = register && available ? registrationFrom(element) : undefined;
      let result = probeResult && probedUrl === entryUrl ? probeResult : null;
      if (!result || !result.ok) {
        setProbeResult(null);
        setDiscoveredHeaders(null);
        setProbedUrl("");
        const overrides: { authOrigin?: string; gitOrigin?: string; oidcIssuerUrl?: string } = {};
        if (overrideAuth && form.auth.trim()) overrides.authOrigin = form.auth.trim();
        if (overrideGit && form.git.trim()) overrides.gitOrigin = form.git.trim();
        if (overrideIssuer && form.issuer.trim()) overrides.oidcIssuerUrl = form.issuer.trim();
        result = await host.probeInstance(generation, {
          entryUrl,
          overrides,
          customHeaders: built.headers,
          checkServices: true,
        });
        setProbeResult(result);
        if (!result.ok) {
          const message = "连接测试未通过，请先测试连接并修正配置";
          if (onLoginError) onLoginError(message);
          else setActionError(message);
          return;
        }
      }
      const discovered = mergeProbeForm(form, result, entryUrl);
      const nextForm: FormValues = {
        ...discovered,
        ...(manualPin ? { kid: form.kid, key: form.key, pin: form.pin } : {}),
        platform: entryUrl,
        git: overrideGit ? form.git.trim() : discovered.git || entryUrl,
        auth: overrideAuth ? form.auth.trim() : discovered.auth || entryUrl,
        issuer: overrideIssuer ? form.issuer.trim() : discovered.issuer,
      };
      const id = nextForm.id.trim();
      const services = {
        platformOrigin: nextForm.platform.trim(),
        gitOrigin: nextForm.git.trim(),
        authOrigin: nextForm.auth.trim(),
      };
      const oidcIssuerUrl = nextForm.issuer.trim();
      if (
        !id ||
        !services.platformOrigin ||
        !services.gitOrigin ||
        !services.authOrigin ||
        !oidcIssuerUrl
      ) {
        setActionError("探测结果缺少实例或服务信息，请展开高级选项核对");
        return;
      }
      try {
        validateDistinctHttpsServices(services, oidcIssuerUrl);
      } catch {
        issue("services", "服务地址格式无效，请填写有效的 HTTP 或 HTTPS URL");
        return;
      }
      const next: InstanceProfile = {
        instanceId: id,
        displayName: nextForm.name.trim() || id,
        services,
        oidcIssuerUrl,
        catalogRootPublicKeys:
          nextForm.kid.trim() && nextForm.key.trim() && nextForm.pin.trim()
            ? [
                {
                  kid: nextForm.kid.trim(),
                  publicKeyBase64: nextForm.key.trim(),
                  sha256Fingerprint: nextForm.pin.trim(),
                },
              ]
            : [],
        customHeaders: built.headers,
      };
      const entries = insecureServices(next);
      if (registration && (entries.length || !entryUrl.startsWith("https://")))
        return setActionError("受邀注册需要 HTTPS 连接。");
      if (registration && result.registrationPolicy !== "invite_only")
        return setActionError(
          result.registrationPolicy === "open"
            ? "此实例允许公开注册，请点击「登录或注册」前往身份服务注册。"
            : "此实例没有开放受邀注册。",
        );
      if (entries.length) {
        setPendingHttp({ generation, profile: next, entries });
        return;
      }
      await saveAndLogin(host, generation, next, registration);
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
          if (signedIn) void saveProfile(nextProfile, nextGeneration);
          else {
            setBusy(true);
            void saveAndLogin(host, nextGeneration, nextProfile)
              .catch((error) => setActionError(loginErrorMessage(error)))
              .finally(() => setBusy(false));
          }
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
  const discoveredRows = discoveredHeaders
    ? SERVICE_KEYS.flatMap((service) =>
        (discoveredHeaders[service] ?? []).map((header) => ({ service, header })),
      )
    : [];

  const changeServer = (value: string) => {
    if (form.platform !== value) {
      setScope((v) => v + 1);
      setManualPin(false);
      setHeaders(cloneHeaders());
      setForm({ ...EMPTY_FORM, platform: value });
      setOverrideAuth(false);
      setOverrideGit(false);
      setOverrideIssuer(false);
      setDiscoveredHeaders(null);
      setProbedUrl("");
      setProbeResult(null);
      setActionError(null);
    }
  };
  const advancedButton = (
    <Button
      ref={opener}
      type="button"
      variant="ghost"
      disabled={busy}
      onClick={edit}
      aria-label="展开高级选项"
    >
      <OptionsRegular /> 高级选项
    </Button>
  );
  const feedback =
    busy ||
    login?.registered ||
    login?.error ||
    actionError ||
    probeResult ||
    oldHttpUnconfirmed ||
    migrationWarnings.length > 0 ? (
      <div className="lake-feedback space-y-2" aria-live="polite">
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
        {busy && !signedIn && (
          <EntryStatus>
            {login?.pending
              ? login.registering
                ? "正在创建账号…"
                : "正在等待身份验证并建立会话…"
              : "正在连接服务器…"}
          </EntryStatus>
        )}
        {login?.registered && (
          <output className="moon-success">
            注册成功。请点击登录，用刚设置的邮箱和密码进入大堂。
          </output>
        )}
        {login?.error && (
          <MessageBar intent="error">
            <MessageBarBody>{login.error}</MessageBarBody>
          </MessageBar>
        )}
        {actionError && (
          <MessageBar intent="error">
            <MessageBarBody>{actionError}</MessageBarBody>
          </MessageBar>
        )}
        {busy && signedIn && <Spinner size="tiny" label="正在处理…" />}
        {probeResult && (!actionError || draft) && (
          <div className="space-y-2 rounded-md border border-border p-3">
            <MessageBar intent={probeResult.ok ? "success" : "error"}>
              <MessageBarBody>
                <MessageBarTitle>
                  {probeResult.ok ? "连接探测完成" : "连接探测未通过"}
                </MessageBarTitle>
                {(draft || !probeResult.ok || signedIn) && (
                  <>
                    {" "}
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      {probeChecks.map(({ label, status }) => (
                        <Badge key={label} variant={status?.status === "ok" ? "accent" : "outline"}>
                          {`${label}：${status ? probeStatusLabel(status.status) : "未检查"}`}
                        </Badge>
                      ))}
                    </div>
                    {hasUnprobed && (
                      <p className="pt-1 text-xs">
                        身份服务或代码托管位于外部源，未自动发起探测。可在高级选项中填写独立地址后重新测试连接。
                      </p>
                    )}
                    {probeResult.ok && (
                      <p className="pt-1 text-xs">
                        {[
                          probeResult.instanceId ? `实例：${probeResult.instanceId}` : "",
                          probeResult.discoveredServices ? "已发现服务地址" : "",
                          discoveredRows.length > 0
                            ? `服务端下发请求头：${discoveredRows.length} 个`
                            : "",
                        ]
                          .filter(Boolean)
                          .join("；")}
                      </p>
                    )}
                    {probeResult.ok && (
                      <p className="pt-1 break-all text-xs">
                        {probeResult.catalog?.rootPublicKey
                          ? `目录根公钥：${probeResult.catalog.rootPublicKey.kid} · ${probeResult.catalog.rootPublicKey.sha256Fingerprint}`
                          : "未发现目录根公钥，可留空目录公钥直接保存并登录。"}
                      </p>
                    )}
                  </>
                )}
              </MessageBarBody>
            </MessageBar>
          </div>
        )}
      </div>
    ) : null;
  const activeProbe = draft ? draft.result : probeResult;
  const available =
    !activeProbe?.ok ||
    !activeProbe.registrationPolicy ||
    activeProbe.registrationPolicy === "invite_only";
  const address = (
    <Field label="服务器 URL">
      <Input
        id="platform"
        name="platform"
        placeholder="https://app.example.com"
        value={form.platform}
        disabled={busy}
        onChange={(e) => changeServer(e.target.value)}
        contentBefore={<GlobeRegular />}
        contentAfter={
          <Button
            type="button"
            className="lake-test"
            variant="ghost"
            disabled={busy || !form.platform.trim()}
            onClick={() => void handleProbe()}
          >
            测试连接
          </Button>
        }
      />
    </Field>
  );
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
      <div hidden={showAdvanced} className={signedIn ? "space-y-3" : "lake-primary"}>
        {signedIn ? (
          <Card>
            <CardHeader>
              <CardTitle>连接配置</CardTitle>
              <CardDescription>管理服务器地址、服务请求头和目录信任。</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <form
                id="connection-form"
                className="space-y-3"
                onSubmit={(event) => {
                  event.preventDefault();
                  void handleSubmit();
                }}
              >
                {address}
                <div className="flex flex-wrap gap-2">
                  <Button
                    type="submit"
                    disabled={busy || oldHttpUnconfirmed || !form.platform.trim()}
                  >
                    保存并连接
                  </Button>
                  {advancedButton}
                </div>
              </form>
            </CardContent>
          </Card>
        ) : (
          <EntryForm
            register={register && available}
            inviteAvailable={available}
            scope={scope}
            change={(value) => {
              publishLogin(host);
              setActionError(null);
              setRegister(value);
            }}
            busy={busy}
            canSubmit={!oldHttpUnconfirmed && !!form.platform.trim()}
            address={address}
            primary={probeResult?.registrationPolicy === "open" ? "登录或注册" : "登录"}
            feedback={!showAdvanced && feedback}
            advanced={advancedButton}
            submit={(element) => void handlePrimary(element)}
          />
        )}
        {signedIn && !showAdvanced && feedback}
      </div>
      {draft && (
        <AdvancedConnection
          section={section}
          select={select}
          busy={busy}
          signedIn={signedIn}
          warning={!!warning}
          dirty={JSON.stringify(draft.values) !== JSON.stringify(editable)}
          save={() => void handleSubmit()}
          cancel={cancelAdvanced}
          probe={() => void handleProbe()}
          feedback={feedback}
          sections={{
            instance: (
              <>
                <Field label="服务器 URL">
                  <Input
                    id="advanced-platform"
                    value={form.platform}
                    onChange={(e) => updateForm("platform", e.target.value)}
                  />
                </Field>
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
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field label="实例 ID">
                    <Input
                      id="id"
                      name="id"
                      value={form.id}
                      onChange={(event) => updateForm("id", event.target.value)}
                    />
                  </Field>
                  <Field label="实例名称">
                    <Input
                      id="name"
                      name="name"
                      value={form.name}
                      onChange={(event) => updateForm("name", event.target.value)}
                    />
                  </Field>
                </div>
                {signedIn && <p>更改配置会结束当前会话。</p>}
              </>
            ),
            services: (
              <>
                {" "}
                <div className="space-y-3">
                  <h3 className="text-sm font-semibold">服务地址覆盖</h3>
                  <p className="text-xs text-muted-foreground">
                    自动发现的服务地址仅在开启对应覆盖时才作为请求地址提交；关闭时不发送。
                  </p>
                  <div className="space-y-2">
                    <Switch
                      checked={overrideAuth}
                      onChange={(_, data) => {
                        invalidateProbe();
                        setOverrideAuth(data.checked);
                      }}
                      label="覆盖 Auth 服务地址"
                    />
                    <Input
                      id="auth"
                      name="auth"
                      aria-label="Auth 服务地址"
                      disabled={!overrideAuth}
                      placeholder={
                        probeResult?.discoveredServices?.authOrigin ?? "https://auth.example.com"
                      }
                      value={form.auth}
                      onChange={(event) => updateForm("auth", event.target.value)}
                    />
                  </div>
                  <div className="space-y-2">
                    <Switch
                      checked={overrideGit}
                      onChange={(_, data) => {
                        invalidateProbe();
                        setOverrideGit(data.checked);
                      }}
                      label="覆盖 Git 服务地址"
                    />
                    <Input
                      id="git"
                      name="git"
                      aria-label="Git 服务地址"
                      disabled={!overrideGit}
                      placeholder={
                        probeResult?.discoveredServices?.gitOrigin ?? "https://git.example.com"
                      }
                      value={form.git}
                      onChange={(event) => updateForm("git", event.target.value)}
                    />
                  </div>
                  <div className="space-y-2">
                    <Switch
                      checked={overrideIssuer}
                      onChange={(_, data) => {
                        invalidateProbe();
                        setOverrideIssuer(data.checked);
                      }}
                      label="覆盖 OIDC 发行者 URL"
                    />
                    <Input
                      id="issuer"
                      name="issuer"
                      aria-label="OIDC 发行者 URL"
                      disabled={!overrideIssuer}
                      placeholder={
                        probeResult?.oidcIssuerUrl ?? "https://auth.example.com/auth/v1/"
                      }
                      value={form.issuer}
                      onChange={(event) => updateForm("issuer", event.target.value)}
                    />
                  </div>
                </div>
              </>
            ),
            headers: (
              <>
                {" "}
                <div className="space-y-3">
                  <div>
                    <h3 className="text-sm font-semibold">自定义请求头</h3>
                    <p className="text-xs text-muted-foreground">
                      按服务分组管理请求头，可用于同域单入口网关路由。保存时只提交此处的手动配置。
                    </p>
                  </div>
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
                          {headers[service].map((header) => {
                            const revealed = revealedHeaders.has(header.id);
                            return (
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
                                <div className="flex min-w-40 flex-1 items-center gap-1">
                                  <Input
                                    aria-label={`${SERVICE_LABELS[service]}请求头值`}
                                    placeholder="Header 值"
                                    type={revealed ? "text" : "password"}
                                    value={header.value}
                                    onChange={(event) =>
                                      updateHeader(service, header.id, "value", event.target.value)
                                    }
                                  />
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="sm"
                                    aria-label={revealed ? "隐藏请求头值" : "显示请求头值"}
                                    onClick={() =>
                                      setRevealedHeaders((previous) => {
                                        const next = new Set(previous);
                                        if (next.has(header.id)) next.delete(header.id);
                                        else next.add(header.id);
                                        return next;
                                      })
                                    }
                                  >
                                    {revealed ? <EyeOffRegular /> : <EyeRegular />}
                                  </Button>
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
                            );
                          })}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
                <div className="space-y-2">
                  <h3 className="text-sm font-semibold">服务端下发（自动）</h3>
                  <p className="text-xs text-muted-foreground">
                    以下请求头由服务端探测发现，仅只读展示，不会写入本地配置；同名时手动配置优先。
                  </p>
                  {discoveredRows.length === 0 ? (
                    <p className="text-xs text-muted-foreground">暂无</p>
                  ) : (
                    <ul className="space-y-1 rounded-md border border-border p-3 text-xs">
                      {discoveredRows.map(({ service, header }) => {
                        const manualWins = headers[service].some(
                          (manual) =>
                            manual.name.trim().toLowerCase() === header.name.trim().toLowerCase(),
                        );
                        return (
                          <li
                            key={`${service}-${header.name}`}
                            className="flex flex-wrap items-center gap-2"
                          >
                            <Badge variant="outline">{SERVICE_LABELS[service]}</Badge>
                            <span className="font-medium">{header.name}</span>
                            <span className="break-all text-muted-foreground">
                              {maskDiscoveredHeaderValue(header.value)}
                            </span>
                            {manualWins && <Badge variant="accent">手动优先</Badge>}
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>
              </>
            ),
            trust: (
              <>
                {" "}
                <div className="space-y-3">
                  <div>
                    <h3 className="text-sm font-semibold">目录信任锚点</h3>
                    <p className="text-xs text-muted-foreground">
                      服务地址支持 HTTP 或 HTTPS、路径前缀、内网与 IP 地址；使用 HTTP
                      将在保存前确认风险。
                    </p>
                  </div>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label="目录密钥 ID">
                      <Input
                        id="kid"
                        name="kid"
                        value={form.kid}
                        onChange={(event) => updateForm("kid", event.target.value)}
                      />
                    </Field>
                    <Field label="目录公钥（Base64）">
                      <Input
                        id="key"
                        name="key"
                        value={form.key}
                        onChange={(event) => updateForm("key", event.target.value)}
                      />
                    </Field>
                    <div className="sm:col-span-2">
                      <Field label="从可信渠道核对的 SHA-256 指纹">
                        <Input
                          id="pin"
                          name="pin"
                          value={form.pin}
                          onChange={(event) => updateForm("pin", event.target.value)}
                        />
                      </Field>
                    </div>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    目录公钥可以留空后直接保存并登录；填写时请完整填写密钥 ID、公钥与 SHA-256 指纹。
                  </p>
                </div>
              </>
            ),
            credentials:
              !signedIn && instanceId ? (
                <div className="space-y-2 rounded-md border border-border bg-secondary/40 p-3">
                  <h3 className="text-sm font-semibold">本机凭据</h3>
                  <p className="text-xs text-muted-foreground">
                    如果本机残留凭据或上次注销未确认，可在此独立重试注销和本机清理。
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
              ) : null,
          }}
        />
      )}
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
    if (!PluginAppSlugSchema.safeParse(targetSlug).success) {
      setToolError("标识限 64 个小写字母、数字或单个分隔短横线，不能使用 shell 或 sbx- 前缀");
      return;
    }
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
            ? {
                ...previous,
                stage: "failed",
                message: previous.immutableRepoId
                  ? `远端仓库已保留，可在下方仓库列表重新克隆。${message}`
                  : message,
              }
            : { taskId, stage: "failed", message },
        );
        toast.error(message);
      }
    } finally {
      if (trackedTaskRef.current === taskId) trackedTaskRef.current = null;
      setRunningTaskId((current) => (current === taskId ? null : current));
      void refreshRepos();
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
            ? {
                ...previous,
                stage: "failed",
                message: previous.immutableRepoId
                  ? `远端仓库已保留，可在下方仓库列表重新克隆。${message}`
                  : message,
              }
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

  async function enableRelay(
    scope: "read" | "refs/heads/feat/" | "refs/heads/main" | "refs/tags/v",
  ) {
    if (!host || !snapshot || relayMode || actionsDisabled || !repoId) return;
    const mode = scope === "read" ? "read" : "write";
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
              scope,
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
                      <DataManager repo={repo.immutableRepoId} slug={repo.slug} />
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
                  回环代理仅供本机同账户使用。每次仅允许一个范围内的一次操作，主分支禁止删除，版本标签仅限新建。退出登录将关闭代理。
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
                  onClick={() => void enableRelay("refs/heads/feat/")}
                >
                  推送 feat/* 分支
                </Button>
                <Button
                  type="button"
                  disabled={Boolean(relayMode) || actionsDisabled || !repoId}
                  onClick={() => void enableRelay("refs/heads/main")}
                >
                  更新 main 分支
                </Button>
                <Button
                  type="button"
                  disabled={Boolean(relayMode) || actionsDisabled || !repoId}
                  onClick={() => void enableRelay("refs/tags/v")}
                >
                  新建版本标签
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
