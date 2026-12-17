import type {
  ActivityEventDto,
  CollectionOrder,
  CollectionOrderBy,
  CollectionPatchMode,
  CollectionSortType,
  CurrentUserDto,
  GuestTheme,
  KvScope,
  MemberSummary,
  PermissionGrantState,
  PermissionId,
  PermissionStatusDto,
  PickedFile,
  ShareCardRpcInput,
  ShareCardRpcResult,
  UploadedFileDto,
} from "@daydream/contracts";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  type ComponentProps,
  type ReactElement,
  type ReactNode,
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import {
  type NotificationScheduleInput,
  type NotificationScheduleResult,
  type NotificationSendInput,
  type NotificationSendResult,
  type ScheduledNotificationItem,
  notifications as appNotifications,
} from "./app-notifications.js";
import {
  type BackgroundAudioSource,
  type BackgroundAudioStatus,
  type ForegroundAudioState,
  audio,
} from "./audio.js";
import {
  type CollectionCountOptions,
  type CollectionCreateOptions,
  type CollectionFilter,
  type CollectionListRecords,
  type CollectionRecord,
  type CollectionUpdateOptions,
  collection,
} from "./collection.js";
import {
  type ComputeProgress,
  type ComputeResult,
  type ComputeRun,
  type ComputeRunOptions,
  compute,
} from "./compute.js";
import { env } from "./env.js";
import { DaydreamError, toDaydreamError } from "./errors.js";
import {
  type HapticKind,
  type LocationOptions,
  type LocationPosition,
  display as displayApi,
  haptics as hapticsApi,
  location as locationApi,
} from "./extensions.js";
import { type FilePickOptions, files } from "./files.js";
import { host } from "./host-control.js";
import { type KvValue, kv } from "./kv.js";
import {
  type CameraStreamHandle,
  type CameraStreamOptions,
  type CapturePhotoOptions,
  type CapturedPhoto,
  type MicrophoneStreamHandle,
  type MicrophoneStreamOptions,
  media,
} from "./media.js";
import { members } from "./members.js";
import { net, type NetAccessStatus, type NetRequestInit, type NetResponse } from "./net.js";
import { toast } from "./notifications.js";
import { type PermissionRequestOptions, permissions } from "./permissions.js";
import {
  type BackgroundAudioStateEvent,
  type GuestEnvSnapshot,
  type GuestLaunchContext,
  type GuestSafeArea,
  type MediaAudioFrameEvent,
  type MediaVideoFrameEvent,
  registerAssetDisposer,
} from "./runtime.js";
import { type AnnounceOptions, social } from "./social.js";
import { user } from "./user.js";
import { type VaultEntryMeta, type VaultTier, type VaultValue, vault } from "./vault.js";

export type NotifyOption = boolean | "none" | "success" | "error" | "all";

function notifyEnabled(option: NotifyOption | undefined, kind: "success" | "error"): boolean {
  if (option === true || option === "all") return true;
  if (option === "success") return kind === "success";
  if (option === "error") return kind === "error";
  return false;
}

function notifyError(error: DaydreamError, option: NotifyOption | undefined): void {
  if (notifyEnabled(option, "error")) {
    toast.error(error.message || "Request failed");
  }
}

function notifySuccess(message: string, option: NotifyOption | undefined): void {
  if (notifyEnabled(option, "success")) {
    toast.success(message);
  }
}

function subscribeRuntime(callback: () => void): () => void {
  return env.onChange(() => callback());
}

/** Subscribes to the current environment snapshot. */
export function useEnv(): GuestEnvSnapshot {
  return useSyncExternalStore(subscribeRuntime, env.getSnapshot, env.getSnapshot);
}

/** Returns the host-provided theme. */
export function useTheme(): GuestTheme {
  return useEnv().theme;
}

/** Returns the host safe area CSS values. */
export function useSafeArea(): GuestSafeArea {
  return useEnv().safeArea;
}

/** Returns whether the guest is currently visible. */
export function useVisibility(): boolean {
  return useEnv().visible;
}

/** Returns the launch context. */
export function useLaunch(): GuestLaunchContext {
  return useSyncExternalStore(subscribeRuntime, env.getLaunch, env.getLaunch);
}

/** Returns the granted capability list. */
export function useCapabilities(): readonly string[] {
  return useSyncExternalStore(subscribeRuntime, env.getCapabilities, env.getCapabilities);
}

/** Registers a cleanup callback for the host beforeUnmount control. */
export function useBeforeUnmount(callback: () => void | Promise<void>): void {
  const latest = useRef(callback);
  latest.current = callback;
  useEffect(() => {
    return env.onBeforeUnmount(() => latest.current());
  }, []);
}

/** Returns the current authenticated member. */
export function useCurrentUser(): CurrentUserDto {
  return useSyncExternalStore(subscribeRuntime, user.getCurrentUser, user.getCurrentUser);
}

export interface UseMembersResult {
  members: MemberSummary[];
  isLoading: boolean;
  isPending: boolean;
  error: DaydreamError | null;
  refetch: () => Promise<unknown>;
}

/** Loads the active member directory. */
export function useMembers(): UseMembersResult {
  const app = env.getApp();
  const query = useQuery({
    queryKey: ["daydream", "members", app.slug],
    queryFn: () => members.list(),
  });
  return {
    members: query.data ?? [],
    isLoading: query.isLoading,
    isPending: query.isPending,
    error: query.error ? toDaydreamError(query.error) : null,
    refetch: query.refetch,
  };
}

export interface UseKVOptions<T> {
  scope?: KvScope;
  defaultValue: T;
  useCas?: boolean;
  notify?: NotifyOption;
}

export interface UseKVResult<T> {
  value: T;
  version: number;
  isLoading: boolean;
  isSaving: boolean;
  isPending: boolean;
  error: DaydreamError | null;
  setValue(nextValue: T, expectedVersion?: number): Promise<KvValue<T>>;
  remove(): Promise<{ deleted: boolean }>;
  refetch(): Promise<unknown>;
}

/** Reads and writes a key-value entry with optional CAS and notifications. */
export function useKV<T>(key: string, options: UseKVOptions<T>): UseKVResult<T> {
  const scope = options.scope ?? "user";
  const app = env.getApp();
  const queryClient = useQueryClient();
  const queryKey = ["daydream", "kv", app.slug, scope, key] as const;
  const query = useQuery({
    queryKey,
    queryFn: () => kv.get<T>(key, { scope }),
  });
  const saveMutation = useMutation({
    mutationFn: async (params: {
      nextValue: T;
      expectedVersion?: number;
    }): Promise<KvValue<T>> =>
      kv.set<T>(key, params.nextValue, {
        scope,
        expectedVersion: params.expectedVersion,
      }),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKey, updated);
      notifySuccess("保存成功", options.notify);
    },
    onError: (error) => {
      const converted = toDaydreamError(error);
      if (converted.code === "CONFLICT_VERSION") {
        void queryClient.invalidateQueries({ queryKey });
        if (notifyEnabled(options.notify, "error")) {
          toast.warning("该配置刚被更新，已同步最新版本");
        }
      } else {
        notifyError(converted, options.notify);
      }
    },
  });
  const deleteMutation = useMutation({
    mutationFn: (): Promise<{ deleted: boolean }> => kv.delete(key, { scope }),
    onSuccess: () => {
      queryClient.setQueryData<KvValue<T>>(queryKey, { value: null, version: 0 });
      notifySuccess("已删除", options.notify);
    },
    onError: (error) => {
      notifyError(toDaydreamError(error), options.notify);
    },
  });
  const currentVersion = query.data?.version ?? 0;
  const resolvedValue =
    query.data && query.data.value !== null && query.data.value !== undefined
      ? (query.data.value as T)
      : options.defaultValue;
  const mutationError = saveMutation.error ?? deleteMutation.error;
  return {
    value: resolvedValue,
    version: currentVersion,
    isLoading: query.isLoading,
    isSaving: saveMutation.isPending,
    isPending: saveMutation.isPending,
    error: query.error
      ? toDaydreamError(query.error)
      : mutationError
        ? toDaydreamError(mutationError)
        : null,
    setValue: async (nextValue: T, explicitExpectedVersion?: number): Promise<KvValue<T>> => {
      const expectedVersion =
        explicitExpectedVersion !== undefined
          ? explicitExpectedVersion
          : options.useCas
            ? currentVersion
            : undefined;
      return saveMutation.mutateAsync({ nextValue, expectedVersion });
    },
    remove: (): Promise<{ deleted: boolean }> => deleteMutation.mutateAsync(),
    refetch: query.refetch,
  };
}

export interface UseCollectionOptions {
  filter?: CollectionFilter;
  orderBy?: CollectionOrderBy;
  sortType?: CollectionSortType;
  order?: CollectionOrder;
  mineOnly?: boolean;
  limit?: number;
  fetchAll?: boolean;
  live?: boolean;
  notify?: NotifyOption;
}

export interface UseCollectionResult<T extends Record<string, unknown>> {
  records: CollectionRecord<T>[];
  data: CollectionRecord<T>[];
  items: CollectionRecord<T>[];
  isLoading: boolean;
  isCreating: boolean;
  isPatching: boolean;
  isUpdating: boolean;
  isDeleting: boolean;
  error: DaydreamError | null;
  create(data: T, options?: CollectionCreateOptions): Promise<CollectionRecord<T>>;
  update(id: string, options: CollectionUpdateOptions<T>): Promise<CollectionRecord<T>>;
  patch(
    id: string,
    patch: Partial<T>,
    options?: { mode?: CollectionPatchMode; expectedVersion?: number },
  ): Promise<CollectionRecord<T>>;
  remove(id: string): Promise<{ deleted: boolean }>;
  delete(id: string): Promise<{ deleted: boolean }>;
  deleteRecord(id: string): Promise<{ deleted: boolean }>;
  refetch(): Promise<unknown>;
}

/** Lists and mutates a shared collection, optionally with live invalidation. */
export function useCollection<T extends Record<string, unknown>>(
  name: string,
  options: UseCollectionOptions = {},
): UseCollectionResult<T> {
  const handle = useMemo(() => collection<T>(name), [name]);
  const app = env.getApp();
  const queryClient = useQueryClient();
  const order = options.order ?? "desc";
  const orderBy = options.orderBy ?? "createdAt";
  const sortType = options.sortType ?? "string";
  const mineOnly = options.mineOnly ?? false;
  const limit = options.limit ?? 50;
  const fetchAll = options.fetchAll ?? true;
  const filterKey =
    options.filter === undefined
      ? ""
      : typeof options.filter === "string"
        ? options.filter
        : (JSON.stringify(options.filter) ?? "");
  const queryKey = [
    "daydream",
    "collection",
    app.slug,
    name,
    order,
    orderBy,
    sortType,
    mineOnly,
    filterKey,
    fetchAll,
    limit,
  ] as const;
  const query = useQuery({
    queryKey,
    queryFn: (): Promise<CollectionListRecords<T>> =>
      handle.list({
        filter: options.filter,
        orderBy,
        sortType,
        order,
        mineOnly,
        limit,
        fetchAll,
      }),
  });
  const invalidate = (): void => {
    void queryClient.invalidateQueries({
      queryKey: ["daydream", "collection", app.slug, name],
    });
  };
  const createMutation = useMutation({
    mutationFn: (params: { data: T; options?: CollectionCreateOptions }) =>
      handle.create(params.data, params.options),
    onSuccess: () => {
      invalidate();
      notifySuccess("已提交", options.notify);
    },
    onError: (error) => {
      notifyError(toDaydreamError(error), options.notify);
    },
  });
  const updateMutation = useMutation({
    mutationFn: (params: { id: string; options: CollectionUpdateOptions<T> }) =>
      handle.update(params.id, params.options),
    onSuccess: () => {
      invalidate();
      notifySuccess("已更新", options.notify);
    },
    onError: (error) => {
      const converted = toDaydreamError(error);
      if (converted.code === "CONFLICT_VERSION") {
        invalidate();
        if (notifyEnabled(options.notify, "error")) {
          toast.warning("该记录刚被其他成员更新，已自动刷新最新状态");
        }
      } else {
        notifyError(converted, options.notify);
      }
    },
  });
  const removeMutation = useMutation({
    mutationFn: (id: string) => handle.delete(id),
    onSuccess: () => {
      invalidate();
      notifySuccess("已删除", options.notify);
    },
    onError: (error) => {
      notifyError(toDaydreamError(error), options.notify);
    },
  });
  useEffect(() => {
    if (!options.live) return;
    return handle.subscribe(() => {
      void queryClient.invalidateQueries({
        queryKey: ["daydream", "collection", app.slug, name],
      });
    });
  }, [options.live, handle, queryClient, app.slug, name]);
  const records = query.data ?? [];
  const mutationError = createMutation.error ?? updateMutation.error ?? removeMutation.error;
  const remove = async (id: string): Promise<{ deleted: boolean }> => {
    return removeMutation.mutateAsync(id);
  };
  return {
    records,
    data: records,
    items: records,
    isLoading: query.isLoading,
    isCreating: createMutation.isPending,
    isPatching: updateMutation.isPending,
    isUpdating: updateMutation.isPending,
    isDeleting: removeMutation.isPending,
    error: query.error
      ? toDaydreamError(query.error)
      : mutationError
        ? toDaydreamError(mutationError)
        : null,
    create: (data: T, createOptions?: CollectionCreateOptions) =>
      createMutation.mutateAsync({ data, options: createOptions }),
    update: (id: string, updateOptions: CollectionUpdateOptions<T>) =>
      updateMutation.mutateAsync({ id, options: updateOptions }),
    patch: (
      id: string,
      patch: Partial<T>,
      patchOptions?: { mode?: CollectionPatchMode; expectedVersion?: number },
    ) =>
      updateMutation.mutateAsync({
        id,
        options: {
          patch,
          mode: patchOptions?.mode,
          expectedVersion: patchOptions?.expectedVersion,
        },
      }),
    remove,
    delete: remove,
    deleteRecord: remove,
    refetch: query.refetch,
  };
}

export interface UseRecordResult<T extends Record<string, unknown>> {
  record: CollectionRecord<T> | null;
  data: CollectionRecord<T> | null;
  isLoading: boolean;
  error: DaydreamError | null;
  refetch: () => Promise<unknown>;
}

/** Loads a single collection record by id. */
export function useRecord<T extends Record<string, unknown>>(
  name: string,
  id: string | null | undefined,
): UseRecordResult<T> {
  const handle = useMemo(() => collection<T>(name), [name]);
  const app = env.getApp();
  const query = useQuery({
    queryKey: ["daydream", "collection-record", app.slug, name, id ?? ""],
    enabled: typeof id === "string" && id.length > 0,
    queryFn: () => {
      if (typeof id !== "string" || id.length === 0) {
        throw new DaydreamError("VALIDATION_FAILED", "Record id is required");
      }
      return handle.get(id);
    },
  });
  const record = query.data ?? null;
  return {
    record,
    data: record,
    isLoading: query.isLoading,
    error: query.error ? toDaydreamError(query.error) : null,
    refetch: query.refetch,
  };
}

export interface UseCollectionCountResult {
  count: number;
  isLoading: boolean;
  error: DaydreamError | null;
  refetch: () => Promise<unknown>;
}

/** Counts records in a collection. */
export function useCollectionCount(
  name: string,
  options: CollectionCountOptions = {},
): UseCollectionCountResult {
  const handle = useMemo(() => collection(name), [name]);
  const app = env.getApp();
  const filterKey =
    options.filter === undefined
      ? ""
      : typeof options.filter === "string"
        ? options.filter
        : (JSON.stringify(options.filter) ?? "");
  const mineOnly = options.mineOnly ?? false;
  const query = useQuery({
    queryKey: ["daydream", "collection-count", app.slug, name, filterKey, mineOnly],
    queryFn: () => handle.count({ filter: options.filter, mineOnly }),
  });
  return {
    count: query.data ?? 0,
    isLoading: query.isLoading,
    error: query.error ? toDaydreamError(query.error) : null,
    refetch: query.refetch,
  };
}

export interface UseFileUploadOptions {
  notify?: NotifyOption;
}

export interface UseFileUploadResult {
  upload(file: File): Promise<UploadedFileDto>;
  isUploading: boolean;
  error: DaydreamError | null;
}

/** Uploads a controlled file with optional notifications. */
export function useFileUpload(options: UseFileUploadOptions = {}): UseFileUploadResult {
  const [isUploading, setIsUploading] = useState(false);
  const [error, setError] = useState<DaydreamError | null>(null);
  const upload = async (file: File): Promise<UploadedFileDto> => {
    setIsUploading(true);
    setError(null);
    try {
      const uploaded = await files.upload(file);
      notifySuccess("上传成功", options.notify);
      return uploaded;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setError(converted);
      notifyError(converted, options.notify);
      throw converted;
    } finally {
      setIsUploading(false);
    }
  };
  return { upload, isUploading, error };
}

export interface UseFilePickerResult {
  pick(options?: FilePickOptions): Promise<PickedFile[]>;
  files: PickedFile[];
  isPicking: boolean;
  error: DaydreamError | null;
}

/** Picks controlled host file handles. */
export function useFilePicker(): UseFilePickerResult {
  const [picked, setPicked] = useState<PickedFile[]>([]);
  const [isPicking, setIsPicking] = useState(false);
  const [error, setError] = useState<DaydreamError | null>(null);
  const pick = async (options?: FilePickOptions): Promise<PickedFile[]> => {
    setIsPicking(true);
    setError(null);
    try {
      const result = await files.pick(options);
      setPicked(result);
      return result;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setError(converted);
      throw converted;
    } finally {
      setIsPicking(false);
    }
  };
  return { pick, files: picked, isPicking, error };
}

export interface AuthenticatedAssetState {
  url: string | null;
  isLoading: boolean;
  error: DaydreamError | null;
}

/** Loads a controlled asset into an object URL tied to the guest lifecycle. */
export function useAuthenticatedAsset(path: string | null | undefined): AuthenticatedAssetState {
  const [state, setState] = useState<AuthenticatedAssetState>(() =>
    path
      ? { url: null, isLoading: true, error: null }
      : { url: null, isLoading: false, error: null },
  );
  useEffect(() => {
    if (!path) {
      setState({ url: null, isLoading: false, error: null });
      return;
    }
    const extraction = (():
      | { fileId: string; error: null }
      | { fileId: null; error: DaydreamError } => {
      try {
        return { fileId: files.extractControlledFileId(path), error: null };
      } catch (cause) {
        return { fileId: null, error: toDaydreamError(cause) };
      }
    })();
    if (extraction.fileId === null) {
      setState({
        url: null,
        isLoading: false,
        error: extraction.error,
      });
      return;
    }
    const fileId = extraction.fileId;
    let active = true;
    let objectUrl: string | null = null;
    setState({ url: null, isLoading: true, error: null });
    const dispose = (): void => {
      if (!active) return;
      active = false;
      if (objectUrl) {
        URL.revokeObjectURL(objectUrl);
        objectUrl = null;
      }
      setState({ url: null, isLoading: false, error: null });
    };
    const unregister = registerAssetDisposer(fileId, dispose);
    void files
      .getAssetBlob(path)
      .then((blob) => {
        if (!active) return;
        objectUrl = URL.createObjectURL(blob);
        setState({ url: objectUrl, isLoading: false, error: null });
      })
      .catch((cause: unknown) => {
        if (!active) return;
        setState({
          url: null,
          isLoading: false,
          error: toDaydreamError(cause),
        });
      });
    return () => {
      active = false;
      unregister();
      if (objectUrl) {
        URL.revokeObjectURL(objectUrl);
        objectUrl = null;
      }
    };
  }, [path]);
  return state;
}

export interface AuthenticatedImageProps
  extends Omit<ComponentProps<"img">, "src" | "srcSet" | "onError"> {
  src: string;
  alt: string;
  fallback?: ReactNode;
  onError?: (error: DaydreamError) => void;
}

/** Renders an authenticated controlled image with optional fallback content. */
export function AuthenticatedImage({
  src,
  alt,
  fallback = null,
  onError,
  ...props
}: AuthenticatedImageProps): ReactElement {
  const { url, error } = useAuthenticatedAsset(src);
  const onErrorRef = useRef(onError);
  onErrorRef.current = onError;
  useEffect(() => {
    if (error) onErrorRef.current?.(error);
  }, [error]);
  if (!url) return <>{fallback}</>;
  return <img {...props} src={url} alt={alt} />;
}

export interface UseSocialOptions {
  notify?: NotifyOption;
}

export interface UseSocialResult {
  requestShareCard(input: ShareCardRpcInput): Promise<ShareCardRpcResult>;
  announce(summary: string, options?: AnnounceOptions): Promise<ActivityEventDto>;
  isSharing: boolean;
  isAnnouncing: boolean;
  error: DaydreamError | null;
}

/** Social sharing and announcement helpers with optional notifications. */
export function useSocial(options: UseSocialOptions = {}): UseSocialResult {
  const queryClient = useQueryClient();
  const [isSharing, setIsSharing] = useState(false);
  const [isAnnouncing, setIsAnnouncing] = useState(false);
  const [error, setError] = useState<DaydreamError | null>(null);
  const requestShareCard = async (input: ShareCardRpcInput): Promise<ShareCardRpcResult> => {
    setIsSharing(true);
    setError(null);
    try {
      const result = await social.requestShareCard(input);
      if (result.ok) notifySuccess("分享卡片已发送", options.notify);
      return result;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setError(converted);
      notifyError(converted, options.notify);
      throw converted;
    } finally {
      setIsSharing(false);
    }
  };
  const announce = async (
    summary: string,
    announceOptions?: AnnounceOptions,
  ): Promise<ActivityEventDto> => {
    setIsAnnouncing(true);
    setError(null);
    try {
      const event = await social.announce(summary, announceOptions);
      void queryClient.invalidateQueries({ queryKey: ["daydream", "feed"] });
      notifySuccess("已同步动态至灵感大堂", options.notify);
      return event;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setError(converted);
      notifyError(converted, options.notify);
      throw converted;
    } finally {
      setIsAnnouncing(false);
    }
  };
  return {
    requestShareCard,
    announce,
    isSharing,
    isAnnouncing,
    error,
  };
}

/** Returns host UI and system integration helpers. */
export function useHost(): typeof host {
  return host;
}

export interface UseNetResult {
  status: NetAccessStatus | null;
  access: NetAccessStatus | null;
  granted: boolean;
  isLoading: boolean;
  error: DaydreamError | null;
  request(url: string, init?: NetRequestInit): Promise<NetResponse>;
  requestAccess(): Promise<boolean>;
  getAccessStatus(): Promise<NetAccessStatus>;
  refetch(): Promise<unknown>;
}

/** Returns declared egress status and request helpers. */
export function useNet(): UseNetResult {
  const queryClient = useQueryClient();
  const app = env.getApp();
  const queryKey = ["daydream", "net", app.slug, "status"] as const;
  const query = useQuery({
    queryKey,
    queryFn: () => net.getAccessStatus(),
  });
  const status = query.data ?? null;
  return {
    status,
    access: status,
    granted: status?.granted ?? false,
    isLoading: query.isLoading,
    error: query.error ? toDaydreamError(query.error) : null,
    request: (url: string, init?: NetRequestInit) => net.request(url, init),
    getAccessStatus: () => net.getAccessStatus(),
    requestAccess: async (): Promise<boolean> => {
      const granted = await net.requestAccess();
      if (granted) {
        const current = queryClient.getQueryData<NetAccessStatus>(queryKey);
        if (current) {
          queryClient.setQueryData(queryKey, {
            ...current,
            granted: true,
            consent: "granted" as const,
          });
        }
      }
      await query.refetch();
      return granted;
    },
    refetch: query.refetch,
  };
}

export interface UseCommandResult<T = unknown> {
  run(args?: Record<string, unknown>, options?: ComputeRunOptions): Promise<ComputeResult<T>>;
  execute(args?: Record<string, unknown>, options?: ComputeRunOptions): Promise<ComputeResult<T>>;
  cancel(): Promise<boolean>;
  isRunning: boolean;
  result: ComputeResult<T> | null;
  progress: ComputeProgress | null;
  error: DaydreamError | null;
}

/** Runs a declared compute command with progress and cancellation state. */
export function useCommand<T = unknown>(commandId: string): UseCommandResult<T> {
  const [isRunning, setIsRunning] = useState(false);
  const [result, setResult] = useState<ComputeResult<T> | null>(null);
  const [progress, setProgress] = useState<ComputeProgress | null>(null);
  const [error, setError] = useState<DaydreamError | null>(null);
  const currentRun = useRef<ComputeRun<T> | null>(null);
  const run = async (
    args: Record<string, unknown> = {},
    options: ComputeRunOptions = {},
  ): Promise<ComputeResult<T>> => {
    setIsRunning(true);
    setError(null);
    setProgress(null);
    const execution = compute.run<T>(commandId, args, options);
    currentRun.current = execution;
    execution.onProgress((event) => {
      setProgress(event);
    });
    try {
      const value = await execution;
      setResult(value);
      return value;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setError(converted);
      throw converted;
    } finally {
      setIsRunning(false);
      if (currentRun.current === execution) {
        currentRun.current = null;
      }
    }
  };
  const cancel = async (): Promise<boolean> => {
    const execution = currentRun.current;
    if (!execution) return false;
    return execution.cancel();
  };
  return {
    run,
    execute: run,
    cancel,
    isRunning,
    result,
    progress,
    error,
  };
}

export interface UsePermissionResult {
  status: PermissionStatusDto | null;
  state: PermissionGrantState | null;
  granted: boolean;
  isLoading: boolean;
  isRequesting: boolean;
  error: DaydreamError | null;
  request(options?: PermissionRequestOptions): Promise<PermissionStatusDto>;
  openSettings(): Promise<void>;
  refetch(): Promise<unknown>;
}

/** Reads and requests a permission, updating immediately on host changes. */
export function usePermission(permission: PermissionId): UsePermissionResult {
  const app = env.getApp();
  const queryClient = useQueryClient();
  const queryKey = ["daydream", "permission", app.slug, permission] as const;
  const query = useQuery({
    queryKey,
    queryFn: () => permissions.query(permission),
  });
  const [isRequesting, setIsRequesting] = useState(false);
  const [actionError, setActionError] = useState<DaydreamError | null>(null);
  useEffect(() => {
    return permissions.onPermissionChange(permission, (nextStatus) => {
      queryClient.setQueryData(["daydream", "permission", app.slug, permission], nextStatus);
    });
  }, [permission, queryClient, app.slug]);
  const request = async (options?: PermissionRequestOptions): Promise<PermissionStatusDto> => {
    setIsRequesting(true);
    setActionError(null);
    try {
      const status = await permissions.request(permission, options);
      queryClient.setQueryData(queryKey, status);
      return status;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setActionError(converted);
      throw converted;
    } finally {
      setIsRequesting(false);
    }
  };
  const openSettings = async (): Promise<void> => {
    setIsRequesting(true);
    setActionError(null);
    try {
      await permissions.openSettings(permission);
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setActionError(converted);
      throw converted;
    } finally {
      setIsRequesting(false);
    }
  };
  const status = query.data ?? null;
  return {
    status,
    state: status?.state ?? null,
    granted: status?.granted ?? false,
    isLoading: query.isLoading,
    isRequesting,
    error: query.error ? toDaydreamError(query.error) : actionError,
    request,
    openSettings,
    refetch: query.refetch,
  };
}

export interface UseVaultOptions<T> {
  defaultValue: T;
  tier?: VaultTier;
  useCas?: boolean;
  ttlMs?: number;
  notify?: NotifyOption;
}

export interface UseVaultResult<T> {
  value: T;
  version: number;
  tier: VaultTier | null;
  expiresAt: number | null;
  isLocked: boolean;
  isLoading: boolean;
  isSaving: boolean;
  error: DaydreamError | null;
  setValue(nextValue: T, expectedVersion?: number): Promise<VaultEntryMeta>;
  remove(): Promise<{ deleted: boolean }>;
  lockProtected(): Promise<void>;
  refetch(): Promise<unknown>;
}

/** Reads and mutates a dual-tier vault entry with optional CAS and notifications. */
export function useVault<T>(key: string, options: UseVaultOptions<T>): UseVaultResult<T> {
  const tier = options.tier;
  const app = env.getApp();
  const queryClient = useQueryClient();
  const queryKey = ["daydream", "vault", app.slug, tier ?? "default", key] as const;
  const query = useQuery({
    queryKey,
    queryFn: (): Promise<VaultValue<T>> =>
      vault.get<T>(key, tier !== undefined ? { tier } : undefined),
  });
  const saveMutation = useMutation({
    mutationFn: async (params: {
      nextValue: T;
      expectedVersion?: number;
    }): Promise<VaultEntryMeta> =>
      vault.set<T>(key, params.nextValue, {
        ...(tier !== undefined ? { tier } : {}),
        ...(params.expectedVersion !== undefined
          ? { expectedVersion: params.expectedVersion }
          : {}),
        ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
      }),
    onSuccess: (updated, params) => {
      queryClient.setQueryData(queryKey, {
        value: params.nextValue,
        version: updated.version,
        tier: updated.tier,
        updatedAt: updated.updatedAt,
        expiresAt: updated.expiresAt,
      });
      notifySuccess("保存成功", options.notify);
    },
    onError: (error) => {
      const converted = toDaydreamError(error);
      if (converted.code === "CONFLICT_VERSION") {
        void queryClient.invalidateQueries({ queryKey });
        if (notifyEnabled(options.notify, "error")) {
          toast.warning("该配置刚被更新，已同步最新版本");
        }
      } else {
        notifyError(converted, options.notify);
      }
    },
  });
  const deleteMutation = useMutation({
    mutationFn: async (expectedVersion?: number): Promise<{ deleted: boolean }> =>
      vault.delete(key, {
        ...(tier !== undefined ? { tier } : {}),
        ...(expectedVersion !== undefined ? { expectedVersion } : {}),
      }),
    onSuccess: () => {
      queryClient.setQueryData(queryKey, {
        value: null,
        version: 0,
        tier: tier ?? null,
        updatedAt: null,
        expiresAt: null,
      });
      notifySuccess("已删除", options.notify);
    },
    onError: (error) => {
      notifyError(toDaydreamError(error), options.notify);
    },
  });
  const lockMutation = useMutation({
    mutationFn: (): Promise<void> => vault.lockProtected(),
    onError: (error) => {
      notifyError(toDaydreamError(error), options.notify);
    },
  });
  const currentVersion = query.data?.version ?? 0;
  const resolvedValue =
    query.data && query.data.value !== null && query.data.value !== undefined
      ? (query.data.value as T)
      : options.defaultValue;
  const mutationError = saveMutation.error ?? deleteMutation.error ?? lockMutation.error;
  const error = query.error
    ? toDaydreamError(query.error)
    : mutationError
      ? toDaydreamError(mutationError)
      : null;
  const resolvedTier: VaultTier | null = query.data?.tier ?? tier ?? null;
  return {
    value: resolvedValue,
    version: currentVersion,
    tier: resolvedTier,
    expiresAt: query.data?.expiresAt ?? null,
    isLocked: error?.code === "VAULT_LOCKED",
    isLoading: query.isLoading,
    isSaving: saveMutation.isPending || deleteMutation.isPending,
    error,
    setValue: async (nextValue: T, explicitExpectedVersion?: number): Promise<VaultEntryMeta> => {
      const expectedVersion =
        explicitExpectedVersion !== undefined
          ? explicitExpectedVersion
          : options.useCas
            ? currentVersion
            : undefined;
      return saveMutation.mutateAsync({ nextValue, expectedVersion });
    },
    remove: (): Promise<{ deleted: boolean }> =>
      deleteMutation.mutateAsync(options.useCas && currentVersion > 0 ? currentVersion : undefined),
    lockProtected: (): Promise<void> => lockMutation.mutateAsync(),
    refetch: query.refetch,
  };
}

export interface UseMicrophoneResult {
  stream: MicrophoneStreamHandle | null;
  isActive: boolean;
  isSuspended: boolean;
  isOpening: boolean;
  latestFrame: MediaAudioFrameEvent | null;
  error: DaydreamError | null;
  start(): Promise<MicrophoneStreamHandle>;
  stop(): Promise<void>;
}

/** Manages a microphone stream handle lifecycle and audio frames. */
export function useMicrophone(options: MicrophoneStreamOptions = {}): UseMicrophoneResult {
  const optionsRef = useRef(options);
  optionsRef.current = options;
  const handleRef = useRef<MicrophoneStreamHandle | null>(null);
  const cleanupsRef = useRef<Array<() => void>>([]);
  const mountedRef = useRef(true);
  const openSeqRef = useRef(0);
  const [stream, setStream] = useState<MicrophoneStreamHandle | null>(null);
  const [isActive, setIsActive] = useState(false);
  const [isSuspended, setIsSuspended] = useState(false);
  const [isOpening, setIsOpening] = useState(false);
  const [latestFrame, setLatestFrame] = useState<MediaAudioFrameEvent | null>(null);
  const [error, setError] = useState<DaydreamError | null>(null);

  const cleanupListeners = (): void => {
    for (const cleanup of cleanupsRef.current) {
      try {
        cleanup();
      } catch {
        // Listener cleanup must continue after a failure.
      }
    }
    cleanupsRef.current = [];
  };

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      openSeqRef.current += 1;
      for (const cleanup of cleanupsRef.current) {
        try {
          cleanup();
        } catch {
          // Listener cleanup must continue after a failure.
        }
      }
      cleanupsRef.current = [];
      const handle = handleRef.current;
      handleRef.current = null;
      if (handle) {
        void handle.close().catch(() => {});
      }
    };
  }, []);

  const start = async (): Promise<MicrophoneStreamHandle> => {
    const sequence = ++openSeqRef.current;
    setError(null);
    setIsOpening(true);
    const previous = handleRef.current;
    cleanupListeners();
    handleRef.current = null;
    if (previous) {
      if (mountedRef.current) setStream(null);
      try {
        await previous.close();
      } catch {
        // Replacing a stale stream is best effort.
      }
    }
    try {
      const handle = await media.openMicrophone(optionsRef.current);
      if (sequence !== openSeqRef.current || !mountedRef.current) {
        void handle.close().catch(() => {});
        return handle;
      }
      handleRef.current = handle;
      setStream(handle);
      setIsActive(handle.state === "active");
      setIsSuspended(handle.state === "suspended");
      setLatestFrame(null);
      const offFrame = handle.onAudioFrame((frame) => {
        if (mountedRef.current) setLatestFrame(frame);
      });
      const offState = handle.onStateChange((event) => {
        if (!mountedRef.current) return;
        setIsActive(event.state === "active");
        setIsSuspended(event.state === "suspended");
      });
      cleanupsRef.current = [offFrame, offState];
      return handle;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      if (mountedRef.current) {
        setError(converted);
        setStream(null);
        setIsActive(false);
        setIsSuspended(false);
      }
      throw converted;
    } finally {
      if (mountedRef.current) setIsOpening(false);
    }
  };

  const stop = async (): Promise<void> => {
    openSeqRef.current += 1;
    const handle = handleRef.current;
    cleanupListeners();
    handleRef.current = null;
    if (mountedRef.current) {
      setStream(null);
      setIsActive(false);
      setIsSuspended(false);
      setLatestFrame(null);
    }
    if (!handle) return;
    try {
      await handle.close();
    } catch (cause) {
      const converted = toDaydreamError(cause);
      if (mountedRef.current) setError(converted);
      throw converted;
    }
  };

  return {
    stream,
    isActive,
    isSuspended,
    isOpening,
    latestFrame,
    error,
    start,
    stop,
  };
}

export interface UseCameraResult {
  stream: CameraStreamHandle | null;
  isActive: boolean;
  isSuspended: boolean;
  isOpening: boolean;
  latestFrame: MediaVideoFrameEvent | null;
  error: DaydreamError | null;
  start(): Promise<CameraStreamHandle>;
  stop(): Promise<void>;
  capturePhoto(photoOptions?: CapturePhotoOptions): Promise<CapturedPhoto>;
}

/** Manages a camera stream handle lifecycle, video frames and photo capture. */
export function useCamera(options: CameraStreamOptions = {}): UseCameraResult {
  const optionsRef = useRef(options);
  optionsRef.current = options;
  const handleRef = useRef<CameraStreamHandle | null>(null);
  const cleanupsRef = useRef<Array<() => void>>([]);
  const mountedRef = useRef(true);
  const openSeqRef = useRef(0);
  const [stream, setStream] = useState<CameraStreamHandle | null>(null);
  const [isActive, setIsActive] = useState(false);
  const [isSuspended, setIsSuspended] = useState(false);
  const [isOpening, setIsOpening] = useState(false);
  const [latestFrame, setLatestFrame] = useState<MediaVideoFrameEvent | null>(null);
  const [error, setError] = useState<DaydreamError | null>(null);

  const cleanupListeners = (): void => {
    for (const cleanup of cleanupsRef.current) {
      try {
        cleanup();
      } catch {
        // Listener cleanup must continue after a failure.
      }
    }
    cleanupsRef.current = [];
  };

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      openSeqRef.current += 1;
      for (const cleanup of cleanupsRef.current) {
        try {
          cleanup();
        } catch {
          // Listener cleanup must continue after a failure.
        }
      }
      cleanupsRef.current = [];
      const handle = handleRef.current;
      handleRef.current = null;
      if (handle) {
        void handle.close().catch(() => {});
      }
    };
  }, []);

  const start = async (): Promise<CameraStreamHandle> => {
    const sequence = ++openSeqRef.current;
    setError(null);
    setIsOpening(true);
    const previous = handleRef.current;
    cleanupListeners();
    handleRef.current = null;
    if (previous) {
      if (mountedRef.current) setStream(null);
      try {
        await previous.close();
      } catch {
        // Replacing a stale stream is best effort.
      }
    }
    try {
      const handle = await media.openCamera(optionsRef.current);
      if (sequence !== openSeqRef.current || !mountedRef.current) {
        void handle.close().catch(() => {});
        return handle;
      }
      handleRef.current = handle;
      setStream(handle);
      setIsActive(handle.state === "active");
      setIsSuspended(handle.state === "suspended");
      setLatestFrame(null);
      const offFrame = handle.onVideoFrame((frame) => {
        if (mountedRef.current) setLatestFrame(frame);
      });
      const offState = handle.onStateChange((event) => {
        if (!mountedRef.current) return;
        setIsActive(event.state === "active");
        setIsSuspended(event.state === "suspended");
      });
      cleanupsRef.current = [offFrame, offState];
      return handle;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      if (mountedRef.current) {
        setError(converted);
        setStream(null);
        setIsActive(false);
        setIsSuspended(false);
      }
      throw converted;
    } finally {
      if (mountedRef.current) setIsOpening(false);
    }
  };

  const stop = async (): Promise<void> => {
    openSeqRef.current += 1;
    const handle = handleRef.current;
    cleanupListeners();
    handleRef.current = null;
    if (mountedRef.current) {
      setStream(null);
      setIsActive(false);
      setIsSuspended(false);
      setLatestFrame(null);
    }
    if (!handle) return;
    try {
      await handle.close();
    } catch (cause) {
      const converted = toDaydreamError(cause);
      if (mountedRef.current) setError(converted);
      throw converted;
    }
  };

  const capturePhoto = async (photoOptions?: CapturePhotoOptions): Promise<CapturedPhoto> => {
    setError(null);
    try {
      return await media.capturePhoto(photoOptions);
    } catch (cause) {
      const converted = toDaydreamError(cause);
      if (mountedRef.current) setError(converted);
      throw converted;
    }
  };

  return {
    stream,
    isActive,
    isSuspended,
    isOpening,
    latestFrame,
    error,
    start,
    stop,
    capturePhoto,
  };
}

export interface UseAudioPlayerResult {
  muted: boolean;
  allowed: boolean;
  playing: boolean;
  error: DaydreamError | null;
  setPlaying(playing: boolean, title?: string): Promise<ForegroundAudioState>;
}

/** Coordinates foreground audio playback state with the host capsule controls. */
export function useAudioPlayer(): UseAudioPlayerResult {
  const [muted, setMuted] = useState(false);
  const [allowed, setAllowed] = useState(true);
  const [playing, setPlaying] = useState(false);
  const [error, setError] = useState<DaydreamError | null>(null);
  useEffect(() => {
    return audio.onControl((event) => {
      setMuted(event.muted);
      if (event.action === "pause" || event.action === "stop") {
        setPlaying(false);
      } else if (event.action === "resume") {
        setPlaying(true);
      }
    });
  }, []);
  const setPlayingState = async (
    nextPlaying: boolean,
    title?: string,
  ): Promise<ForegroundAudioState> => {
    setError(null);
    try {
      const result = await audio.reportPlaybackState(nextPlaying, title);
      setMuted(result.muted);
      setAllowed(result.allowed);
      setPlaying(result.allowed ? nextPlaying : false);
      return result;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setError(converted);
      throw converted;
    }
  };
  return {
    muted,
    allowed,
    playing,
    error,
    setPlaying: setPlayingState,
  };
}

export interface UseBackgroundAudioResult {
  status: BackgroundAudioStatus | null;
  active: boolean;
  playing: boolean;
  positionSec: number;
  durationSec: number;
  title: string | null;
  error: DaydreamError | null;
  setSource(source: BackgroundAudioSource): Promise<{
    playing: boolean;
    durationSec: number;
    positionSec: number;
    title: string;
  }>;
  play(): Promise<{
    playing: boolean;
    durationSec: number;
    positionSec: number;
    active: boolean;
  }>;
  pause(): Promise<{
    playing: boolean;
    durationSec: number;
    positionSec: number;
    active: boolean;
  }>;
  stop(): Promise<{
    playing: boolean;
    durationSec: number;
    positionSec: number;
    active: boolean;
  }>;
  seek(positionSec: number): Promise<{
    playing: boolean;
    durationSec: number;
    positionSec: number;
    active: boolean;
  }>;
  refetch(): Promise<unknown>;
}

/** Reads and controls host background audio playback. */
export function useBackgroundAudio(): UseBackgroundAudioResult {
  const app = env.getApp();
  const queryClient = useQueryClient();
  const queryKey = ["daydream", "audio", app.slug, "background-status"] as const;
  const query = useQuery({
    queryKey,
    queryFn: () => audio.background.getStatus(),
  });
  const [actionError, setActionError] = useState<DaydreamError | null>(null);
  useEffect(() => {
    return audio.background.onStateChange((event: BackgroundAudioStateEvent) => {
      queryClient.setQueryData<BackgroundAudioStatus>(
        ["daydream", "audio", app.slug, "background-status"],
        (previous) => ({
          active: event.active,
          playing: event.playing,
          durationSec: event.durationSec,
          positionSec: event.positionSec,
          title: event.title !== undefined ? event.title : (previous?.title ?? null),
          subtitle: previous?.subtitle ?? null,
        }),
      );
    });
  }, [queryClient, app.slug]);
  const updateStatus = (partial: Partial<BackgroundAudioStatus>): void => {
    queryClient.setQueryData<BackgroundAudioStatus>(queryKey, (previous) => ({
      active: previous?.active ?? false,
      playing: previous?.playing ?? false,
      durationSec: previous?.durationSec ?? 0,
      positionSec: previous?.positionSec ?? 0,
      title: previous?.title ?? null,
      subtitle: previous?.subtitle ?? null,
      ...partial,
    }));
  };
  async function runAction<R>(action: () => Promise<R>, apply: (result: R) => void): Promise<R> {
    setActionError(null);
    try {
      const result = await action();
      apply(result);
      return result;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setActionError(converted);
      throw converted;
    }
  }
  const setSource = (source: BackgroundAudioSource) =>
    runAction(
      () => audio.background.setSource(source),
      (result) => {
        updateStatus({
          active: true,
          playing: result.playing,
          positionSec: result.positionSec,
          durationSec: result.durationSec,
          title: result.title,
          subtitle: source.subtitle ? source.subtitle.trim() : null,
        });
      },
    );
  const play = () =>
    runAction(
      () => audio.background.play(),
      (result) => {
        updateStatus({
          active: result.active,
          playing: result.playing,
          positionSec: result.positionSec,
          durationSec: result.durationSec,
        });
      },
    );
  const pause = () =>
    runAction(
      () => audio.background.pause(),
      (result) => {
        updateStatus({
          active: result.active,
          playing: result.playing,
          positionSec: result.positionSec,
          durationSec: result.durationSec,
        });
      },
    );
  const stop = () =>
    runAction(
      () => audio.background.stop(),
      (result) => {
        updateStatus({
          active: result.active,
          playing: result.playing,
          positionSec: result.positionSec,
          durationSec: result.durationSec,
        });
      },
    );
  const seek = (positionSec: number) =>
    runAction(
      () => audio.background.seek(positionSec),
      (result) => {
        updateStatus({
          active: result.active,
          playing: result.playing,
          positionSec: result.positionSec,
          durationSec: result.durationSec,
        });
      },
    );
  const status = query.data ?? null;
  return {
    status,
    active: status?.active ?? false,
    playing: status?.playing ?? false,
    positionSec: status?.positionSec ?? 0,
    durationSec: status?.durationSec ?? 0,
    title: status?.title ?? null,
    error: query.error ? toDaydreamError(query.error) : actionError,
    setSource,
    play,
    pause,
    stop,
    seek,
    refetch: query.refetch,
  };
}

export interface UseLocationResult {
  position: LocationPosition | null;
  isLoading: boolean;
  error: DaydreamError | null;
  locate(overrideOptions?: LocationOptions): Promise<LocationPosition>;
}

/** Requests the current device position with optional overrides. */
export function useLocation(options: LocationOptions = {}): UseLocationResult {
  const optionsRef = useRef(options);
  optionsRef.current = options;
  const [position, setPosition] = useState<LocationPosition | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<DaydreamError | null>(null);
  const locate = async (overrideOptions?: LocationOptions): Promise<LocationPosition> => {
    setIsLoading(true);
    setError(null);
    try {
      const result = await locationApi.getCurrentPosition({
        ...optionsRef.current,
        ...(overrideOptions ?? {}),
      });
      setPosition(result);
      return result;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setError(converted);
      throw converted;
    } finally {
      setIsLoading(false);
    }
  };
  return { position, isLoading, error, locate };
}

export interface UseNotificationsResult {
  scheduled: ScheduledNotificationItem[];
  isLoading: boolean;
  isSending: boolean;
  error: DaydreamError | null;
  send(input: NotificationSendInput): Promise<NotificationSendResult>;
  schedule(input: NotificationScheduleInput): Promise<NotificationScheduleResult>;
  cancel(id: string): Promise<{ cancelledCount: number }>;
  cancelAll(): Promise<{ cancelledCount: number }>;
  refetch(): Promise<unknown>;
}

/** Sends notifications and manages scheduled notification timers. */
export function useNotifications(): UseNotificationsResult {
  const app = env.getApp();
  const query = useQuery({
    queryKey: ["daydream", "notifications", app.slug],
    queryFn: () => appNotifications.listScheduled(),
  });
  const [isSending, setIsSending] = useState(false);
  const [actionError, setActionError] = useState<DaydreamError | null>(null);
  const send = async (input: NotificationSendInput): Promise<NotificationSendResult> => {
    setIsSending(true);
    setActionError(null);
    try {
      return await appNotifications.send(input);
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setActionError(converted);
      throw converted;
    } finally {
      setIsSending(false);
    }
  };
  const schedule = async (
    input: NotificationScheduleInput,
  ): Promise<NotificationScheduleResult> => {
    setIsSending(true);
    setActionError(null);
    try {
      const result = await appNotifications.schedule(input);
      await query.refetch();
      return result;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setActionError(converted);
      throw converted;
    } finally {
      setIsSending(false);
    }
  };
  const cancel = async (id: string): Promise<{ cancelledCount: number }> => {
    setIsSending(true);
    setActionError(null);
    try {
      const result = await appNotifications.cancel(id);
      await query.refetch();
      return result;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setActionError(converted);
      throw converted;
    } finally {
      setIsSending(false);
    }
  };
  const cancelAll = async (): Promise<{ cancelledCount: number }> => {
    setIsSending(true);
    setActionError(null);
    try {
      const result = await appNotifications.cancelAll();
      await query.refetch();
      return result;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setActionError(converted);
      throw converted;
    } finally {
      setIsSending(false);
    }
  };
  return {
    scheduled: query.data ?? [],
    isLoading: query.isLoading,
    isSending,
    error: query.error ? toDaydreamError(query.error) : actionError,
    send,
    schedule,
    cancel,
    cancelAll,
    refetch: query.refetch,
  };
}

export interface UseWakeLockResult {
  active: boolean;
  isPending: boolean;
  error: DaydreamError | null;
  request(): Promise<{ active: boolean }>;
  release(): Promise<{ active: false }>;
}

/** Manages a display wake lock that is released on unmount or backgrounding. */
export function useWakeLock(): UseWakeLockResult {
  const [active, setActive] = useState(false);
  const [isPending, setIsPending] = useState(false);
  const [error, setError] = useState<DaydreamError | null>(null);
  const activeRef = useRef(false);
  useEffect(() => {
    const offVisibility = env.onVisibilityChange((visible) => {
      if (!visible) {
        activeRef.current = false;
        setActive(false);
      }
    });
    return () => {
      offVisibility();
      if (activeRef.current) {
        activeRef.current = false;
        void displayApi.releaseWakeLock().catch(() => {});
      }
    };
  }, []);
  const request = async (): Promise<{ active: boolean }> => {
    setIsPending(true);
    setError(null);
    try {
      const result = await displayApi.requestWakeLock();
      const nextActive = result.active === true;
      activeRef.current = nextActive;
      setActive(nextActive);
      return result;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setError(converted);
      throw converted;
    } finally {
      setIsPending(false);
    }
  };
  const release = async (): Promise<{ active: false }> => {
    setIsPending(true);
    setError(null);
    try {
      const result = await displayApi.releaseWakeLock();
      activeRef.current = false;
      setActive(false);
      return result;
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setError(converted);
      throw converted;
    } finally {
      setIsPending(false);
    }
  };
  return { active, isPending, error, request, release };
}

export interface UseHapticsResult {
  trigger(kind?: HapticKind): Promise<void>;
  error: DaydreamError | null;
}

/** Triggers host haptic feedback patterns. */
export function useHaptics(): UseHapticsResult {
  const [error, setError] = useState<DaydreamError | null>(null);
  const trigger = async (kind?: HapticKind): Promise<void> => {
    setError(null);
    try {
      await hapticsApi.trigger(kind);
    } catch (cause) {
      const converted = toDaydreamError(cause);
      setError(converted);
      throw converted;
    }
  };
  return { trigger, error };
}
