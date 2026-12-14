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
import { type FilePickOptions, files } from "./files.js";
import { host } from "./host-control.js";
import { type KvValue, kv } from "./kv.js";
import { members } from "./members.js";
import { net, type NetAccessStatus, type NetRequestInit, type NetResponse } from "./net.js";
import { toast } from "./notifications.js";
import {
  type GuestEnvSnapshot,
  type GuestLaunchContext,
  type GuestSafeArea,
  registerAssetDisposer,
} from "./runtime.js";
import { type AnnounceOptions, social } from "./social.js";
import { user } from "./user.js";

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
