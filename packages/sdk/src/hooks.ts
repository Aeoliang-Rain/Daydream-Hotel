import type {
  ActivityEventDto,
  CollectionOrder,
  CollectionPatchMode,
  CollectionRecordDto,
  KvScope,
  KvValueDto,
  MemberSummary,
  UploadedFileDto,
} from "@daydream/contracts";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { rpc } from "./guest.js";
import { toast } from "./notifications.js";
import { DaydreamApiError, maxUploadBytes, resolveFileUrl as resolveApiUrl } from "./public.js";
function bound(extra: unknown[], options?: unknown) {
  if (
    extra.length > 0 ||
    (options !== undefined &&
      (!options ||
        typeof options !== "object" ||
        "appSlug" in options ||
        "explicitSlug" in options))
  )
    throw Error("不允许覆盖作用域");
}
import { type OpenCommentDrawerParams, useDaydreamHost, useMiniAppSlug } from "./context.js";

export interface TypedCollectionRecord<T> extends Omit<CollectionRecordDto, "data"> {
  data: T;
}

/** 1. 获取全体活跃成员列表 */
export function useMembers(...extra: []) {
  bound(extra);
  useMiniAppSlug();
  const query = useQuery({
    queryKey: ["daydream", "members"],
    queryFn: async () => {
      const list = await rpc<MemberSummary[]>("members");
      return list.map((m) => ({
        ...m,
        avatarUrl: m.avatarUrl ? resolveApiUrl(m.avatarUrl) : null,
      }));
    },
  });

  return {
    members: query.data ?? [],
    isLoading: query.isLoading,
    error: query.error,
    refetch: query.refetch,
  };
}

/** 2. 免写后台键值存储（支持 user 个人偏好与 app 应用全局单例，内置 CAS 乐观锁与冲突回显） */
export function useMiniAppKV<T>(
  key: string,
  options: {
    scope?: KvScope;
    defaultValue: T;
    useCas?: boolean;
  },
  ...extra: []
) {
  bound(extra, options);
  const slug = useMiniAppSlug();
  const scope = options.scope ?? "user";
  const queryClient = useQueryClient();
  const queryKey = ["daydream", "kv", slug, scope, key] as const;

  const query = useQuery({
    queryKey,
    queryFn: () => rpc<KvValueDto>("read", { key, scope }),
  });

  const saveMutation = useMutation({
    mutationFn: async (params: { nextValue: T; expectedVersion?: number }) => {
      const body: Record<string, unknown> = {
        scope,
        value: params.nextValue,
      };
      if (params.expectedVersion !== undefined) {
        body.expectedVersion = params.expectedVersion;
      }
      return rpc<KvValueDto>("write", { key, body });
    },
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKey, updated);
    },
    onError: (err) => {
      if (err instanceof DaydreamApiError && err.code === "CONFLICT_VERSION") {
        void queryClient.invalidateQueries({ queryKey });
        toast.warning("该配置刚被更新，已为你同步最新版本");
      } else {
        toast.error(err instanceof Error ? err.message : "保存配置失败");
      }
    },
  });

  const deleteMutation = useMutation({
    mutationFn: () => rpc<{ deleted: boolean }>("remove", { key, scope }),
    onSuccess: () => {
      queryClient.setQueryData(queryKey, { value: null, version: 0 });
    },
  });

  const currentVersion = query.data?.version ?? 0;
  const resolvedValue =
    query.data && query.data.value !== null && query.data.value !== undefined
      ? (query.data.value as T)
      : options.defaultValue;

  return {
    value: resolvedValue,
    version: currentVersion,
    isLoading: query.isLoading,
    isSaving: saveMutation.isPending,
    setValue: async (nextValue: T, explicitExpectedVersion?: number) => {
      const expectedVersion =
        explicitExpectedVersion !== undefined
          ? explicitExpectedVersion
          : options.useCas
            ? currentVersion
            : undefined;
      return saveMutation.mutateAsync({ nextValue, expectedVersion });
    },
    remove: () => deleteMutation.mutateAsync(),
  };
}

/**
 * 3. 免写后台共享结构化列表集合（支持 JSONB GIN 过滤、自动全量游标拉取保障跨页全局排名、CAS 409 冲突自动刷新）
 */
export function useMiniAppCollection<T extends Record<string, unknown>>(
  collection: string,
  options?: {
    filter?: Record<string, unknown>;
    order?: CollectionOrder;
    mineOnly?: boolean;
    limit?: number;
    /** 默认为 true：自动沿游标读取完整集合，确保客户端全局票数排序在 >50 条记录时依然准确无截断 */
    fetchAll?: boolean;
  },
  ...extra: []
) {
  bound(extra, options);
  const slug = useMiniAppSlug();
  const queryClient = useQueryClient();
  const order = options?.order ?? "desc";
  const mineOnly = options?.mineOnly ?? false;
  const limit = options?.limit ?? 100;
  const fetchAll = options?.fetchAll ?? true;
  const filterKey = options?.filter ? JSON.stringify(options.filter) : "";

  const queryKey = [
    "daydream",
    "collection",
    slug,
    collection,
    order,
    mineOnly,
    filterKey,
    fetchAll,
    limit,
  ] as const;

  const query = useQuery({
    queryKey,
    queryFn: async (): Promise<TypedCollectionRecord<T>[]> => {
      const all: TypedCollectionRecord<T>[] = [];
      let cursor: string | null = null;
      const cursors = new Set<string>();

      do {
        const page: {
          data: CollectionRecordDto[];
          meta: { hasMore: boolean; nextCursor: string | null };
        } = await rpc<{
          data: CollectionRecordDto[];
          meta: { hasMore: boolean; nextCursor: string | null };
        }>("list", { collection, limit, order, mineOnly, filter: filterKey, cursor });
        for (const item of page.data) {
          all.push({
            ...item,
            data: item.data as T,
            createdBy: {
              ...item.createdBy,
              avatarUrl: item.createdBy.avatarUrl ? resolveApiUrl(item.createdBy.avatarUrl) : null,
            },
          });
        }

        if (!fetchAll || !page.meta.hasMore) break;
        cursor = page.meta.nextCursor;
        if (!cursor || cursors.has(cursor)) {
          throw new Error("集合分页游标无效，请刷新后重试");
        }
        cursors.add(cursor);
      } while (cursor);

      return all;
    },
  });

  const createMutation = useMutation({
    mutationFn: async (data: T) => {
      const created = await rpc<CollectionRecordDto>("create", { collection, body: { data } });
      return created as unknown as TypedCollectionRecord<T>;
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["daydream", "collection", slug, collection],
      });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "提交记录失败，请检查输入后重试");
    },
  });

  const patchMutation = useMutation({
    mutationFn: async (params: {
      id: string;
      partial: Partial<T>;
      expectedVersion?: number;
      mode?: CollectionPatchMode;
    }) => {
      const updated = await rpc<CollectionRecordDto>("patch", {
        collection,
        id: params.id,
        body: {
          patch: params.partial,
          mode: params.mode ?? "shallow_merge",
          expectedVersion: params.expectedVersion,
        },
      });
      return updated as unknown as TypedCollectionRecord<T>;
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["daydream", "collection", slug, collection],
      });
    },
    onError: (err) => {
      if (err instanceof DaydreamApiError && err.code === "CONFLICT_VERSION") {
        void queryClient.invalidateQueries({
          queryKey: ["daydream", "collection", slug, collection],
        });
        toast.warning("该记录刚被其他成员更新，已自动刷新最新状态");
      } else {
        toast.error(err instanceof Error ? err.message : "更新记录失败");
      }
    },
  });

  const removeMutation = useMutation({
    mutationFn: async (id: string) => {
      await rpc("delete", { collection, id });
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["daydream", "collection", slug, collection],
      });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "删除记录失败");
    },
  });

  return {
    error: query.error,
    records: query.data ?? [],
    isLoading: query.isLoading,
    isCreating: createMutation.isPending,
    isPatching: patchMutation.isPending,
    create: (data: T) => createMutation.mutateAsync(data),
    patch: (
      id: string,
      partial: Partial<T>,
      opts?: { expectedVersion?: number; mode?: CollectionPatchMode },
    ) =>
      patchMutation.mutateAsync({
        id,
        partial,
        expectedVersion: opts?.expectedVersion,
        mode: opts?.mode,
      }),
    remove: (id: string) => removeMutation.mutateAsync(id),
    refetch: query.refetch,
  };
}

/** 4. 受控图片与文件上传 Hook */
export function useFileUpload(...extra: []) {
  bound(extra);
  useMiniAppSlug();
  const [isUploading, setIsUploading] = useState(false);
  async function upload(file: File, ...extra: []): Promise<UploadedFileDto> {
    bound(extra, file);
    setIsUploading(true);
    try {
      if (file.size > maxUploadBytes()) throw Error("文件超出上传限制");
      return await rpc<UploadedFileDto>("upload", { file });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "上传文件失败");
      throw err;
    } finally {
      setIsUploading(false);
    }
  }

  return { upload, isUploading };
}

/** 5. 社交互动抽屉联动与大堂里程碑广播 Hook */
export function useSocialActions(...extra: []) {
  bound(extra);
  useMiniAppSlug();
  const host = useDaydreamHost();
  const queryClient = useQueryClient();

  function openCommentDrawer(params?: OpenCommentDrawerParams) {
    return host.openCommentDrawer(params);
  }

  async function announceToLobby(
    summary: string,
    eventType: "milestone" | "app_updated" = "milestone",
  ): Promise<ActivityEventDto> {
    const evt = await rpc<ActivityEventDto>("announce", { summary, eventType });
    void queryClient.invalidateQueries({ queryKey: ["daydream", "feed"] });
    toast.success("已同步动态至灵感大堂");
    return evt;
  }

  return {
    openCommentDrawer,
    requestShareCard: host.requestShareCard,
    announceToLobby,
  };
}
