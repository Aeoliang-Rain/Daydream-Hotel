import type {
  ActivityEventDto,
  LobbyMetaDto,
  ReactionSummaryDto,
  ReactionType,
} from "@daydream/contracts";
import { apiFetch, apiFetchPaginated, currentSession, resolveApiUrl } from "@daydream/sdk/host";
import { toast } from "@daydream/ui";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

export function formatRelativeTime(iso: string): string {
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso;
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return "刚刚";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin} 分钟前`;
  const diffHour = Math.floor(diffMin / 60);
  if (diffHour < 24) return `${diffHour} 小时前`;
  const diffDay = Math.floor(diffHour / 24);
  if (diffDay < 7) return `${diffDay} 天前`;
  const d = new Date(ts);
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${m}-${day}`;
}

export function useLobbyMetaQuery() {
  return useQuery({
    queryKey: ["daydream", "lobby-meta"],
    queryFn: () => apiFetch<LobbyMetaDto>("/api/v1/miniapps/lobby-meta"),
  });
}

export function useToggleFavoriteMutation() {
  const queryClient = useQueryClient();
  const session = currentSession();

  return useMutation({
    mutationFn: ({ appSlug, pinned }: { appSlug: string; pinned: boolean }) =>
      apiFetch<{ appSlug: string; pinned: boolean }>(
        `/api/v1/miniapps/${encodeURIComponent(appSlug)}/favorite`,
        {
          method: "POST",
          headers: { "X-Daydream-Caller-Scope": appSlug },
          body: JSON.stringify({ pinned }),
        },
      ),
    onMutate: async ({ appSlug, pinned }) => {
      await queryClient.cancelQueries({ queryKey: ["daydream", "lobby-meta"] });
      if (session !== currentSession()) throw Error("会话已结束");
      const prev = queryClient.getQueryData<LobbyMetaDto>(["daydream", "lobby-meta"]);
      if (prev) {
        const nextFavorites = pinned
          ? prev.favorites.includes(appSlug)
            ? prev.favorites
            : [...prev.favorites, appSlug]
          : prev.favorites.filter((s) => s !== appSlug);
        queryClient.setQueryData<LobbyMetaDto>(["daydream", "lobby-meta"], {
          ...prev,
          favorites: nextFavorites,
        });
      }
      return { prev };
    },
    onError: (err, _vars, ctx) => {
      if (session !== currentSession()) return;
      if (ctx?.prev) {
        queryClient.setQueryData(["daydream", "lobby-meta"], ctx.prev);
      }
      toast.error(err instanceof Error ? err.message : "收藏状态同步失败");
    },
    onSettled: () => {
      if (session !== currentSession()) return;
      void queryClient.invalidateQueries({ queryKey: ["daydream", "lobby-meta"] });
    },
  });
}

export function useToggleRootReactionMutation() {
  const queryClient = useQueryClient();
  const session = currentSession();

  return useMutation({
    mutationFn: ({
      appSlug,
      reactionType,
    }: {
      appSlug: string;
      reactionType: ReactionType;
    }) =>
      apiFetch<ReactionSummaryDto>(
        `/api/v1/social/apps/${encodeURIComponent(appSlug)}/reactions/toggle`,
        {
          method: "POST",
          headers: { "X-Daydream-Caller-Scope": appSlug },
          body: JSON.stringify({ targetKey: "root", reactionType }),
        },
      ),
    onMutate: async ({ appSlug, reactionType }) => {
      await queryClient.cancelQueries({ queryKey: ["daydream", "lobby-meta"] });
      if (session !== currentSession()) throw Error("会话已结束");
      const prev = queryClient.getQueryData<LobbyMetaDto>(["daydream", "lobby-meta"]);
      if (prev) {
        const existing = prev.apps[appSlug] ?? {
          commentCount: 0,
          reactions: {
            counts: { flame: 0, sparkles: 0, thumb_up: 0, heart: 0 },
            viewerReacted: [],
          },
        };
        const already = existing.reactions.viewerReacted.includes(reactionType);
        const nextCount = Math.max(0, existing.reactions.counts[reactionType] + (already ? -1 : 1));
        const nextViewer = already
          ? existing.reactions.viewerReacted.filter((r) => r !== reactionType)
          : [...existing.reactions.viewerReacted, reactionType];

        queryClient.setQueryData<LobbyMetaDto>(["daydream", "lobby-meta"], {
          ...prev,
          apps: {
            ...prev.apps,
            [appSlug]: {
              ...existing,
              reactions: {
                counts: {
                  ...existing.reactions.counts,
                  [reactionType]: nextCount,
                },
                viewerReacted: nextViewer,
              },
            },
          },
        });
      }
      return { prev };
    },
    onError: (err, _vars, ctx) => {
      if (session !== currentSession()) return;
      if (ctx?.prev) {
        queryClient.setQueryData(["daydream", "lobby-meta"], ctx.prev);
      }
      toast.error(err instanceof Error ? err.message : "表态同步失败");
    },
    onSettled: (_data, _err, vars) => {
      if (session !== currentSession()) return;
      void queryClient.invalidateQueries({ queryKey: ["daydream", "lobby-meta"] });
      void queryClient.invalidateQueries({
        queryKey: ["daydream", "social-summary", vars.appSlug, "root"],
      });
    },
  });
}

export function useActivityFeedQuery(limit = 20) {
  return useInfiniteQuery({
    queryKey: ["daydream", "feed", limit],
    initialPageParam: undefined as string | undefined,
    queryFn: async ({ pageParam }) => {
      const qs = new URLSearchParams({ limit: String(limit) });
      if (pageParam) qs.set("cursor", pageParam);
      const res = await apiFetchPaginated<ActivityEventDto>(`/api/v1/social/feed?${qs.toString()}`);
      return {
        data: res.data.map((evt) => ({
          ...evt,
          actor: {
            ...evt.actor,
            avatarUrl: evt.actor.avatarUrl ? resolveApiUrl(evt.actor.avatarUrl) : null,
          },
        })),
        meta: res.meta,
      };
    },
    getNextPageParam: (lastPage) =>
      lastPage.meta.hasMore ? (lastPage.meta.nextCursor ?? undefined) : undefined,
  });
}
