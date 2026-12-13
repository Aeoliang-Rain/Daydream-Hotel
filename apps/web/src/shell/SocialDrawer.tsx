import {
  type CommentDto,
  REACTION_LABELS,
  REACTION_TYPES,
  type ReactionSummaryDto,
  type ReactionType,
  type SocialSummaryDto,
} from "@daydream/contracts";
import { apiFetch, currentSession, resolveApiUrl, scopeHeaders } from "@daydream/sdk/host";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
  Button,
  Input,
  ReactionSvgIcon,
  Skeleton,
  toast,
} from "@daydream/ui";
import { OverlayDrawer } from "@fluentui/react-components";
import {
  ChatRegular as MessageSquare,
  SendRegular as Send,
  DeleteRegular as Trash2,
  DismissRegular as X,
} from "@fluentui/react-icons";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  type FormEvent,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { MemberAvatar } from "./MemberAvatar.js";
import { formatRelativeTime } from "./queries.js";

const narrowScreen = globalThis.matchMedia?.("(width < 768px)");
function subscribeWidth(update: () => void) {
  narrowScreen?.addEventListener("change", update);
  return () => narrowScreen?.removeEventListener("change", update);
}

/**
 * 平台通用互动抽屉（DH-SPEC-01 section 6.1 & 6.3）：
 * - 桌面 / 平板（>= 768px）：右侧固定滑出 Sheet（320px 宽）
 * - 移动端（< 768px）：底部浮层 Drawer（最大高度 80dvh，含底部安全区，不挤占主文档流）
 */
export function SocialDrawer({
  open,
  appSlug,
  generation,
  appName,
  targetKey,
  targetTitle,
  onClose,
}: {
  open: boolean;
  appSlug: string;
  generation?: number;
  appName: string;
  targetKey: string;
  targetTitle: string | null;
  onClose: () => void;
}) {
  const session = currentSession();
  const mobile = useSyncExternalStore(subscribeWidth, () => narrowScreen?.matches ?? false);
  // The drawer can be opened by either the toolbar or a guest, without a DialogTrigger.
  const opener = useRef<HTMLElement | null>(null);
  useLayoutEffect(() => {
    if (open) {
      opener.current =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
    } else {
      if (opener.current?.isConnected) opener.current.focus({ preventScroll: true });
      opener.current = null;
    }
  }, [open]);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const live = () => mounted.current && session === currentSession();
  const [draft, setDraft] = useState("");
  const queryClient = useQueryClient();
  const headers = scopeHeaders({ callerScope: appSlug, sandboxGeneration: generation });
  const summaryKey = ["daydream", "social-summary", appSlug, targetKey, generation] as const;

  const summaryQuery = useQuery({
    queryKey: summaryKey,
    enabled: open,
    queryFn: async ({ signal }) => {
      const data = await apiFetch<SocialSummaryDto>(
        `/api/v1/social/apps/${encodeURIComponent(appSlug)}/summary?targetKey=${encodeURIComponent(targetKey)}`,
        { headers, signal },
      );
      return {
        ...data,
        comments: data.comments.map((c) => ({
          ...c,
          author: {
            ...c.author,
            avatarUrl: c.author.avatarUrl ? resolveApiUrl(c.author.avatarUrl) : null,
          },
        })),
      };
    },
  });

  const reactionMutation = useMutation({
    mutationFn: (reactionType: ReactionType) =>
      apiFetch<ReactionSummaryDto>(
        `/api/v1/social/apps/${encodeURIComponent(appSlug)}/reactions/toggle`,
        {
          headers,
          method: "POST",
          body: JSON.stringify({ targetKey, reactionType }),
        },
      ),
    onMutate: async (reactionType) => {
      await queryClient.cancelQueries({ queryKey: summaryKey });
      if (!live()) throw Error("会话已结束");
      const prev = queryClient.getQueryData<SocialSummaryDto>(summaryKey);
      if (prev) {
        const has = prev.reactions.viewerReacted.includes(reactionType);
        queryClient.setQueryData<SocialSummaryDto>(summaryKey, {
          ...prev,
          reactions: {
            counts: {
              ...prev.reactions.counts,
              [reactionType]: Math.max(0, prev.reactions.counts[reactionType] + (has ? -1 : 1)),
            },
            viewerReacted: has
              ? prev.reactions.viewerReacted.filter((r) => r !== reactionType)
              : [...prev.reactions.viewerReacted, reactionType],
          },
        });
      }
      return { prev };
    },
    onError: (err, _vars, ctx) => {
      if (!live()) return;
      if (ctx?.prev) {
        queryClient.setQueryData(summaryKey, ctx.prev);
      }
      toast.error(err instanceof Error ? err.message : "表态失败");
    },
    onSettled: () => {
      if (!live()) return;
      void queryClient.invalidateQueries({ queryKey: summaryKey });
      void queryClient.invalidateQueries({ queryKey: ["daydream", "lobby-meta"] });
    },
  });

  const commentMutation = useMutation({
    mutationFn: (content: string) =>
      apiFetch<CommentDto>(`/api/v1/social/apps/${encodeURIComponent(appSlug)}/comments`, {
        headers,
        method: "POST",
        body: JSON.stringify({ targetKey, content }),
      }),
    onSuccess: () => {
      if (!live()) return;
      setDraft("");
      void queryClient.invalidateQueries({ queryKey: summaryKey });
      void queryClient.invalidateQueries({ queryKey: ["daydream", "lobby-meta"] });
      void queryClient.invalidateQueries({ queryKey: ["daydream", "feed"] });
    },
    onError: (err) => {
      if (!live()) return;
      toast.error(err instanceof Error ? err.message : "评论发送失败");
    },
  });

  const deleteCommentMutation = useMutation({
    mutationFn: (commentId: string) =>
      apiFetch<{ deleted: boolean }>(`/api/v1/social/comments/${encodeURIComponent(commentId)}`, {
        headers,
        method: "DELETE",
      }),
    onSuccess: () => {
      if (!live()) return;
      void queryClient.invalidateQueries({ queryKey: summaryKey });
      void queryClient.invalidateQueries({ queryKey: ["daydream", "lobby-meta"] });
      void queryClient.invalidateQueries({ queryKey: ["daydream", "feed"] });
      toast.success("评论已删除");
    },
    onError: (err) => {
      if (!live()) return;
      toast.error(err instanceof Error ? err.message : "删除评论失败");
    },
  });

  if (!open) return null;

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const content = draft.trim();
    if (!content || commentMutation.isPending) return;
    commentMutation.mutate(content);
  }

  const summary = summaryQuery.data;
  const headerLabel = targetTitle ? `${appName} · ${targetTitle}` : `${appName} · 互动与评论`;

  return (
    <OverlayDrawer
      open={open}
      position={mobile ? "bottom" : "end"}
      style={{
        alignItems: "stretch",
        ...(mobile && {
          height: "80dvh",
          maxHeight: "80dvh",
          paddingBottom: "env(safe-area-inset-bottom, 0px)",
        }),
      }}
      aria-label={headerLabel}
      onOpenChange={(_, data) => {
        if (!data.open) onClose();
      }}
    >
      {/* 移动端顶部拖拽指示条 */}
      <div className="flex justify-center pt-2.5 md:hidden">
        <div className="h-1 w-10 rounded-full bg-border" />
      </div>

      <div className="flex items-center justify-between gap-2 border-b border-border px-4 py-3">
        <div className="min-w-0">
          <h2 className="truncate text-xs font-semibold text-foreground">{headerLabel}</h2>
          <p className="text-xs text-muted-foreground tabular-nums">
            共 {summary?.comments.length ?? 0} 条成员留言
          </p>
        </div>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          onClick={onClose}
          aria-label="关闭互动抽屉"
        >
          <X width={15} height={15} />
        </Button>
      </div>

      {/* 4 项纯 SVG 标准表态胶囊栏 */}
      <div className="border-b border-border px-4 py-3">
        <div className="flex flex-wrap gap-2">
          {REACTION_TYPES.map((type) => {
            const count = summary?.reactions.counts[type] ?? 0;
            const active = summary?.reactions.viewerReacted.includes(type) ?? false;
            return (
              <button
                key={type}
                type="button"
                onClick={() => reactionMutation.mutate(type)}
                className={`inline-flex min-h-9 items-center gap-1.5 rounded-full px-3 text-xs font-medium transition-colors cursor-pointer ${
                  active
                    ? "bg-accent/14 text-accent ring-1 ring-accent"
                    : "bg-secondary text-secondary-foreground hover:bg-secondary/80"
                }`}
              >
                <ReactionSvgIcon type={type} size={13} />
                <span>{REACTION_LABELS[type]}</span>
                <span className="tabular-nums">{count}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* 评论列表 */}
      <section
        aria-label="成员留言"
        className="min-h-0 flex-1 space-y-2.5 overflow-y-auto overscroll-contain p-4"
      >
        {summaryQuery.isLoading ? (
          <>
            <Skeleton className="h-16 w-full" />
            <Skeleton className="h-16 w-full" />
          </>
        ) : !summary || summary.comments.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-2 py-10 text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-secondary text-muted-foreground">
              <MessageSquare width={24} height={24} />
            </div>
            <p className="text-xs font-medium text-foreground">还没有留言讨论</p>
            <p className="text-xs text-muted-foreground">写下第一条体验反馈或改进点子</p>
          </div>
        ) : (
          summary.comments.map((comment) => (
            <div key={comment.id} className="rounded-lg bg-secondary p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <MemberAvatar
                    callerScope={appSlug}
                    sandboxGeneration={generation}
                    size="xs"
                    displayName={comment.author.displayName}
                    avatarUrl={comment.author.avatarUrl}
                  />
                  <span className="truncate font-medium text-foreground">
                    {comment.author.displayName}
                  </span>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <span className="text-muted-foreground tabular-nums">
                    {formatRelativeTime(comment.createdAt)}
                  </span>
                  {comment.canDelete && (
                    <AlertDialog>
                      <AlertDialogTrigger asChild>
                        <button
                          type="button"
                          aria-label="删除评论"
                          className="inline-flex h-7 w-7 items-center justify-center rounded-md text-muted-foreground hover:bg-card hover:text-destructive cursor-pointer"
                        >
                          <Trash2 width={13} height={13} />
                        </button>
                      </AlertDialogTrigger>
                      <AlertDialogContent>
                        <AlertDialogHeader>
                          <AlertDialogTitle>确认删除这条评论？</AlertDialogTitle>
                          <AlertDialogDescription>
                            删除后评论将从抽屉与大堂共创动态流中同步撤下。
                          </AlertDialogDescription>
                        </AlertDialogHeader>
                        <AlertDialogFooter>
                          <AlertDialogCancel>取消</AlertDialogCancel>
                          <AlertDialogAction
                            onClick={() => deleteCommentMutation.mutate(comment.id)}
                          >
                            确认删除
                          </AlertDialogAction>
                        </AlertDialogFooter>
                      </AlertDialogContent>
                    </AlertDialog>
                  )}
                </div>
              </div>
              <p className="mt-1.5 whitespace-pre-wrap break-words pl-7 leading-relaxed text-foreground/90">
                {comment.content}
              </p>
            </div>
          ))
        )}
      </section>

      {/* 发送评论表单 */}
      <form
        onSubmit={handleSubmit}
        className="flex shrink-0 items-center gap-2 border-t border-border p-3"
      >
        <Input
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          maxLength={1000}
          placeholder="写下你的反馈..."
          className="h-10 min-w-0 text-xs"
        />
        <Button
          type="submit"
          disabled={!draft.trim() || commentMutation.isPending}
          className="shrink-0"
        >
          <Send width={14} height={14} />
          <span>发送</span>
        </Button>
      </form>
    </OverlayDrawer>
  );
}
