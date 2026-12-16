import type { ActivityEventType } from "@daydream/contracts";
import { Badge, Button, Card, CardDescription, CardTitle, Skeleton } from "@daydream/ui";
import {
  PulseRegular as Activity,
  ChatRegular as MessageCircle,
  RocketRegular as Rocket,
  SparkleRegular as Sparkles,
} from "@fluentui/react-icons";
import { useNavigate } from "react-router";
import { MemberAvatar } from "./MemberAvatar.js";
import { formatRelativeTime, useActivityFeedQuery } from "./queries.js";
import { useRegistry } from "./registry.js";

function eventActionLabel(type: ActivityEventType): string {
  switch (type) {
    case "app_updated":
      return "发布了更新";
    case "comment_posted":
      return "发表了评论";
    case "milestone":
      return "达成了共创动态";
  }
}

function EventTypeIcon({ type }: { type: ActivityEventType }) {
  switch (type) {
    case "app_updated":
      return <Rocket width={13} height={13} />;
    case "comment_posted":
      return <MessageCircle width={13} height={13} />;
    case "milestone":
      return <Sparkles width={13} height={13} />;
  }
}

export function FeedView() {
  const registry = useRegistry();
  const getMiniAppBySlug = (slug: string) => registry.data?.plugins.find((p) => p.slug === slug);
  const navigate = useNavigate();
  const feedQuery = useActivityFeedQuery(20);
  const items = feedQuery.data?.pages.flatMap((p) => p.data) ?? [];

  return (
    <div className="mx-auto max-w-3xl space-y-5">
      <div className="dh-page-heading">
        <h1 className="text-lg font-semibold tracking-[-0.020em]">成员共创动态</h1>
        <p className="text-xs leading-relaxed text-muted-foreground">
          查看小程序更新、里程碑和成员动态
        </p>
      </div>

      {feedQuery.isError && (
        <div className="dh-retry">
          <span role="alert">
            {items.length ? "动态更新失败，仍显示上次的内容。" : "暂时无法加载动态。"}
          </span>
          <Button
            type="button"
            variant="secondary"
            disabled={feedQuery.isFetching}
            onClick={() =>
              void (feedQuery.isFetchNextPageError
                ? feedQuery.fetchNextPage()
                : feedQuery.refetch())
            }
          >
            重试
          </Button>
        </div>
      )}
      {feedQuery.isLoading ? (
        <div className="space-y-3">
          <Skeleton className="h-24 w-full rounded-lg" />
          <Skeleton className="h-24 w-full rounded-lg" />
          <Skeleton className="h-24 w-full rounded-lg" />
        </div>
      ) : !items.length && feedQuery.isError ? null : items.length === 0 ? (
        <Card className="flex flex-col items-center justify-center gap-3 p-8 text-center sm:p-10">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-secondary text-muted-foreground">
            <Activity width={24} height={24} />
          </div>
          <CardTitle>暂时还没有共创动态</CardTitle>
          <CardDescription className="block max-w-md leading-relaxed">
            当成员发布小程序更新或达成协作动态时，这里会自动汇总展示
          </CardDescription>
        </Card>
      ) : (
        <div className="space-y-3">
          {items.map((act) => {
            const targetApp = getMiniAppBySlug(act.appSlug);
            const appTitle = targetApp ? targetApp.name : act.appSlug;

            return (
              <Card
                key={act.id}
                onClick={() => navigate(`/app/${act.appSlug}`)}
                className="dh-event flex cursor-pointer items-start gap-4 p-4 transition-shadow hover:shadow-[var(--shadow-card-hover)] sm:p-5"
              >
                <MemberAvatar
                  displayName={act.actor.displayName}
                  avatarUrl={act.actor.avatarUrl}
                  size="md"
                />
                <div className="min-w-0 flex-1 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-foreground">{act.actor.displayName}</span>
                      <span className="text-muted-foreground">
                        {eventActionLabel(act.eventType)}
                      </span>
                      <Badge variant="accent">
                        <EventTypeIcon type={act.eventType} />
                        <span>{appTitle}</span>
                      </Badge>
                    </div>
                    <span className="shrink-0 text-muted-foreground tabular-nums">
                      {formatRelativeTime(act.createdAt)}
                    </span>
                  </div>
                  <p className="whitespace-pre-wrap break-words text-sm leading-relaxed text-foreground">
                    {act.summary}
                  </p>
                </div>
              </Card>
            );
          })}

          {feedQuery.hasNextPage && !feedQuery.isFetchNextPageError && (
            <div className="flex justify-center pt-2">
              <Button
                type="button"
                variant="secondary"
                disabled={feedQuery.isFetchingNextPage}
                onClick={() => feedQuery.fetchNextPage()}
              >
                {feedQuery.isFetchingNextPage ? "加载中..." : "加载更早动态"}
              </Button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
