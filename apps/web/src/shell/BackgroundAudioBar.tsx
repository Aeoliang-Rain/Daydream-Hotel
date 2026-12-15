import { Badge, Button, Card } from "@daydream/ui";
import {
  ArrowLeftRegular as ArrowLeft,
  MusicNote2Regular as Music,
  PauseRegular as Pause,
  PlayRegular as Play,
  StopRegular as Stop,
} from "@fluentui/react-icons";
import { useSyncExternalStore } from "react";
import { useLocation, useNavigate } from "react-router";
import {
  getBackgroundAudioSnapshot,
  pauseBackgroundAudio,
  playBackgroundAudio,
  stopBackgroundAudio,
  subscribeBackgroundAudio,
} from "./BackgroundAudioEngine.js";

function formatPlaybackTime(value: number): string {
  const total = Math.max(0, Math.floor(Number.isFinite(value) ? value : 0));
  const minutes = Math.floor(total / 60);
  const seconds = total % 60;
  const pad = (input: number) => String(input).padStart(2, "0");
  return `${pad(minutes)}:${pad(seconds)}`;
}

export function BackgroundAudioBar() {
  const snapshot = useSyncExternalStore(
    subscribeBackgroundAudio,
    getBackgroundAudioSnapshot,
    getBackgroundAudioSnapshot,
  );
  const location = useLocation();
  const navigate = useNavigate();

  if (!snapshot.active) return null;
  const appSlug = snapshot.appSlug;
  if (!appSlug) return null;
  if (location.pathname === `/app/${appSlug}`) return null;

  const appName = snapshot.appName ?? "小程序";
  const title = snapshot.title ?? "后台音频";
  const subtitle = snapshot.subtitle;

  return (
    <div className="mx-auto w-full max-w-3xl px-3 pt-3 md:px-0 md:pt-0">
      <Card className="flex flex-wrap items-center justify-between gap-3 p-3 text-xs">
        <div className="flex min-w-0 flex-1 items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-secondary text-foreground">
            <Music width={16} height={16} />
          </div>
          <div className="min-w-0 space-y-0.5">
            <div className="flex min-w-0 flex-wrap items-center gap-1.5">
              <span className="truncate font-semibold">{appName}</span>
              {snapshot.sandbox ? <Badge variant="outline">开发沙盒</Badge> : null}
              <span className="truncate text-muted-foreground">{title}</span>
            </div>
            <div className="flex min-w-0 flex-wrap items-center gap-2 text-muted-foreground">
              {subtitle ? <span className="truncate">{subtitle}</span> : null}
              <span className="shrink-0 font-mono tabular-nums">
                {formatPlaybackTime(snapshot.positionSec)} /{" "}
                {formatPlaybackTime(snapshot.durationSec)}
              </span>
            </div>
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          <Button
            type="button"
            size="sm"
            variant="outline"
            aria-label={snapshot.playing ? "暂停" : "播放"}
            onClick={() => {
              if (snapshot.playing) {
                void pauseBackgroundAudio().catch(() => {});
              } else {
                void playBackgroundAudio().catch(() => {});
              }
            }}
          >
            {snapshot.playing ? <Pause width={14} height={14} /> : <Play width={14} height={14} />}
            <span>{snapshot.playing ? "暂停" : "播放"}</span>
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => {
              navigate(`/app/${appSlug}${snapshot.sandbox ? "?sandbox=1" : ""}`);
            }}
          >
            <ArrowLeft width={14} height={14} />
            <span>返回房间</span>
          </Button>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            onClick={() => {
              void stopBackgroundAudio().catch(() => {});
            }}
          >
            <Stop width={14} height={14} />
            <span>停止</span>
          </Button>
        </div>
      </Card>
    </div>
  );
}

export default BackgroundAudioBar;
