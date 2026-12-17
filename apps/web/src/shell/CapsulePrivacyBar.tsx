import type { PermissionId } from "@daydream/contracts";
import { Badge, Button, Card } from "@daydream/ui";
import {
  DesktopRegular as Desktop,
  MicRegular as Mic,
  Speaker2Regular as Speaker,
  SpeakerMuteRegular as SpeakerMute,
  VideoRegular as Video,
} from "@fluentui/react-icons";
import { useEffect, useRef, useState } from "react";
import { permissionLabel } from "./PermissionLedger.js";

export interface CapsulePrivacyBarProps {
  micActive?: boolean;
  cameraActive?: boolean;
  screenActive?: boolean;
  audioPlaying?: boolean;
  audioMuted?: boolean;
  indicators?: {
    micActive?: boolean;
    cameraActive?: boolean;
    screenActive?: boolean;
    audioPlaying?: boolean;
    audioMuted?: boolean;
  };
  appName?: string;
  onToggleAudioMuted?: () => void;
  onToggleMute?: () => void;
  onOpenPermissionsSettings?: () => void;
  onOpenSettings?: () => void;
}

export function CapsulePrivacyBar({
  micActive: micActiveProp,
  cameraActive: cameraActiveProp,
  screenActive: screenActiveProp,
  audioPlaying: audioPlayingProp,
  audioMuted: audioMutedProp,
  indicators,
  appName,
  onToggleAudioMuted,
  onToggleMute,
  onOpenPermissionsSettings,
  onOpenSettings,
}: CapsulePrivacyBarProps) {
  const micActive = micActiveProp ?? indicators?.micActive ?? false;
  const cameraActive = cameraActiveProp ?? indicators?.cameraActive ?? false;
  const screenActive = screenActiveProp ?? indicators?.screenActive ?? false;
  const audioPlaying = audioPlayingProp ?? indicators?.audioPlaying ?? false;
  const audioMuted = audioMutedProp ?? indicators?.audioMuted ?? false;
  if (!micActive && !cameraActive && !screenActive && !audioPlaying) return null;
  const openSettings = onOpenPermissionsSettings ?? onOpenSettings;
  const toggleMute = onToggleAudioMuted ?? onToggleMute;
  const pillClass =
    "inline-flex h-7 items-center gap-1 rounded-full px-2 text-xs font-medium transition-colors cursor-pointer";

  return (
    <span
      role="toolbar"
      aria-label={appName ? `${appName} 隐私与媒体状态` : "隐私与媒体状态"}
      className="inline-flex items-center gap-1"
    >
      {cameraActive ? (
        <button
          type="button"
          onClick={() => openSettings?.()}
          className={`${pillClass} bg-secondary text-foreground hover:bg-background`}
        >
          <Video width={14} height={14} />
          <span>摄像头</span>
        </button>
      ) : null}
      {screenActive ? (
        <button
          type="button"
          onClick={() => openSettings?.()}
          className={`${pillClass} bg-secondary text-foreground hover:bg-background`}
        >
          <Desktop width={14} height={14} />
          <span>录屏中</span>
        </button>
      ) : null}
      {micActive ? (
        <button
          type="button"
          onClick={() => openSettings?.()}
          className={`${pillClass} bg-secondary text-foreground hover:bg-background`}
        >
          <Mic width={14} height={14} />
          <span>麦克风</span>
        </button>
      ) : null}
      {audioPlaying ? (
        <button
          type="button"
          onClick={() => toggleMute?.()}
          aria-label={audioMuted ? "取消静音前台音频" : "静音前台音频"}
          aria-pressed={audioMuted}
          className={`${pillClass} ${
            audioMuted
              ? "bg-secondary text-muted-foreground hover:bg-background"
              : "bg-secondary text-foreground hover:bg-background"
          }`}
        >
          {audioMuted ? <SpeakerMute width={14} height={14} /> : <Speaker width={14} height={14} />}
          <span>{audioMuted ? "音频已静音" : "音频播放"}</span>
        </button>
      ) : null}
    </span>
  );
}

export interface StrikeNoticeBannerProps {
  appName: string;
  permissionLabel?: string;
  label?: string;
  permission?: PermissionId;
  sandbox?: boolean;
  durationMs?: number;
  onOpenSettings?: () => void;
  onOpenPermissionsSettings?: () => void;
  onDismiss?: () => void;
}

export function StrikeNoticeBanner({
  appName,
  permissionLabel: permissionLabelProp,
  label,
  permission,
  sandbox,
  durationMs = 3000,
  onOpenSettings,
  onOpenPermissionsSettings,
  onDismiss,
}: StrikeNoticeBannerProps) {
  const [visible, setVisible] = useState(true);
  const dismissRef = useRef(onDismiss);
  dismissRef.current = onDismiss;
  const resolvedLabel =
    permissionLabelProp ?? label ?? (permission ? permissionLabel(permission) : "该权限");

  useEffect(() => {
    void appName;
    void resolvedLabel;
    setVisible(true);
    const timer = window.setTimeout(
      () => {
        setVisible(false);
        dismissRef.current?.();
      },
      Math.max(500, Math.min(10000, durationMs)),
    );
    return () => window.clearTimeout(timer);
  }, [appName, resolvedLabel, durationMs]);

  if (!visible) return null;

  const openSettings = onOpenSettings ?? onOpenPermissionsSettings;

  return (
    <output
      aria-live="polite"
      className="pointer-events-none fixed inset-x-0 top-16 z-50 flex justify-center px-4"
    >
      <Card className="pointer-events-auto flex max-w-xl flex-wrap items-center gap-2 border border-border p-3 text-xs">
        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
          <span className="font-medium">
            已禁止「{appName}」访问{resolvedLabel}
          </span>
          {sandbox ? <Badge variant="outline">开发沙盒</Badge> : null}
        </div>
        <Button
          type="button"
          size="sm"
          onClick={() => {
            setVisible(false);
            openSettings?.();
          }}
        >
          去设置开启
        </Button>
      </Card>
    </output>
  );
}

export default CapsulePrivacyBar;
