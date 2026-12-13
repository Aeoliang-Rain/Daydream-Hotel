import {
  ACCENT_PRESET_TOKENS,
  type MiniAppAccentPreset,
  type MiniAppIconProps,
  type ReactionType,
} from "@daydream/contracts";
import { Flame, Heart, Sparkles, ThumbsUp } from "lucide-react";
import type { CSSProperties } from "react";
import { cn } from "./utils.js";

/** Daydream Hotel 品牌主标识（24x24 画布，20x20 安全区，1.75px 圆角描边） */
export function DaydreamBrandIcon({ size = 18, className }: MiniAppIconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={cn("shrink-0", className)}
      aria-hidden="true"
    >
      <path d="M3 21h18" />
      <path d="M5 21V7a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v14" />
      <path d="M9 9h2" />
      <path d="M13 9h2" />
      <path d="M9 13h2" />
      <path d="M13 13h2" />
      <path d="M10 21v-4a2 2 0 0 1 4 0v4" />
    </svg>
  );
}

export function UtensilsMiniAppIcon({ size = 20, className }: MiniAppIconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={cn("shrink-0", className)}
      aria-hidden="true"
    >
      <path d="M3 2v7c0 1.1.9 2 2 2h4a2 2 0 0 0 2-2V2" />
      <path d="M7 2v20" />
      <path d="M21 15V2a5 5 0 0 0-5 5v6c0 1.1.9 2 2 2h3Zm0 0v7" />
    </svg>
  );
}

export function ReceiptMiniAppIcon({ size = 20, className }: MiniAppIconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={cn("shrink-0", className)}
      aria-hidden="true"
    >
      <path d="M4 2v20l2-1 2 1 2-1 2 1 2-1 2 1 2-1 2 1V2l-2 1-2-1-2 1-2-1-2 1-2-1-2 1Z" />
      <path d="M8 10h8" />
      <path d="M8 14h5" />
    </svg>
  );
}

export function LightbulbMiniAppIcon({ size = 20, className }: MiniAppIconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={cn("shrink-0", className)}
      aria-hidden="true"
    >
      <path d="M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5" />
      <path d="M9 18h6" />
      <path d="M10 22h4" />
    </svg>
  );
}

export function FilmMiniAppIcon({ size = 20, className }: MiniAppIconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={cn("shrink-0", className)}
      aria-hidden="true"
    >
      <rect width="18" height="18" x="3" y="3" rx="2" />
      <path d="M7 3v18" />
      <path d="M17 3v18" />
      <path d="M3 7.5h4" />
      <path d="M3 12h18" />
      <path d="M3 16.5h4" />
      <path d="M17 7.5h4" />
      <path d="M17 16.5h4" />
    </svg>
  );
}

export function CanvasMiniAppIcon({ size = 20, className }: MiniAppIconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={cn("shrink-0", className)}
      aria-hidden="true"
    >
      <rect x="3" y="3" width="18" height="18" rx="3" />
      <path d="M7 8h4v4H7z" />
      <path d="M13 12h4v4h-4z" />
      <path d="M11 10h2" />
    </svg>
  );
}

/** 4 类平台标准纯 SVG 互动表态图标映射（DH-SPEC-01 section 5.3） */
export function ReactionSvgIcon({
  type,
  size = 14,
  className,
}: {
  type: ReactionType;
  size?: number;
  className?: string;
}) {
  switch (type) {
    case "flame":
      return <Flame size={size} strokeWidth={1.75} className={cn("shrink-0", className)} />;
    case "sparkles":
      return <Sparkles size={size} strokeWidth={1.75} className={cn("shrink-0", className)} />;
    case "thumb_up":
      return <ThumbsUp size={size} strokeWidth={1.75} className={cn("shrink-0", className)} />;
    case "heart":
      return <Heart size={size} strokeWidth={1.75} className={cn("shrink-0", className)} />;
  }
}

/** 40x40 / 28x28 亮暗自适应光学配平小程序图标容器（DH-SPEC-01 section 2.2） */
export function AppIconContainer({
  preset,
  isDark = false,
  compact = false,
  className,
  children,
}: {
  preset: MiniAppAccentPreset;
  isDark?: boolean;
  compact?: boolean;
  className?: string;
  children: React.ReactNode;
}) {
  const token = ACCENT_PRESET_TOKENS[preset];
  const style: CSSProperties = {
    backgroundColor: isDark ? token.bgDark : token.bgLight,
    color: isDark ? token.fgDark : token.fgLight,
  };

  return (
    <div
      style={style}
      className={cn(
        "flex shrink-0 items-center justify-center border border-border/60",
        compact ? "h-7 w-7 rounded-md" : "h-10 w-10 rounded-lg",
        className,
      )}
    >
      {children}
    </div>
  );
}
