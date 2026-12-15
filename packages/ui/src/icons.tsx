import {
  ACCENT_PRESET_TOKENS,
  type MiniAppAccentPreset,
  type MiniAppIconProps,
  type ReactionType,
} from "@daydream/contracts";
import {
  type BuildingRegular,
  DrawShapeRegular,
  FireRegular,
  FoodRegular,
  HeartRegular,
  LightbulbRegular,
  ReceiptRegular,
  SparkleRegular,
  ThumbLikeRegular,
  VideoClipRegular,
} from "@fluentui/react-icons";
import type { CSSProperties } from "react";
import { cn } from "./utils.js";
function icon(Icon: typeof BuildingRegular) {
  return function RoomIcon({ size = 20, className }: MiniAppIconProps) {
    return <Icon aria-hidden="true" width={size} height={size} className={className} />;
  };
}
export function DaydreamBrandIcon({ size = 32, className }: MiniAppIconProps) {
  return <img src="./icons/icon.svg" width={size} height={size} alt="" className={className} />;
}
export const UtensilsMiniAppIcon = icon(FoodRegular);
export const ReceiptMiniAppIcon = icon(ReceiptRegular);
export const LightbulbMiniAppIcon = icon(LightbulbRegular);
export const FilmMiniAppIcon = icon(VideoClipRegular);
export const CanvasMiniAppIcon = icon(DrawShapeRegular);
export function ReactionSvgIcon({
  type,
  size = 16,
  className,
}: MiniAppIconProps & { type: ReactionType }) {
  const Icon = {
    flame: FireRegular,
    sparkles: SparkleRegular,
    thumb_up: ThumbLikeRegular,
    heart: HeartRegular,
  }[type];
  return <Icon width={size} height={size} className={className} />;
}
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

export { createFluentIcon } from "@fluentui/react-icons";
