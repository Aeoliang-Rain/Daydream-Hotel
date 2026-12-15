import { type GuestTheme, GuestThemeSchema, type ThemeMode } from "@daydream/contracts";
import {
  FluentProvider,
  type Theme,
  teamsHighContrastTheme,
  webDarkTheme,
  webLightTheme,
} from "@fluentui/react-components";
import type { ReactNode } from "react";
import moon from "./moon.json" with { type: "json" };
const moonTheme = (base: Theme, t: (typeof moon)[keyof typeof moon]): Theme => ({
  ...base,
  colorNeutralForeground1: t.ink,
  colorNeutralForeground2: t.ink,
  colorNeutralForeground3: t.muted,
  colorNeutralBackground1: t.paper,
  colorNeutralBackground2: t.canvas,
  colorNeutralBackground3: t.surface,
  colorNeutralStroke1: t.border,
  colorNeutralStroke2: t.line,
  colorBrandBackground: t.brand,
  colorBrandBackgroundHover: t.hover,
  colorBrandBackgroundPressed: t.pressed,
  colorBrandForeground1: t.brand,
  colorBrandForeground2: t.onTint,
  colorNeutralForegroundOnBrand: t.onBrand,
  colorBrandBackground2: t.tint,
  colorStrokeFocus2: t.ring,
  colorPaletteRedForeground1: t.danger,
  colorPaletteGreenForeground1: t.good,
  colorPaletteYellowBackground1: t.accent,
  colorPalettePinkBackground2: t.dawn,
  borderRadiusMedium: "10px",
  borderRadiusLarge: "16px",
  borderRadiusXLarge: "20px",
  durationNormal: "160ms",
  durationFast: "120ms",
  durationSlow: "160ms",
  durationSlower: "160ms",
  durationUltraSlow: "160ms",
});
const themes: Record<ThemeMode, Theme> = {
  light: moonTheme(webLightTheme, moon.light),
  dark: moonTheme(webDarkTheme, moon.dark),
  highContrast: teamsHighContrastTheme,
};
const fontFamilyBase =
  '"Segoe UI Variable", "Segoe UI", "Microsoft YaHei UI", "PingFang SC", "Noto Sans CJK SC", system-ui, sans-serif';
export function guestTheme(mode: ThemeMode): GuestTheme {
  const theme = themes[mode];
  const {
    colorNeutralBackground1,
    colorNeutralForeground1,
    colorBrandBackground,
    colorBrandForeground1,
    colorNeutralStroke1,
    fontSizeBase300,
    borderRadiusMedium,
    shadow4,
  } = theme;
  return {
    mode,
    tokens: {
      colorNeutralBackground1,
      colorNeutralForeground1,
      colorBrandBackground,
      colorBrandForeground1,
      colorNeutralStroke1,
      fontFamilyBase,
      fontSizeBase300,
      borderRadiusMedium,
      shadow4,
    },
  };
}
export function validateGuestTheme(value: unknown) {
  const received = GuestThemeSchema.parse(value);
  const expected = guestTheme(received.mode);
  for (const name of Object.keys(expected.tokens) as (keyof GuestTheme["tokens"])[]) {
    if (expected.tokens[name] !== received.tokens[name]) throw Error("主题令牌无效");
  }
  return received;
}
export function ThemeProvider({ theme, children }: { theme: GuestTheme; children: ReactNode }) {
  return (
    <FluentProvider
      theme={{ ...themes[theme.mode], ...theme.tokens }}
      data-theme={theme.mode}
      className="dh-surface"
    >
      {children}
    </FluentProvider>
  );
}
