import { type GuestTheme, GuestThemeSchema, type ThemeMode } from "@daydream/contracts";
import {
  FluentProvider,
  type Theme,
  teamsHighContrastTheme,
  webDarkTheme,
  webLightTheme,
} from "@fluentui/react-components";
import type { ReactNode } from "react";
const themes: Record<ThemeMode, Theme> = {
  light: webLightTheme,
  dark: webDarkTheme,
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
