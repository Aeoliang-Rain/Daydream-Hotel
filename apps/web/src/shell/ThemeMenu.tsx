import {
  Button,
  Menu,
  MenuItemRadio,
  MenuList,
  MenuPopover,
  MenuTrigger,
} from "@fluentui/react-components";
import {
  AccessibilityRegular,
  DarkThemeRegular,
  WeatherMoonRegular,
  WeatherSunnyRegular,
} from "@fluentui/react-icons";
import { useShellStore } from "./store.js";
const choices = [
  ["light", "浅色", WeatherSunnyRegular],
  ["dark", "深色", WeatherMoonRegular],
  ["highContrast", "高对比度", AccessibilityRegular],
] as const;
export function ThemeMenu({ compact = false }: { compact?: boolean }) {
  const { theme, setTheme } = useShellStore();
  return (
    <Menu checkedValues={{ theme: [theme] }}>
      <MenuTrigger disableButtonEnhancement>
        <Button
          aria-label="选择主题"
          appearance="subtle"
          size={compact ? "small" : "medium"}
          icon={<DarkThemeRegular />}
        >
          {compact ? null : "外观"}
        </Button>
      </MenuTrigger>
      <MenuPopover>
        <MenuList>
          {choices.map(([value, label, Icon]) => (
            <MenuItemRadio
              key={value}
              name="theme"
              value={value}
              icon={<Icon />}
              onClick={() => setTheme(value)}
            >
              {label}
            </MenuItemRadio>
          ))}
        </MenuList>
      </MenuPopover>
    </Menu>
  );
}
