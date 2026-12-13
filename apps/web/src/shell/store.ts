import { guestTheme } from "@daydream/ui";
import { create } from "zustand";

import type { ThemeMode } from "@daydream/contracts";
export type { ThemeMode };
export type LobbyFilter = "all" | "pinned";

const THEME_STORAGE_KEY = "daydream_hotel_theme";

function detectInitialTheme(): ThemeMode {
  if (typeof window === "undefined") return "light";
  const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
  if (saved === "dark" || saved === "light" || saved === "highContrast") {
    return saved;
  }
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function applyDocumentTheme(theme: ThemeMode): void {
  if (typeof document === "undefined") return;
  document
    .querySelector('meta[name="theme-color"]')
    ?.setAttribute("content", guestTheme(theme).tokens.colorNeutralBackground1);
  document.documentElement.dataset.theme = theme;
  document.documentElement.classList.toggle("dark", theme === "dark");
}

interface ShellState {
  theme: ThemeMode;
  lobbyFilter: LobbyFilter;
  searchQuery: string;
  drawerOpen: boolean;
  drawerTargetKey: string;
  drawerTitle: string | null;
  setTheme: (theme: ThemeMode) => void;
  toggleTheme: () => void;
  setLobbyFilter: (filter: LobbyFilter) => void;
  setSearchQuery: (query: string) => void;
  openDrawer: (params?: { targetKey?: string; title?: string }) => void;
  closeDrawer: () => void;
  toggleRootDrawer: () => void;
}

const forced =
  typeof window !== "undefined" ? window.matchMedia?.("(forced-colors: active)") : undefined;
let preference = detectInitialTheme();
const initialTheme = forced?.matches ? "highContrast" : preference;
applyDocumentTheme(initialTheme);

export const useShellStore = create<ShellState>((set, get) => ({
  theme: initialTheme,
  lobbyFilter: "all",
  searchQuery: "",
  drawerOpen: false,
  drawerTargetKey: "root",
  drawerTitle: null,

  setTheme: (theme) => {
    if (typeof window !== "undefined") {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    }
    preference = theme;
    const applied = forced?.matches ? "highContrast" : theme;
    applyDocumentTheme(applied);

    set({ theme: applied });
  },

  toggleTheme: () => {
    const next: ThemeMode = get().theme === "dark" ? "light" : "dark";
    get().setTheme(next);
  },

  setLobbyFilter: (lobbyFilter) => set({ lobbyFilter }),
  setSearchQuery: (searchQuery) => set({ searchQuery }),

  openDrawer: (params) =>
    set({
      drawerOpen: true,
      drawerTargetKey: params?.targetKey ?? "root",
      drawerTitle: params?.title ?? null,
    }),

  closeDrawer: () => set({ drawerOpen: false }),

  toggleRootDrawer: () => {
    const { drawerOpen, drawerTargetKey } = get();
    if (drawerOpen && drawerTargetKey === "root") {
      set({ drawerOpen: false });
    } else {
      set({ drawerOpen: true, drawerTargetKey: "root", drawerTitle: null });
    }
  },
}));

forced?.addEventListener?.("change", ({ matches }) => {
  const theme = matches ? "highContrast" : preference;
  applyDocumentTheme(theme);
  useShellStore.setState({ theme });
});
