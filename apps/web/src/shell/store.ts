import { create } from "zustand";

export type ThemeMode = "light" | "dark";
export type LobbyFilter = "all" | "pinned";

const THEME_STORAGE_KEY = "daydream_hotel_theme";

function detectInitialTheme(): ThemeMode {
  if (typeof window === "undefined") return "light";
  const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
  if (saved === "dark" || saved === "light") {
    return saved;
  }
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function applyDocumentTheme(theme: ThemeMode): void {
  if (typeof document === "undefined") return;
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

const initialTheme = detectInitialTheme();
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
    applyDocumentTheme(theme);
    set({ theme });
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
