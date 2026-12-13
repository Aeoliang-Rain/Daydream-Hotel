import { ACCENT_PRESET_TOKENS, MINIAPP_ACCENT_PRESETS, REACTION_TYPES } from "@daydream/contracts";
import { MiniAppPluginManifestSchema, PluginAppSlugSchema } from "@daydream/contracts";
import { describe, expect, it } from "vitest";
import { applyDocumentTheme, useShellStore } from "../shell/store.js";

describe("Daydream Hotel Web Host & MiniApp Registry Specification", () => {
  it("accepts only static room metadata and reserves private scopes", () => {
    for (const slug of ["shell", "sbx-abc", "../x"])
      expect(PluginAppSlugSchema.safeParse(slug).success).toBe(false);
    const item = {
      slug: "test-room",
      roomCode: " abc-12 ",
      name: "Test",
      author: "T",
      category: "Tool",
      description: "Test",
      accentPreset: "amber",
      icon: "Box",
      version: "1.2.3-Beta.2",
    };
    expect(MiniAppPluginManifestSchema.parse(item)).toMatchObject({
      roomCode: "ABC-12",
      displayMode: "standard",
    });
    expect(MiniAppPluginManifestSchema.safeParse({ ...item, entry: "script" }).success).toBe(false);
  });
  it("provides optical light/dark color pairs for all 6 accent presets and 4 pure-SVG reaction enums", () => {
    expect(REACTION_TYPES).toEqual(["flame", "sparkles", "thumb_up", "heart"]);
    for (const preset of MINIAPP_ACCENT_PRESETS) {
      const token = ACCENT_PRESET_TOKENS[preset];
      expect(token.fgLight).toMatch(/^#[0-9A-F]{6}$/i);
      expect(token.fgDark).toMatch(/^#[0-9A-F]{6}$/i);
      expect(token.bgLight).toContain("rgba(");
      expect(token.bgDark).toContain("rgba(");
    }
  });

  it("synchronizes shell store theme toggle and drawer target keys cleanly", () => {
    const store = useShellStore.getState();
    store.setTheme("dark");
    expect(useShellStore.getState().theme).toBe("dark");
    if (typeof document !== "undefined") {
      applyDocumentTheme("dark");
      expect(document.documentElement.classList.contains("dark")).toBe(true);
      applyDocumentTheme("light");
      expect(document.documentElement.classList.contains("dark")).toBe(false);
    }

    store.openDrawer({ targetKey: "idea:123", title: "测试子提案" });
    expect(useShellStore.getState().drawerOpen).toBe(true);
    expect(useShellStore.getState().drawerTargetKey).toBe("idea:123");

    store.closeDrawer();
    expect(useShellStore.getState().drawerOpen).toBe(false);
  });
});
