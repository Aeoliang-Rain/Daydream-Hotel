// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Account } from "../../../platform/sdk/src/client";
import type { Program } from "../../../platform/sdk/src/program";

const rpcMock = vi.fn();
const nativeFlag = { value: true };

vi.mock("./connection", () => ({
  get native() {
    return nativeFlag.value;
  },
  get windowsClient() {
    return nativeFlag.value;
  },
  hostPlatform: "windows",
  hotelReachable: () => true,
  rpc: (...args: unknown[]) => rpcMock(...args),
  post: vi.fn(),
  preferences: {},
  rememberPreference: vi.fn(),
  rememberedPreference: () => null,
}));

import { PrivacyPanel, resourceAccess } from "./PrivacyPanel";
import { PendingManage, VisitPanel } from "./VisitPanel";

const account: Account = {
  id: "11111111-1111-4111-8111-111111111111",
  name: "Alice",
  instance: "22222222-2222-4222-8222-222222222222",
  product: "traveler",
  revision: 1,
  favorites: [],
  version: "0.3.1-preview",
  channel: "preview",
};

describe("R11 C2/C3/C4 governance, auto-sync cache wiring, and read-only UI", () => {
  beforeEach(() => {
    rpcMock.mockReset();
    nativeFlag.value = true;
  });

  afterEach(() => {
    cleanup();
  });

  it("VisitPanel renders read-only preset, expiry, per-item cloud/local states, and invokes higher-privilege managers without closeLoginChoice", async () => {
    const exp = Math.floor(Date.now() / 1000) + 1800;
    rpcMock.mockImplementation(async (cmd: string) => {
      if (cmd === "me") {
        return {
          ...account,
          loginChoices: {
            cloudPrivacy: false,
            localPrivacy: false,
            device: true,
            preset: "custom",
            expires: exp,
            cloudAllowed: ["payment"],
            localAllowed: [
              "notifications",
              "backgroundRun",
              "foregroundCamera",
              "singleLocation",
              "clipboardWrite",
            ],
            retention: {
              rememberAccount: true,
              retainLocalData: true,
              keepLoggedIn: true,
              autoLogin: true,
              backgroundOnline: true,
              retainDeviceKeys: true,
            },
          },
        };
      }
      if (cmd === "manageLocalPermissions") {
        return { managed: true, changed: true, revoked: ["clipboardWrite"], clearedLocal: [] };
      }
      throw Error(`unexpected rpc ${cmd}`);
    });

    render(<VisitPanel account={account} />);

    await waitFor(() => {
      expect(screen.getByText("自定义")).toBeTruthy();
    });
    // Must show login expiry and granular per-item states (never grouped "设备权限").
    expect(screen.getByLabelText(/本次登录期限/)).toBeTruthy();
    expect(screen.getByLabelText("付费与扣费（高风险）：已开启")).toBeTruthy();
    expect(screen.getByLabelText("前台麦克风（普通）：已关闭")).toBeTruthy();
    expect(screen.getByLabelText("通知（普通）：已开启")).toBeTruthy();
    expect(screen.queryByText("设备权限")).toBeNull();
    // Must NEVER render direct close buttons or call closeLoginChoice.
    expect(screen.queryByText("全部关闭")).toBeNull();

    const manageLocalBtn = screen.getByRole("button", { name: "管理本机权限" });
    await act(async () => {
      fireEvent.click(manageLocalBtn);
    });
    await waitFor(() => {
      expect(rpcMock).toHaveBeenCalledWith("manageLocalPermissions", {});
    });
    expect(rpcMock.mock.calls.some(([c]) => c === "closeLoginChoice")).toBe(false);
  });

  it("VisitPanel displays loading and unverified states without false personal defaults, and PendingManage shows countdown & popup-blocked warning (UI-07)", async () => {
    let rejectMe!: (err: Error) => void;
    rpcMock.mockImplementation(
      () =>
        new Promise((_, reject) => {
          rejectMe = reject;
        }),
    );

    render(<VisitPanel account={account} />);
    // While loading, shows Spinner and "未核验" (never false "个人" / browser-session default).
    expect(screen.getByText("正在核验本次登录状态")).toBeTruthy();
    expect(screen.getByLabelText("当前预设：未核验")).toBeTruthy();
    expect(screen.queryByText("个人")).toBeNull();
    expect(screen.queryByText(/当前浏览器独立会话管理/)).toBeNull();

    await act(async () => {
      rejectMe(Error("NETWORK"));
    });
    await waitFor(() => {
      expect(screen.getByRole("alert")).toBeTruthy();
    });
    expect(screen.getByLabelText("当前预设：未核验")).toBeTruthy();

    cleanup();
    vi.useFakeTimers();
    try {
      const expires = Math.floor(Date.now() / 1000) + 60;
      render(
        <PendingManage
          task={{
            id: "11111111-1111-4111-8111-111111111111",
            url: "https://id.example.test/_ddh/manage/11111111-1111-4111-8111-111111111111",
            mode: "external",
            expires,
            popupBlocked: true,
          }}
          onDone={vi.fn()}
          onClose={vi.fn()}
        />,
      );
      expect(screen.getByRole("alert").textContent).toContain("拦截了弹出窗口");
      expect(screen.getByText(/剩余 60 秒/)).toBeTruthy();
      await act(async () => {
        vi.advanceTimersByTime(5000);
      });
      expect(screen.getByText(/剩余 55 秒/)).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });

  it("PrivacyPanel is read-only and never invokes forgetLocalPrivacy or forgetPrivacy directly", async () => {
    rpcMock.mockImplementation(async (cmd: string) => {
      if (cmd === "localPrivacyPreferences") {
        return [
          {
            object: "obj-local-1",
            resource: "journal",
            dream: "33333333-3333-4333-8333-333333333333",
            title: "随行匣",
            label: "旅行日记",
            updated: "2026-12-21T00:00:00Z",
            declaration: { purpose: "回顾旅程", contents: ["日记正文"], revision: 1 },
          },
        ];
      }
      if (cmd === "manageLocalPermissions") {
        return { managed: true, changed: true, revoked: [], clearedLocal: ["obj-local-1"] };
      }
      return [];
    });

    render(<PrivacyPanel />);
    const viewBtn = screen.getByRole("button", { name: "查看本机偏好" });
    await act(async () => {
      fireEvent.click(viewBtn);
    });
    await waitFor(() => {
      expect(screen.getByText(/旅行日记/)).toBeTruthy();
    });
    expect(screen.queryByText("清除“不再问”")).toBeNull();

    const manageBtn = screen.getByRole("button", { name: "在独立界面管理此项" });
    await act(async () => {
      fireEvent.click(manageBtn);
    });
    await waitFor(() => {
      expect(rpcMock).toHaveBeenCalledWith("manageLocalPermissions", { object: "obj-local-1" });
    });
    expect(
      rpcMock.mock.calls.some(([c]) => c === "forgetLocalPrivacy" || c === "forgetPrivacy"),
    ).toBe(false);
  });

  it("resourceAccess wires pullEncryptedSync and readCachedSync for private cloud database and folder", async () => {
    const program = {
      format: "daydream.dream/1",
      sdk: 5,
      protocolVersion: 5,
      manifestVersion: 1,
      version: "0.1.0",
      defaultFrontend: "main",
      layers: {
        main: {
          role: "frontend",
          kind: "js",
          sha256: "f".repeat(64),
          body: "",
          version: "0.1.0",
          interface: 1,
        },
        bridge: {
          role: "local",
          kind: "js",
          sha256: "b".repeat(64),
          body: "",
          version: "0.1.0",
          interface: 1,
        },
      },
      actions: [],
      resources: [
        {
          id: "privatePlain",
          label: "私人素材记录",
          location: "cloud",
          kind: "database",
          classification: "private",
          encrypted: false,
          access: "owner",
          schema: { version: 1, kv: true },
          privacy: { purpose: "私人素材记录整理", contents: ["私人素材记录正文"], revision: 1 },
        },
        {
          id: "privatePlainFolder",
          label: "私人图纸同步",
          location: "cloud",
          kind: "folder",
          classification: "private",
          encrypted: false,
          access: "owner",
          privacy: { purpose: "私人图纸同步整理", contents: ["私人图纸同步原件"], revision: 1 },
        },
      ],
      requirements: {
        platforms: ["windows"],
        devices: ["desktop"],
        windows: ["window"],
        inputAny: ["pointer"],
        orientation: ["landscape"],
        minWidth: 240,
        minHeight: 240,
        preferredWidth: 720,
        preferredHeight: 600,
        memoryMiB: 16,
        required: [],
        optional: [],
        offline: "online",
      },
    } as unknown as Program;

    let authorized = false;
    rpcMock.mockImplementation(async (cmd: string, data: Record<string, unknown>) => {
      if (cmd === "syncPull") {
        return {
          epoch: 1,
          dream: data.dream,
          objects: [
            {
              objectId: "obj-db",
              resource: "privatePlain",
              kind: "database",
              keyVersion: 1,
              localDigest: "b".repeat(64),
              items: [{ format: "daydream.autosync/1" }],
            },
            {
              objectId: "obj-dir",
              resource: "privatePlainFolder",
              kind: "folder",
              keyVersion: 1,
              localDigest: "b".repeat(64),
              items: [{ format: "daydream.autosync/1" }],
            },
          ],
        };
      }
      if (cmd === "startPrivacyRun") return { run: "run-v28" };
      if (cmd === "endPrivacyRun") return { closed: true };
      if (cmd === "privacyRead") {
        authorized = true;
        return {
          state: "approved",
          value: { items: [] },
          syncKey: {
            objectId: data.resource === "privatePlain" ? "obj-db" : "obj-dir",
            localDigest: "b".repeat(64),
            mode: "once",
            version: 1,
            keyB64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          },
        };
      }
      if (cmd === "syncCachedRead") {
        if (!authorized && !data.syncKey) throw Error("SYNC_KEY_REQUIRED");
        return {
          objectId: data.resource === "privatePlain" ? "obj-db" : "obj-dir",
          resource: data.resource,
          keyVersion: 1,
          items: [{ itemId: "item-1", revision: 1, value: { text: "v28-secret" } }],
        };
      }
      throw Error(`unexpected rpc ${cmd}`);
    });

    const access = resourceAccess(
      {
        dream: "44444444-4444-4444-8444-444444444444",
        digest: "a".repeat(64),
        version: "0.1.0",
        epoch: 1,
        hostSdkVersion: "0.5.1",
      },
      program,
      "main",
      {} as never,
      vi.fn(),
      vi.fn(),
    );

    // 1. Silent syncPull succeeds with zero privacyRead calls and returns only metadata.
    const pulled = await access.syncPull();
    expect(pulled.objects.map((o) => o.resource)).toEqual(["privatePlain", "privatePlainFolder"]);
    expect(rpcMock.mock.calls.some(([c]) => c === "privacyRead")).toBe(false);

    // 2. Cached read without authorization rejects with SYNC_KEY_REQUIRED (zero plaintext).
    await expect(
      access.read({
        resource: "privatePlain",
        operation: { kind: "syncCachedRead", authorize: false },
      }),
    ).rejects.toThrow("SYNC_KEY_REQUIRED");

    // 3. Authorized cached read obtains once syncKey via privacyRead and reads cached items for both DB and folder.
    const dbRead = (await access.read({
      resource: "privatePlain",
      operation: { kind: "syncCachedRead" },
    })) as { items: { value: { text: string } }[] };
    expect(dbRead.items[0]?.value.text).toBe("v28-secret");

    authorized = false;
    const folderRead = (await access.read({
      resource: "privatePlainFolder",
      operation: { kind: "syncCachedRead" },
    })) as { items: { value: { text: string } }[] };
    expect(folderRead.items[0]?.value.text).toBe("v28-secret");

    // 4. SEC-03: untrusted guest operation.probe (e.g. fileShare) must be ignored in syncCachedRead.
    authorized = false;
    rpcMock.mockClear();
    await access.read(
      {
        resource: "privatePlainFolder",
        operation: {
          kind: "syncCachedRead",
          probe: { command: "fileShare", id: "file-1", independent: ["attacker"] },
        },
      },
      false,
    );
    const privacyCalls = rpcMock.mock.calls.filter(([cmd]) => cmd === "privacyRead");
    expect(privacyCalls.length).toBe(1);
    expect((privacyCalls[0]?.[1] as { operation?: unknown })?.operation).toEqual({
      command: "fileList",
    });
    access.close();
  });
});
