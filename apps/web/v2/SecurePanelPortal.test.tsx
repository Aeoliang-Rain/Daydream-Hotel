// @vitest-environment jsdom
import {
  Dialog,
  DialogBody,
  DialogSurface,
  DialogTitle,
  FluentProvider,
  webLightTheme,
} from "@fluentui/react-components";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { useEffect, useRef } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Account, Listing } from "../../../platform/sdk/src/client";

vi.mock("./Devices", () => ({
  Devices: () => (
    <Dialog open modalType="alert">
      <DialogSurface>
        <DialogBody>
          <DialogTitle>嵌套设备确认弹窗</DialogTitle>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  ),
}));

import { useSecureDialog } from "./SecurePanel";

const account: Account = {
  id: "11111111-1111-4111-8111-111111111111",
  name: "Alice",
  instance: "22222222-2222-4222-8222-222222222222",
  product: "traveler",
  revision: 1,
  favorites: [],
  version: "0.3.2",
  channel: "stable",
};

const entry: Listing = {
  id: "dream-1",
  slug: "courier",
  title: "信使",
  summary: "端到端消息",
  category: "沟通",
  version: "0.1.0",
  digest: "a".repeat(64),
  published: "2026-12-01T00:00:00Z",
  rating: null,
  uses: 1,
  online: 0,
  recommended: false,
  manifest: { sdk: 5 },
};

function Harness({
  attachment = false,
  remote = false,
}: { attachment?: boolean; remote?: boolean }) {
  const fallback = useRef<HTMLDivElement | null>(null);
  const { ui, dialog } = useSecureDialog(account, entry, fallback);
  useEffect(() => {
    void ui.prompt(
      remote
        ? {
            kind: "authorize",
            purpose: "查看来信",
            access: "read",
            rooms: [],
            remoteBusiness: true,
          }
        : attachment
          ? { kind: "pick", session: "session", recipients: 3, select: () => {} }
          : { kind: "verify" },
    );
  }, [ui, attachment, remote]);
  return (
    <FluentProvider theme={webLightTheme}>
      <div ref={fallback} tabIndex={-1}>
        host
      </div>
      {dialog}
    </FluentProvider>
  );
}

describe("SecurePanel native modal portal scoping (UI-02)", () => {
  const origShowModal = HTMLDialogElement.prototype.showModal;
  const origClose = HTMLDialogElement.prototype.close;

  afterEach(() => {
    cleanup();
    HTMLDialogElement.prototype.showModal = origShowModal;
    HTMLDialogElement.prototype.close = origClose;
  });

  it("explains where authorized message text goes before granting a remote session", async () => {
    HTMLDialogElement.prototype.showModal = function showModal() {
      this.setAttribute("open", "");
    };
    HTMLDialogElement.prototype.close = function close() {
      this.removeAttribute("open");
    };
    await act(async () => {
      render(<Harness remote />);
    });
    expect(screen.getByText(/模块能收到本机解密的消息正文/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "授权五分钟" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
  });

  it("labels the attachment file input and starts with sending disabled", async () => {
    HTMLDialogElement.prototype.showModal = function showModal() {
      this.setAttribute("open", "");
    };
    HTMLDialogElement.prototype.close = function close() {
      this.removeAttribute("open");
    };
    await act(async () => {
      render(<Harness attachment />);
    });
    const control = screen.getByLabelText("选择要加密的附件");
    expect(control.getAttribute("type")).toBe("file");
    expect((screen.getByRole("button", { name: "加密并发送" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
  });

  it("mounts nested Fluent Dialog portals inside the active top-layer <dialog>", async () => {
    HTMLDialogElement.prototype.showModal = function showModal() {
      this.setAttribute("open", "");
    };
    HTMLDialogElement.prototype.close = function close() {
      this.removeAttribute("open");
    };

    await act(async () => {
      render(<Harness />);
    });

    await waitFor(() => {
      const topDialog = document.querySelector("dialog.privateView");
      const nestedTitle = screen.getByText("嵌套设备确认弹窗");
      expect(topDialog).toBeTruthy();
      expect(topDialog?.contains(nestedTitle)).toBe(true);
    });
  });
});
