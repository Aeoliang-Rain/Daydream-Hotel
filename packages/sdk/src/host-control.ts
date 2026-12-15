import { DaydreamError } from "./errors.js";
import { rpc } from "./runtime.js";

export interface HostCapsuleOptions {
  tone: "auto" | "light" | "dark";
}

export interface HostConfirmOptions {
  title: string;
  body: string;
  confirmLabel?: string;
  cancelLabel?: string;
  destructive?: boolean;
}

export interface HostClipboard {
  writeText(text: string): Promise<void>;
}

const CAPSULE_TONES: readonly HostCapsuleOptions["tone"][] = ["auto", "light", "dark"];

/** Host UI and system integration helpers. */
export const host = {
  /** Sets or clears the mini-app title. */
  async setTitle(title: string | null): Promise<void> {
    if (title !== null) {
      if (typeof title !== "string") {
        throw new DaydreamError("VALIDATION_FAILED", "Invalid host title");
      }
      const trimmed = title.trim();
      if (trimmed.length === 0 || trimmed.length > 48) {
        throw new DaydreamError("VALIDATION_FAILED", "Invalid host title");
      }
    }
    await rpc<unknown>("host.setTitle", { title });
  },
  /** Configures the host capsule tone. */
  async setCapsule(options: HostCapsuleOptions): Promise<void> {
    if (!options || !CAPSULE_TONES.includes(options.tone)) {
      throw new DaydreamError("VALIDATION_FAILED", "Invalid capsule tone");
    }
    await rpc<unknown>("host.setCapsule", { tone: options.tone });
  },
  /** Shows a host confirmation dialog and resolves true when confirmed. */
  async confirm(options: HostConfirmOptions): Promise<boolean> {
    if (
      !options ||
      typeof options.title !== "string" ||
      options.title.trim().length === 0 ||
      options.title.length > 80 ||
      typeof options.body !== "string" ||
      options.body.trim().length === 0 ||
      options.body.length > 512
    ) {
      throw new DaydreamError("VALIDATION_FAILED", "Invalid confirmation options");
    }
    const args: Record<string, unknown> = {
      title: options.title,
      body: options.body,
    };
    if (options.confirmLabel !== undefined) args.confirmLabel = options.confirmLabel;
    if (options.cancelLabel !== undefined) args.cancelLabel = options.cancelLabel;
    if (options.destructive !== undefined) args.destructive = options.destructive;
    const response = await rpc<unknown>("host.confirm", args);
    if (typeof response === "boolean") return response;
    if (response && typeof response === "object" && "confirmed" in response) {
      return (response as { confirmed?: unknown }).confirmed === true;
    }
    return false;
  },
  /** Opens an HTTPS link in the platform browser. */
  async openExternal(url: string): Promise<void> {
    if (typeof url !== "string" || url.length > 2048) {
      throw new DaydreamError("VALIDATION_FAILED", "Invalid external URL");
    }
    const parsed = ((): URL => {
      try {
        return new URL(url);
      } catch {
        throw new DaydreamError("VALIDATION_FAILED", "Invalid external URL");
      }
    })();
    if (parsed.protocol !== "https:") {
      throw new DaydreamError("VALIDATION_FAILED", "Only HTTPS links are allowed");
    }
    await rpc<unknown>("host.openExternal", { url });
  },
  clipboard: {
    /** Writes text to the host clipboard. */
    async writeText(text: string): Promise<void> {
      if (typeof text !== "string" || new TextEncoder().encode(text).byteLength > 65536) {
        throw new DaydreamError("VALIDATION_FAILED", "Invalid clipboard text");
      }
      await rpc<unknown>("host.clipboardWrite", { text });
    },
  } satisfies HostClipboard,
  /** Requests the host to close the current mini-app. */
  async close(): Promise<void> {
    await rpc<unknown>("host.close", {});
  },
};
