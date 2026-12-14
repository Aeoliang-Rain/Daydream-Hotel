import type { ActivityEventDto, ShareCardRpcInput, ShareCardRpcResult } from "@daydream/contracts";
import { rpc } from "./runtime.js";

export interface AnnounceOptions {
  eventType?: "milestone" | "app_updated";
  payload?: Record<string, unknown>;
}

/** Social sharing and activity feed helpers. */
export const social = {
  /** Requests a share card through the host chat confirmation flow. */
  async requestShareCard(input: ShareCardRpcInput): Promise<ShareCardRpcResult> {
    return rpc<ShareCardRpcResult>("social.requestShareCard", input);
  },
  /** Announces an activity event to the lobby feed. */
  async announce(summary: string, options: AnnounceOptions = {}): Promise<ActivityEventDto> {
    const args: Record<string, unknown> = {
      summary,
      eventType: options.eventType ?? "milestone",
    };
    if (options.payload !== undefined) args.payload = options.payload;
    return rpc<ActivityEventDto>("social.announce", args);
  },
};
