import type { Listing, rpc } from "../../../platform/sdk/src/client";

export class LaunchError extends Error {}

// A prior acceptance of another package, even one bearing the same version
// label, is not consent to this package. Never infer consent from a grant.
export async function confirmTerms(entry: Listing, send: typeof rpc, instance?: string) {
  const page = await send<{
    snapshot: { scope: string; instance: string };
    state: { accepted: boolean };
  }>("legalRead", { dream: entry.id, digest: entry.digest });
  if (
    page?.snapshot?.scope !== [entry.id, entry.digest].join("@") ||
    (instance && page.snapshot.instance !== instance) ||
    typeof page.state?.accepted !== "boolean"
  )
    throw Error("DREAM_TERMS_REQUIRED");
  return page.state.accepted;
}

export function updateFailure(error: unknown) {
  if (error instanceof LaunchError) return error.message;
  switch (error instanceof Error && error.message) {
    case "DREAM_TERMS_REQUIRED":
      return "请先阅读隐私规则并确认本版梦境协议。";
    case "DENIED":
    case "CONSENT_REQUIRED":
    case "PERMISSION_CHANGED":
      return "权限尚未确认或已变更，请重新核对。";
    case "CAPABILITIES_UNAVAILABLE":
      return "暂时无法核对必需能力，请稍后重试。";
    case "ALREADY_RUNNING":
      return "此梦境已在其他窗口打开，请返回原窗口。";
    case "LOCKS_UNAVAILABLE":
      return "当前环境无法协调多个窗口，请使用支持窗口锁的安全浏览器。";
    case "SESSION_LIMIT":
      return "运行中的梦境已达上限，请先关闭其他梦境。";
    case "WINDOW_REQUIRED":
      return "此版本需要独立窗口，请允许弹出窗口后再试。";
    case "UNAVAILABLE":
      return "发布版本已变化，请重新检查。";
    default:
      return "暂时无法打开，请检查连接和最新版本。";
  }
}

// The host already bounds the frontend's final receive call to 500 ms.
// A manual or timed restart can arrive before that call returns its draft.
export function restartWithDraft(host: {
  live(): boolean;
  input(): string | undefined;
  renew(draft?: string): Promise<void>;
  failed(error: unknown): void;
}) {
  let pending = false;
  return async (finishing?: Promise<string | undefined>) => {
    if (!host.live() || pending) return;
    pending = true;
    try {
      const draft = await finishing?.catch(() => undefined);
      if (host.live()) await host.renew(host.input() || draft);
    } catch (error) {
      pending = false;
      if (host.live()) host.failed(error);
    }
  };
}
