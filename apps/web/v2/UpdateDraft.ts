// The host already bounds the frontend's final receive call to 500 ms.
// A manual or timed restart can arrive before that call returns its draft.
export function restartWithDraft(host: {
  live(): boolean;
  input(): string | undefined;
  renew(draft?: string): Promise<void>;
  failed(): void;
}) {
  let pending = false;
  return async (finishing?: Promise<string | undefined>) => {
    if (!host.live() || pending) return;
    pending = true;
    try {
      const draft = await finishing?.catch(() => undefined);
      if (host.live()) await host.renew(host.input() || draft);
    } catch {
      pending = false;
      if (host.live()) host.failed();
    }
  };
}
