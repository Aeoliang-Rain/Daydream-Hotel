import { Button } from "@fluentui/react-components";

const capabilities = new Map([
  ["localCompute", "本机计算"],
  ["mediaPlayback", "媒体控制"],
  ["localState", "本机存储"],
]);

// Bind the review to the exact missing scopes the traveler saw. If another
// window revoked a different permission since then, require a fresh review.
export function reviewProgram(allow: string[], granted: string[]) {
  if (!granted.includes("open")) return { allow };
  return { allow, review: allow.filter((cap) => !granted.includes(cap)) };
}

export function PackageGrants({
  required,
  granted,
  online,
  busy,
  revoke,
}: {
  required: string[];
  granted: string[];
  online: boolean;
  busy: boolean;
  revoke: (cap: string, label: string) => void;
}) {
  const scopes = required.filter((cap) => capabilities.has(cap));
  if (!scopes.length) return null;
  const canClose = scopes.some((cap) => granted.includes(cap));
  return (
    <section aria-label="本机权限" className="stack">
      <h3>本机权限</h3>
      {scopes.map((cap) => (
        <div className="row" key={cap}>
          <span>{capabilities.get(cap)}</span>
          {granted.includes(cap) ? (
            <>
              <span>已授权</span>
              <Button
                size="small"
                disabled={!online || busy}
                aria-label={`撤回${capabilities.get(cap)}并关闭梦境`}
                onClick={() => revoke(cap, capabilities.get(cap) ?? cap)}
              >
                撤回并关闭
              </Button>
            </>
          ) : (
            <span>待授权</span>
          )}
        </div>
      ))}
      {canClose && <p>撤回会关闭此梦境并移除本机离线包，保留其他授权和本机记录。</p>}
      {!online && <p>联网后可撤回授权。</p>}
    </section>
  );
}
