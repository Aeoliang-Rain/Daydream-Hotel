import { Button, Checkbox } from "@fluentui/react-components";

const capabilities = new Map([
  ["localCompute", "本机计算"],
  ["mediaPlayback", "媒体控制"],
  ["localState", "本机存储"],
]);

// Bind the review to the exact missing scopes the traveler saw. If another
// window revoked a different permission since then, require a fresh review.
function supportsRun(cap: string) {
  return cap === "localCompute" || cap === "localState";
}

function modules(granted: string[], prefix: string) {
  return granted
    .filter((entry) => entry.startsWith(prefix))
    .map((entry) => entry.slice(prefix.length))
    .sort();
}

export function reviewProgram(allow: string[], granted: string[], temporary: string[] = []) {
  const missing = allow.filter((cap) => !granted.includes(cap));
  const once = missing.filter((cap) => supportsRun(cap) && temporary.includes(cap));
  const reviewModules = missing.includes("localCompute") ? modules(granted, "reviewModule:") : [];
  return {
    allow,
    ...(granted.includes("open") ? { review: missing } : {}),
    ...(once.length ? { temporary: once } : {}),
    ...(reviewModules.length ? { reviewModules } : {}),
  };
}

export function PackageGrants({
  required,
  granted,
  online,
  busy,
  revoke,
  temporary = [],
  onTemporaryChange,
}: {
  required: string[];
  granted: string[];
  online: boolean;
  busy: boolean;
  revoke: (cap: string, label: string) => void;
  temporary?: string[];
  onTemporaryChange?: (next: string[]) => void;
}) {
  const scopes = required.filter((cap) => capabilities.has(cap));
  if (!scopes.length) return null;
  const kept = modules(granted, "localCompute:");
  const pending = modules(granted, "reviewModule:");
  const canClose = kept.length || scopes.some((cap) => granted.includes(cap));
  const single = scopes.filter((cap) => supportsRun(cap) && !granted.includes(cap));
  return (
    <section aria-label="本机权限" className="stack">
      <h3>本机权限</h3>
      {scopes.map((cap) => (
        <div className="row" key={cap}>
          <span>{capabilities.get(cap)}</span>
          {cap === "localCompute" && kept.length > 0 && <span>已保留模块 {kept.join("、")}</span>}
          {cap === "localCompute" && pending.length > 0 && (
            <span>待确认模块 {pending.join("、")}</span>
          )}
          {granted.includes(cap) && <span>已授权</span>}
          {!granted.includes(cap) && !(cap === "localCompute" && pending.length) && (
            <span>待授权</span>
          )}
          {(granted.includes(cap) || (cap === "localCompute" && kept.length > 0)) && (
            <Button
              size="small"
              disabled={!online || busy}
              aria-label={`撤回${capabilities.get(cap)}并关闭梦境`}
              onClick={() => revoke(cap, capabilities.get(cap) ?? cap)}
            >
              撤回并关闭
            </Button>
          )}
          {onTemporaryChange && single.includes(cap) && (
            <Checkbox
              disabled={busy || !online}
              checked={temporary.includes(cap)}
              label={
                cap === "localCompute" && kept.length > 0
                  ? "待确认模块仅允许本次运行"
                  : `仅本次运行允许${capabilities.get(cap)}`
              }
              onChange={(_, d) =>
                onTemporaryChange(
                  d.checked ? [...temporary, cap] : temporary.filter((item) => item !== cap),
                )
              }
            />
          )}
        </div>
      ))}
      {onTemporaryChange && single.length > 0 && (
        <p>未勾选的权限会在确认后保留。本次运行授权随梦境停止或登出结束，不能用于下载离线包。</p>
      )}
      {single.includes("localState") && <p>普通存储权限不能解锁加强保护区。</p>}
      {Boolean(canClose) && <p>撤回会关闭此梦境并移除本机离线包，保留其他授权和本机记录。</p>}
      {!online && <p>联网后可撤回授权。</p>}
    </section>
  );
}
