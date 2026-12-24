import { Button, Radio, RadioGroup } from "@fluentui/react-components";
import { ChevronDownRegular, ChevronRightRegular } from "@fluentui/react-icons";
import { useEffect, useState } from "react";
import { post } from "./connection";

type Pending = { pair: string; name: string };

export function LoginTool({
  pairing,
  select,
  busy,
}: {
  pairing?: string;
  select: (pair?: string) => void;
  busy: boolean;
}) {
  const [pending, setPending] = useState<Pending[]>();
  const [opening, setOpening] = useState(false);
  const [error, setError] = useState("");
  const waiting = !!pending;
  async function toggle() {
    if (opening || busy) return;
    setOpening(true);
    select();
    setError("");
    setPending(undefined);
    try {
      const result = await post("login-tools", { op: waiting ? "stop" : "open" });
      if (result.waiting) setPending(result.tools);
    } catch {
      setError("无法开启配对。你仍可以直接登录。");
    } finally {
      setOpening(false);
    }
  }
  useEffect(() => {
    if (!waiting || busy) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    async function refresh() {
      try {
        const result = await post("login-tools", { op: "list" }, controller.signal);
        if (controller.signal.aborted) return;
        if (!result.waiting) throw Error("EXPIRED");
        if (pairing && !result.tools.some((t: Pending) => t.pair === pairing)) select();
        setPending(result.tools);
        timer = setTimeout(refresh, 1600);
      } catch {
        if (controller.signal.aborted) return;
        select();
        setPending(undefined);
        setError("配对已结束。需要时可重新开启。");
      }
    }
    void refresh();
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [waiting, busy, pairing, select]);
  return (
    <section>
      <Button
        appearance="subtle"
        aria-expanded={waiting}
        icon={waiting ? <ChevronDownRegular /> : <ChevronRightRegular />}
        disabled={opening || busy}
        onClick={() => void toggle()}
      >
        {waiting ? "取消本次 AI 配对" : "登录时配对 AI（可选）"}
      </Button>
      {error && <output>{error}</output>}
      {pending && (
        <>
          <p>请让本机工具在三分钟内请求配对。核对完整编号，名称由工具自报。</p>
          <code>daydream-agent {location.port} 工具名</code>
          <RadioGroup
            disabled={busy}
            aria-label="选择本次登录的 AI"
            value={pairing ?? ""}
            onChange={(_, data) => select(data.value || undefined)}
          >
            <Radio value="" label="不配对" />
            {pending.map((tool) => (
              <Radio
                key={tool.pair}
                value={tool.pair}
                label={
                  <span>
                    <bdi>{tool.name}</bdi> · <bdi>{tool.pair}</bdi>
                  </span>
                }
              />
            ))}
          </RadioGroup>
          <p>
            配对不会自动授予权限。所选工具在另行授权后可使用本次登录勾选的项目，其他工具不会继承。
          </p>
        </>
      )}
    </section>
  );
}
