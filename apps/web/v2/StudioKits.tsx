import { Button } from "@fluentui/react-components";
import { ArrowDownloadRegular } from "@fluentui/react-icons";
import { useState } from "react";
import type { Template } from "./StudioTemplates";
const choices = [
  ["manual", "纯前端 · 旅者手册"],
  ["notes", "离线本地 · 窗边便笺"],
  ["points", "云函数 · 晨光积分"],
] as const;
export function StudioKits() {
  const [busy, wait] = useState(false);
  const [failed, fail] = useState(false);
  async function get(key: Template) {
    wait(true);
    fail(false);
    try {
      const kit = await import("./StudioTemplates");
      kit.download(key);
    } catch {
      fail(true);
    } finally {
      wait(false);
    }
  }
  return (
    <details>
      <summary>下载独立项目模板</summary>
      <div className="stack">
        <p>
          解压后可直接选择 dream.json 和 dream.lock.json
          调试。压缩包包含源代码、构建说明和模板所需的依赖锁。
        </p>
        <div className="row">
          {choices.map(([key, title]) => (
            <Button
              key={key}
              type="button"
              disabled={busy}
              icon={<ArrowDownloadRegular />}
              onClick={() => void get(key)}
            >
              {title}
            </Button>
          ))}
        </div>
        {failed && <output>暂时无法准备模板，请重试。</output>}
      </div>
    </details>
  );
}
