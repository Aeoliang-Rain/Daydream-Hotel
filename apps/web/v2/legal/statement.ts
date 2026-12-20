export const labels = { traveler: "白日梦酒店", studio: "造梦空间", admin: "白日梦酒店后台" };

export function formatNotice(statement: string, product: keyof typeof labels, version: string) {
  const title = labels[product];
  const notice = statement
    .replace(
      "{{软件信息}}",
      `${title} ${version} · Daydream Hotel 开源项目构建。发行与缺陷反馈请联系 github.com/Aeoliang-Rain/Daydream-Hotel，私密信息请勿公开提交。`,
    )
    .replace(
      "{{客户端处理清单}}",
      "本设备保留声明版本及外观偏好。主动登记设备后，客户端还会在本机保留设备密钥和加密状态，酒店会记录公钥和信任变更。清除应用或站点数据可能导致不可恢复的密钥丢失。连接后，客户端后端在内存中暂存登录会话，退出、过期或服务重启时失效。登录凭据由酒店的认证服务处理。此构建不含第三方统计。",
    )
    .replaceAll("**", "")
    .replace(/^#+ /gm, "")
    .replace(/\[阅读完整声明及隐私说明\].*/, "");
  return notice;
}
export function summaryOf(text: string) {
  const summary = text
    .split("连接酒店前，请了解内容由谁提供")[1]
    ?.split("完整声明")[0]
    ?.trim()
    .split(/\n\s*\n/);
  if (
    !summary ||
    summary.length < 3 ||
    text.includes("{{") ||
    text.includes("}}") ||
    !text.includes("完整声明")
  )
    return [];
  return summary;
}
