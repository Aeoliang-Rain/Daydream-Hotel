# 纯前端插件开发指南

## 1. 建一个房间

使用 Node 24 和 pnpm 12.26.0。在仓库根目录操作，先读[贡献指南](../CONTRIBUTING.md)。以下示例假定 `tea-time` 与房号 `TEA` 尚未占用。

```sh
pnpm install --frozen-lockfile
pnpm miniapp:new tea-time --room TEA
pnpm miniapp:check tea-time
pnpm miniapp:build tea-time
```

在 `miniapps/tea-time/` 修改 `manifest.json` 和默认导出 React 组件的 `index.tsx`。脚手架从 `templates/miniapp-starter/` 复制。必须保留 `package.json` 的 `"license": "MIT"` 和包根 `LICENSE` 的完整模板原文。项目源文件及模板必须是目录内的单链接常规文件。保留生成的 `package.json` 和 `tsconfig.json`。可以添加本目录私有组件及 `style.css`。在单独终端执行 `pnpm miniapp:dev tea-time` 监听该盒构建，再通过 `pnpm dev` 启动开发宿主。单盒开发输出仅含选中房间。恢复全量时执行 `pnpm build`。

```json
{
  "slug": "tea-time",
  "roomCode": "TEA",
  "name": "下午茶",
  "description": "记住你的常点饮品",
  "category": "生活",
  "author": "成员",
  "version": "1.0.0",
  "accentPreset": "indigo",
  "displayMode": "standard",
  "icon": "Box"
}
```

slug 与目录逐字一致，限 64 字符小写字母、数字及分段连字符，保留 `shell` 和 `sbx-` 前缀。房号转为大写后全局唯一，最长 16 字符。清单拒绝额外字段。房名、描述、分类、作者和房号均禁用 Emoji。图标必须在 `MiniAppPluginManifestSchema` 枚举内，可附最多 6 条 `iconPaths` 的 SVG 路径数据。禁止 HTML、脚本和远程资源。`standard` 有标题栏，`immersive` 使用沉浸画布，须留出右上角宿主胶囊安全区。

## 2. 只使用公共能力

```tsx
import { useMiniAppKV } from "@daydream/sdk";
import { Button, Card } from "@daydream/ui";
import { Heart } from "lucide-react";

export default function Room() {
  const drink = useMiniAppKV("drink", { defaultValue: "红茶", useCas: true });
  return (
    <Card className="grid gap-3 p-4">
      <p className="text-sm font-medium">常点饮品为{drink.value}</p>
      <Button disabled={drink.isLoading || drink.isSaving}
        onClick={() => void drink.setValue("绿茶")}>
        <Heart size={16} strokeWidth={1.75} /> 改为绿茶
      </Button>
    </Card>
  );
}
```

| API | 约定 |
| --- | --- |
| `useCurrentUser()`、`useMembers()` | 当前成员和可见名录，不含会话凭证 |
| `useMiniAppKV(key, options)` | 默认个人，可选 `scope: "app"` 共享。用 `useCas` 避免覆盖并发更新 |
| `useMiniAppCollection(name, options)` | `records`、`create`、`patch`、`remove`。默认沿游标读完整集合，按需设 `fetchAll: false` |
| `useFileUpload().upload(file)` | 使用返回的受控文件地址。用 `AuthenticatedImage` 或 `useAuthenticatedAsset` 显示，由当前子帧管理对象 URL |
| `useSocialActions()` | `openCommentDrawer({targetKey,title})` 打开宿主抽屉。仅正式区可 `announceToLobby(summary)` |

宿主绑定真实分区。不得指定其他 slug、路径、请求头、代次或令牌。禁止直接访问网络、桥、宿主接口、其他插件、动态模块与后端脚本。用受控表单并在 `onSubmit` 调用 `preventDefault()`，通过 SDK 保存。浮层使用子帧自己的 document。清理定时器、监听器和私有 Blob。亮暗用语义令牌与完整的静态类名，禁用外链 CSS、动态拼接工具类和图标桶导入。

React、React DOM、JSX runtime、`@daydream/ui`、`@daydream/contracts`、`@daydream/sdk` 由子帧运行时提供。Lucide 仅具名导入。编译器使用 esbuild 0.25.12 自动 JSX 与 Tailwind 4.3.5。私有依赖只允许公开注册表的受控版本，置于本盒 dependencies，锁定在本盒 `pnpm-lock.yaml`。禁生命周期、安装配置文件、路径和 Git 来源。独立制锁时在盒内使用 `pnpm install --ignore-workspace --ignore-scripts --lockfile-only`。回到根目录执行 `node scripts/miniapp-cli.mjs install tea-time --frozen`。检查根锁保持不变。

## 3. 调试与发布

`pnpm miniapp:pack tea-time` 生成 `dist-plugins-pack/tea-time/tea-time.ddapp.json`。在账户启用开发者模式，选择单包或同时选取 `manifest.json`、`entry.js` 及可选 `style.css`。同名重复、混合格式、指纹不符或超限都会拒绝。每个会话最多 5 个调试包、合计 2 MiB，单盒清单、脚本、样式分别最多 16、512、256 KiB。

在开发沙盒卡片进入 `/app/tea-time?sandbox=1`。本地和正式房间独立，同名不会回退。沙盒不产生收藏和大堂动态。卸载只丢弃内存包，切换用户清除全部会话包。确认清空会升代并移除文件。断线或附件清理失败时，点击“重试清空”重放原操作。若其他设备已清空或旧回执已过期，点击“同步最新分区状态”即可保留新数据并恢复预览。再次清空需单独确认。待删未完成时暂停进入。

提交前核对单盒变更、静态依赖、双主题、小屏与安全区、键盘、失败重载、清空后图片和卸载后深链。所有发布产物与构建缓存均不得提交。正式发布使用[部署手册](deployment.md)中的受控目录和预期清单摘要。
