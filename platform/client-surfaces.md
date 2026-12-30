# 客户端目录、窗口与验证

旅者、造梦空间和酒店后台分别安装、启动并维护自己的设置。三款客户端共用昼夜主题和字体。手机在「旅者档案」中显示分组清单，点开分类后可用「返回设置」回到原位置。平板和桌面可直接切换分类，按左上角的星轨云鲸收放侧栏。不同产品只显示各自可用的分类。

## 从大厅找到某个梦境

「我的美梦」按本人收藏顺序展示，前三项在前排。要查找未收藏的梦境，可在大厅输入名称、简介、类型或项目标识，或先进入「类型目录」。从详情返回时保留原来的目录、已展开页、滚动位置和键盘焦点。同一梦境出现在不同位置时，返回原来点击的那张卡片。刷新大厅或收藏只更新目录，不向运行中的梦境发送重启命令。

酒店前端可通过 `@daydream/sdk/client` 的 `client` 使用以下方法。它们属于酒店目录接口，梦境没有借此读取其他梦境数据的权限。

| 方法 | 结果 |
| --- | --- |
| `catalogPage({ q, category, group, order, protocol, offset, limit })` | 在所有可见条目中筛选，再排序和分页。参数均可省略。 |
| `catalogCategories({ q, offset, limit })` | 按分组和类型汇总条目数。搜索范围为分组和类型名称。 |
| `listing(id)` | 按准确编号查询当前上架的版本。查不到时返回 `undefined`。 |
| `listings(ids)` | 批量查询并恢复请求顺序。去除重复编号和当前不可见项。最多传入 500 个收藏编号。 |

前两个方法返回 `items`、`offset` 和可选的 `next`。默认读取 24 项。设置 `limit` 时可选 1 到 47，SDK 会多读取一项判断下一页是否存在。把 `next` 原样传入下一次的 `offset`，其值为 0 时也有效。服务器单次 `catalog` 最多返回 48 项，批量查询按同样大小拆分，不在服务器请求之间保留用户游标。

```ts
import { client } from "@daydream/sdk/client";

const hotel = client(transport);
const first = await hotel.catalogPage({ order: "uses" });
if (first.next !== undefined) {
  const more = await hotel.catalogPage({ order: "uses", offset: first.next });
  renderMore(more.items);
}
```

`recent` 按上架时间倒序，`featured` 只取酒店精选。`uses` 按累计使用人数，`online` 按近 90 秒在线人数，`rating` 按可见评分的平均分排序，三榜都排除没有相应指标的项目。`types` 返回按分组和类型排列的具体梦境，便于客户端用当前窗口尺寸、输入设备和可用权限判断「仅看可用」。分组界面的「已发现」计数仅统计读过的条目。

同分时先按上架时间倒序，再按唯一编号排序。分页采用 [PostgreSQL 的有序 LIMIT 和 OFFSET](https://www.postgresql.org/docs/current/queries-limit.html)。每次请求都看到当时的数据，跨页期间上架、撤下或在线人数变化可能让条目移到别页。界面按编号去重，可从第一页刷新。搜索词中的百分号和下划线没有通配符含义。

收藏、通知、快捷方式和更新检查直接查询目标编号。列表里暂时没有某项不表示这项已下架。快捷方式只表达打开意图，客户端仍需验证酒店、账号、版本、条款和授权。撤回或停用后的启动与运行检查由酒店后端执行。前端用清单和环境信息计算窗口和提示，这些信息不能证明操作发起者的身份。

## 宿主与显示

Android 原生手机的酒店外壳请求竖屏。旅者进入梦境时，宿主解析签名清单中适用于当前平台和设备的方向。酒店主文档通过 [WebView 消息端口](https://developer.android.com/reference/android/webkit/WebMessagePort) 传送当前前台内容的方向。端口不传递业务操作、身份或授权。原生界面使用 [Activity 的方向请求](https://developer.android.com/reference/android/app/Activity#setRequestedOrientation(int))，退出梦境后恢复竖屏。平板交给系统旋转。设备厂商、多窗口模式和浏览器可能限制方向请求，运行中的梦境始终应按实际内容区响应。

手机只显示全屏。平板竖屏优先全屏、横屏优先分栏，桌面优先分栏。宿主按梦境要求、实际内容区和输入设备保留可用选项。侧栏收起、窗口变窄和切换主题不会改变真实设备类型。分隔线既支持拖动，也支持键盘调整。侧栏、胶囊和分隔线归酒店前端管理，梦境从环境快照读取安全区域与胶囊坐标。

## 验证边界

- 三款产品分别构建到 `apps/web/v2/dist/{traveler,studio,admin}` 后，在可从 Web 项目解析 Node Playwright 及对应浏览器的环境中运行 `node platform/checks/verify-client-shell.mjs chromium firefox`。脚本为每款产品启动独立浏览器进程，所有请求都在本地拦截，使用合成兼容性 Web 会话和内存剪贴板。检查桌面、手机和平板上的字体加载、昼夜静态回退、分类顺序、复制提示词，以及旅者评论、造梦空间详情和酒店条款的未提交编辑状态。在可用 WebGL2 的设备另运行 `node platform/checks/verify-client-shell.mjs chromium --scene`，对比明暗场景在不同时间的画面并切回静态图。详情可见[字体来源和许可](../apps/web/v2/art/fonts/attribution.md)。
- `checks/verify-catalog.mjs` 由临时酒店的上架验证调用。它在已有签名测试梦境旁加入 500 个合成目录条目，核对排序、收藏、详情、榜单、精确编号和撤回，再清理合成条目。合成条目只供目录验证。实际发布、权限控制和快捷启动由独立的酒店联调验证。
- `check-workspace.py` 配合临时旅者预览环境，检查窗口切换、600 像素宽平板、640 像素宽桌面、手机胶囊及运行实例。模拟尺寸不能代替 Android 真机旋转和触控验证。
- Windows 安装器验证只在一次性 GitHub 托管 Windows 环境执行。它逐项检查安装、更新、卸载、独立启动和账号管理器复用，并通过 [TaskDialog 的按钮操作](https://learn.microsoft.com/en-us/windows/win32/controls/tdm-click-button) 核对关闭最后一个窗口后留在托盘和完全退出的行为。它不登录实际账号。
