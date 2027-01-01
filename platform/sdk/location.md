# 地理定位

`@daydream/sdk` 0.6.0，协议 5。平台支持单次定位、前台连续定位以及酒店仍可见时的梦境后台连续定位。实例默认允许申请前两项，后台定位默认关闭。旅者手机切到其他应用、酒店页面隐藏或桌面窗口最小化后，酒店停止本轮定位。托盘驻留、后台音乐、登录时自动允许设备权限均不能单独开启后台定位。

## 声明和授权

在发布清单里按前端层声明需要的范围和具体用途。每个前端只声明一次，申请时按需选择一种模式与一种精度。完整的演示工程在独立示例仓库 `examples/location`。

```json
{
  "location": [{
    "layer": "main",
    "modes": ["once", "foreground"],
    "precision": ["coarse"],
    "purpose": "根据大致区域筛选附近的公共车站"
  }]
}
```

- 每次定位都须由旅者在前台明确发起。酒店先校验实例与梦境策略、运行包、来源前端和登录会话，再由宿主询问，最后仍须系统允许。自动化、云函数和后台任务不能发起。未启用自动允许时，每次单次定位以及每轮持续定位分别确认，关闭后重新发起须再次确认。
- 单次和前台连续定位分别预允许，仅覆盖对应模式的粗略位置。精确定位和后台连续定位都需单独确认。单次同意只交付一次，持续定位的同意只覆盖这一轮。运行期间酒店显示所属账号、梦境、模式、精度和停止按钮。
- 原生客户端、浏览器内运行本地后端的真正 Web、远程连接限权后端的兼容性 Web 均从用户的设备获取位置。兼容性 Web 另受运营者范围限制。酒店本地后端核对发起操作的运行模块及输入，酒店云后端检查模式、精度和对应策略。前端或宿主声明的选择不能证明有权获取该精度。系统许可单独核对，参见 [Android 位置权限](https://developer.android.com/develop/sensors-and-location/location/permissions)。
- `coarse` 交付近似区域中心，纬度按约 5.5 公里的网格归并，高纬度使用更宽的经度间隔。粗略定位只根据已归并的点判断移动。`precise` 按系统能提供的实际精度交付，系统可能只提供大致位置。两种模式均仅提供 `latitude`、`longitude`、`accuracy`（米）及 `precision`。宿主不向梦境提供海拔、速度、航向、设备标识或原始定位时间。
- 位置审核请求只传递运行身份、来源前端、模式和精度，不向酒店发送坐标。宿主仅在内存中为当前会话保留用于判断移动距离的上一个交付点，结束后释放。需要记录轨迹时，造梦者应另行说明用途、取得授权并按相应存储规则处理。

## 调用

前端通过 `interact` 返回意图。对应的梦境本地后端路由选择模式、精度和展示内容。本例沿用 `examples/location`，只把生效的间隔交给页面。

```ts
export function interact() {
  return { call: { name: "journey.foreground", version: 1, input: {} } };
}
```

```json
{
  "routes": [{
    "intent": "journey.foreground",
    "operation": "location.watch",
    "input": { "mode": "foreground", "precision": "coarse", "intervalMs": 6000, "distanceMeters": 10 },
    "display": ["intervalMs"]
  }]
}
```

下表给出设备操作的完整结果。实际交给页面的字段取决于本地后端声明。

| 调用或事件 | `receive({ name, value }, state, environment)` 中的结果 |
| --- | --- |
| `location.status` | 当前模式是否有可用接口 `available`、最短与最长间隔、最大距离。`background: "visibleHotelOnly"`、`systemBackground: false` 明确表示只有酒店内后台。检测不读取位置，不保证系统必定批准 |
| `location.once` | 一次位置结果，随即释放设备订阅。再次定位需旅者重新发起 |
| `location.watch` | 本轮 `watch` 编号、模式、精度、生效的 `intervalMs`、`distanceMeters` 及后台范围。每个运行中的梦境前端同时只保留一个定位会话 |
| `location.position` | 持续定位更新，`value.watch` 标明会话，`value.fix` 提供位置。两次更新须同时满足时间和移动距离要求。系统更新稀疏、前端繁忙或网络繁忙时不补播 |
| `location.stop` | 停止当前会话，返回 `stopped: true`。旅者也可以随时通过酒店的独立按钮停止 |
| `location.stopped` | 前端仍可接收时通知结束原因，携带 `watch` 与 `reason`。退出账号、重载、意外关闭时不能依赖最后一次回调 |

间隔以毫秒计，默认请求 5000，支持 1 至 600000 的整数输入。实际最短间隔取 1000 毫秒、管理员设置和造梦者请求中最大的值。最小移动距离以米计，默认 0，接受 0 至 100000 的整数。`location.status` 返回 `minimumIntervalMs`、`maximumIntervalMs` 和 `maximumDistanceMeters`。连续定位只约束返回给梦境的更新频率，不承诺系统硬件采样间隔。

## 失效与验证

主动拒绝返回 `LOCATION_DECLINED`。权限不足、设备不支持、超过频率限制或定位超时时，应分别处理 `LOCATION_DENIED`、`DEVICE_UNSUPPORTED`、`LOCATION_RATE_LIMIT`、`LOCATION_TIMEOUT` 等错误。无法确认授权时停止交付。每次交付前再次确认，静默期间也会复核权限。撤回本轮依赖的预允许、撤销相关模式或精度、会话退出、切换账号、切换前端或酒店隐藏会停止相关定位。恢复许可也不会静默重启。修改其他类别的通知或无关定位方式不会结束本轮会话。只获前台权限时切换到另一个梦境即停止。

平台验收入口 `platform/verify.mjs` 加载 `platform/checks/verify-location.mjs`，使用独立数据库验证声明、策略和额度。在 `apps/web` 运行 `pnpm exec vitest run v2/LocationBridge.test.ts` 可复验模拟定位、系统拒绝、账号变化、频率、移动距离和撤权。测试全部使用合成数据。操作系统授权和硬件可用性需在专用测试设备上另验，无法获取真实能力的环境应显示不支持或系统拒绝。
