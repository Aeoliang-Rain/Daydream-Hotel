import license from "../../../LICENSE?raw";
import guestCargo from "../../../platform/sdk-rust/Cargo.toml?raw";
import guestLicense from "../../../platform/sdk-rust/LICENSE?raw";
import guest from "../../../platform/sdk-rust/src/lib.rs?raw";
import { manifestVersion, protocolVersion, sdkVersion } from "../../../platform/sdk/src/index";
import manualPackage from "../../../platform/templates/manual/dream.json?raw";
import manualLock from "../../../platform/templates/manual/dream.lock.json?raw";
import manualFrontend from "../../../platform/templates/manual/frontend/main.ts?raw";
import manualManifest from "../../../platform/templates/manual/manifest.json?raw";
import notesPackage from "../../../platform/templates/notes/dream.json?raw";
import notesLock from "../../../platform/templates/notes/dream.lock.json?raw";
import notesFrontend from "../../../platform/templates/notes/frontend/main.ts?raw";
import notesCargoLock from "../../../platform/templates/notes/local/Cargo.lock?raw";
import notesCargo from "../../../platform/templates/notes/local/Cargo.toml?raw";
import notesGuest from "../../../platform/templates/notes/local/src/lib.rs?raw";
import notesManifest from "../../../platform/templates/notes/manifest.json?raw";
import pointsCargoLock from "../../../platform/templates/points/cloud/Cargo.lock?raw";
import pointsCargo from "../../../platform/templates/points/cloud/Cargo.toml?raw";
import pointsGuest from "../../../platform/templates/points/cloud/src/lib.rs?raw";
import pointsPackage from "../../../platform/templates/points/dream.json?raw";
import pointsLock from "../../../platform/templates/points/dream.lock.json?raw";
import pointsFrontend from "../../../platform/templates/points/frontend/main.ts?raw";
import pointsBridge from "../../../platform/templates/points/local/bridge.policy.json?raw";
import pointsManifest from "../../../platform/templates/points/manifest.json?raw";
// Use a fixed allowlist of project sources, never a directory glob or local account files.
import release from "../../../platform/templates/release.json";

const kits = {
  manual: { manifest: manualManifest, ui: manualFrontend, pkg: manualPackage, lock: manualLock },
  notes: {
    manifest: notesManifest,
    ui: notesFrontend,
    pkg: notesPackage,
    lock: notesLock,
    dir: "local",
    name: "field_notes",
    cargo: notesCargo,
    rust: notesGuest,
    cargoLock: notesCargoLock,
  },
  points: {
    manifest: pointsManifest,
    ui: pointsFrontend,
    pkg: pointsPackage,
    lock: pointsLock,
    dir: "cloud",
    name: "cloud_points",
    bridge: pointsBridge,
    cargo: pointsCargo,
    rust: pointsGuest,
    cargoLock: pointsCargoLock,
  },
};
export type Template = keyof typeof kits;
const encoder = new TextEncoder();
// ZIP method 0, ASCII paths from the source allowlist, fixed DOS date 1980-01-01.
function archive(files: Record<string, string | Uint8Array<ArrayBuffer>>) {
  const content: Uint8Array<ArrayBuffer>[] = [];
  const directory: Uint8Array<ArrayBuffer>[] = [];
  let offset = 0;
  function word(v: number) {
    return [v & 255, (v >>> 8) & 255];
  }
  function wide(v: number) {
    return [...word(v), ...word(v >>> 16)];
  }
  for (const [name, raw] of Object.entries(files)) {
    const key = encoder.encode(name);
    const data = typeof raw === "string" ? encoder.encode(raw) : raw;
    let crc = -1;
    for (const v of data) {
      crc ^= v;
      for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
    const head = [
      ...word(20),
      ...word(0),
      ...word(0),
      ...word(0),
      ...word(33),
      ...wide(~crc),
      ...wide(data.length),
      ...wide(data.length),
      ...word(key.length),
      0,
      0,
    ];
    const local = Uint8Array.of(80, 75, 3, 4, ...head, ...key);
    content.push(local, data);
    directory.push(
      Uint8Array.of(
        80,
        75,
        1,
        2,
        20,
        0,
        ...head,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        ...wide(offset),
        ...key,
      ),
    );
    offset += local.length + data.length;
  }
  const count = word(directory.length);
  const trailer = Uint8Array.of(
    80,
    75,
    5,
    6,
    0,
    0,
    0,
    0,
    ...count,
    ...count,
    ...wide(directory.reduce((a, b) => a + b.length, 0)),
    ...wide(offset),
    0,
    0,
  );
  return new Blob([...content, ...directory, trailer], { type: "application/zip" });
}
export function prepare(id: Template) {
  const kit = kits[id];
  const files: Record<string, string | Uint8Array<ArrayBuffer>> = {
    "manifest.json": kit.manifest,
    "frontend/main.ts": kit.ui,
    "dream.json": kit.pkg,
    "dream.lock.json": kit.lock,
    LICENSE: license,
  };
  let instructions = "";
  if ("dir" in kit) {
    const { dir, name } = kit;
    files[`${dir}/Cargo.toml`] = kit.cargo.replace("../../../sdk-rust", "../sdk-rust");
    files[`${dir}/Cargo.lock`] = kit.cargoLock;
    files[`${dir}/src/lib.rs`] = kit.rust;
    files["sdk-rust/Cargo.toml"] = guestCargo;
    files["sdk-rust/src/lib.rs"] = guest;
    files["sdk-rust/LICENSE"] = guestLicense;
    if ("bridge" in kit) {
      files["local/bridge.policy.json"] = kit.bridge;
    }
    const layer = Object.values(
      JSON.parse(kit.pkg).layers as Record<string, { kind: string; body: string }>,
    ).find((v) => v.kind === "wasm");
    if (!layer) throw Error("MISSING_WASM");
    files[`${dir}/${id}.wasm`] = Uint8Array.from(
      atob(layer.body.replace(/-/g, "+").replace(/_/g, "/")),
      (c) => c.charCodeAt(0),
    );
    instructions = `
已包含模板的 WASM 文件。只修改界面时无需编译 Rust。
如需修改 Rust 模块，在已准备 wasm32-unknown-unknown 目标的环境中执行以下 PowerShell 命令。

    cargo build --locked --target wasm32-unknown-unknown --release --manifest-path ${dir}/Cargo.toml
    Copy-Item -LiteralPath ${dir}/target/wasm32-unknown-unknown/release/${name}.wasm -Destination ${dir}/${id}.wasm -Force
`;
  }
  files["README.md"] = `# 白日梦酒店梦境模板

模板 ${release.version} 使用 SDK ${sdkVersion}、协议 ${protocolVersion}、清单格式 ${manifestVersion}。请在造梦空间的梦境调试页选择 dream.json 和 dream.lock.json 试运行。
${instructions}
修改 frontend/main.ts 或 manifest.json 后，使用 @daydream/sdk 提供的命令行工具检查和构建。

    daydream check .
    daydream build .
    daydream verify .

开发时可以跟随输出的 dream.json。调试会话的数据与正式酒店隔离。正式发布前请更新版本，提交源码、依赖锁及构建输出，使用完整提交摘要在造梦空间排队构建。勿提交凭据、个人资料、target 或 node_modules。请查阅随附许可文件。
`;
  return archive(files);
}
export function download(id: Template) {
  const href = URL.createObjectURL(prepare(id));
  const link = document.createElement("a");
  link.href = href;
  link.download = `daydream-${id}.zip`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(href), 30000);
}
