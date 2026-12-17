import { createHash } from "node:crypto";
import { fitSummary, validateForgeManifest } from "@daydream/contracts";
import { ensure } from "./common.js";

const RELEASE_WORKFLOW_SHA256 = "f64f0e4926383c9777a4b65251ac03401ba03ba74a7c4fdb20531360bc3be52d";
const STARTER_LICENSE_SHA256 = "613830ba7d7724e761c445f06458c9a747d27008499f8d5d500c283985ed792f";

export const RELEASE_WORKFLOW_YML = [
  "name: Publish",
  "on:",
  "  push:",
  '    tags: ["v*"]',
  "permissions:",
  "  contents: read",
  "jobs:",
  "  package:",
  "    enable-openid-connect: true",
  "    runs-on: daydream-release",
  "    steps:",
  "      - name: Build and submit",
  "        env:",
  "          SOURCE_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
  "        run: /opt/daydream/submit",
  "",
].join("\n");

export const STARTER_LICENSE = [
  "MIT License",
  "",
  "Copyright (c) 2026 Daydream Hotel contributors",
  "",
  "Permission is hereby granted, free of charge, to any person obtaining a copy",
  'of this software and associated documentation files (the "Software"), to deal',
  "in the Software without restriction, including without limitation the rights",
  "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
  "copies of the Software, and to permit persons to whom the Software is",
  "furnished to do so, subject to the following conditions:",
  "",
  "The above copyright notice and this permission notice shall be included in all",
  "copies or substantial portions of the Software.",
  "",
  'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR',
  "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,",
  "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE",
  "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER",
  "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,",
  "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE",
  "SOFTWARE.",
  "",
].join("\n");

export const STARTER_GITIGNORE =
  "node_modules/\ndist/\n.cache/\n*.dddata\n*.sqlite\n*.jsonl\n*.csv\n";

export const STARTER_INDEX_TSX = [
  'import { useCurrentUser, useKV } from "@daydream/sdk/react";',
  'import { Button, Card, toast } from "@daydream/ui";',
  'import { LightbulbRegular } from "@fluentui/react-icons";',
  "",
  "export default function Room() {",
  "  const user = useCurrentUser();",
  '  const visits = useKV<number>("visit-count", { defaultValue: 0, useCas: true });',
  "",
  "  async function handleGreet() {",
  "    try {",
  "      await visits.setValue(visits.value + 1);",
  '      toast.success("通知已送达");',
  "    } catch {",
  '      toast.error("保存失败，请稍后重试");',
  "    }",
  "  }",
  "",
  "  return (",
  '    <Card className="grid gap-3 p-4">',
  '      <LightbulbRegular aria-hidden="true" />',
  '      <h1 className="text-lg font-semibold">欢迎来到新房间</h1>',
  '      <p className="text-sm">当前成员：{user.displayName}</p>',
  '      <p className="text-sm">已保存次数：{visits.value}</p>',
  "      <Button disabled={visits.isLoading || visits.isSaving} onClick={() => void handleGreet()}>",
  "        试发通知",
  "      </Button>",
  "    </Card>",
  "  );",
  "}",
  "",
].join("\n");

export const STANDALONE_TSCONFIG = {
  compilerOptions: {
    target: "ES2022",
    module: "ESNext",
    moduleResolution: "Bundler",
    jsx: "react-jsx",
    strict: true,
    noEmit: true,
  },
  include: ["**/*.tsx", "**/*.ts"],
};

ensure(createHash("sha256").update(RELEASE_WORKFLOW_YML).digest("hex") === RELEASE_WORKFLOW_SHA256);
ensure(createHash("sha256").update(STARTER_LICENSE).digest("hex") === STARTER_LICENSE_SHA256);

function stripEmoji(value: string) {
  return value
    .replace(
      /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20E3|\uFE0F/gu,
      "",
    )
    .trim();
}

function sliceUtf16Safe(value: string, max: number): string {
  let out = "";
  for (const cp of value) {
    if (out.length + cp.length > max) break;
    out += cp;
  }
  return out;
}

export function renderStarterRepositoryFiles(input: {
  slug: string;
  name?: string;
  description?: string;
  authorDisplayName?: string;
  authorLogin: string;
  roomCode?: string;
}): Array<{ path: string; content: string }> {
  const author =
    sliceUtf16Safe(stripEmoji(input.authorDisplayName ?? ""), 64).trim() ||
    sliceUtf16Safe(stripEmoji(input.authorLogin), 64).trim() ||
    "member";
  const description = sliceUtf16Safe(stripEmoji(input.description ?? ""), 300).trim() || "新房间";
  const name = sliceUtf16Safe(stripEmoji(input.name ?? ""), 64).trim() || input.slug;
  const summary = fitSummary(description);
  const roomCode =
    input.roomCode ??
    createHash("sha256").update(input.slug).digest("hex").slice(0, 8).toUpperCase();
  const manifest = {
    slug: input.slug,
    version: "1.0.0",
    name,
    roomCode,
    author,
    category: "工具",
    description,
    summary,
    icon: "Box",
    displayMode: "standard",
    accentPreset: "indigo",
    platforms: ["web", "pwa", "windows", "android", "ios-pwa"],
    formFactors: ["desktop", "mobile", "tablet"],
    sdk: ">=3.0.0 <4.0.0",
    permissions: { kv: true, members: true },
    capabilities: {
      required: ["kv.storage", "members"],
      optional: [],
    },
    wasiVersion: "none",
  };
  validateForgeManifest(manifest);
  const packageJson = {
    name: input.slug,
    private: true,
    version: "1.0.0",
    type: "module",
    license: "MIT",
  };
  return [
    { path: ".forgejo/workflows/release.yml", content: RELEASE_WORKFLOW_YML },
    { path: ".gitignore", content: STARTER_GITIGNORE },
    { path: "LICENSE", content: STARTER_LICENSE },
    { path: "index.tsx", content: STARTER_INDEX_TSX },
    { path: "manifest.json", content: `${JSON.stringify(manifest, null, 2)}\n` },
    { path: "package.json", content: `${JSON.stringify(packageJson, null, 2)}\n` },
    { path: "tsconfig.json", content: `${JSON.stringify(STANDALONE_TSCONFIG, null, 2)}\n` },
  ];
}
