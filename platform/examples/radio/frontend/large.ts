import type { State } from "../shared/controls.ts";
export { connect, interact, receive } from "../shared/controls.ts";
export function view({ playing, plays }: State) {
  return {
    title: playing ? "正在播放" : "已暂停",
    text: "播放次数 " + plays,
    size: "large",
    actions: [
      { id: "play", label: "开始聆听" },
      { id: "pause", label: "暂停聆听" },
    ],
  };
}
