import type { State } from "../shared/controls.ts";
export { connect, interact, receive } from "../shared/controls.ts";
export function view(state: State, environment?: { playback?: State }) {
  const { playing, plays } = environment?.playback ?? state;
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
