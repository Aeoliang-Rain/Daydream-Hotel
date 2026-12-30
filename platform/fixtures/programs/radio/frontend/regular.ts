import type { State } from "../shared/controls.ts";
export { connect, interact, receive } from "../shared/controls.ts";
export function view(state: State, environment?: { playback?: State }) {
  const { playing, plays } = environment?.playback ?? state;
  return {
    title: "云海随身听",
    text: (playing ? "正在播放" : "已暂停") + " · 共播放 " + plays + " 次",
    actions: [playing ? { id: "pause", label: "暂停" } : { id: "play", label: "播放" }],
  };
}
