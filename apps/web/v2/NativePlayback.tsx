import { Button, Checkbox } from "@fluentui/react-components";
import { useRef, useState } from "react";
import { post, sendPlayback, windowsClient } from "./connection";
import { useVisiblePoll } from "./useVisiblePoll";

// Decode in the trusted shell. The program never receives a File, URL, PCM
// buffer, transport grant or device handle.
async function decode(file: File) {
  if (file.size > 24 * 1024 * 1024) throw Error("TOO_LARGE");
  const ctx = new OfflineAudioContext(2, 1, 48000);
  const buffer = await ctx.decodeAudioData(await file.arrayBuffer());
  if (!buffer.length || buffer.length > 48000 * 300 || buffer.numberOfChannels > 2)
    throw Error("TOO_LARGE");
  const out = new ArrayBuffer(buffer.length * 4);
  const pcm = new DataView(out);
  for (let c = 0; c < 2; c++) {
    const src = buffer.getChannelData(Math.min(c, buffer.numberOfChannels - 1));
    for (let i = 0; i < src.length; i++)
      pcm.setInt16(4 * i + 2 * c, Math.round(Math.max(-1, Math.min(1, src[i] ?? 0)) * 32767), true);
  }
  return out;
}
type State = { available: boolean; playing: boolean };
export function useNativePlayback(app: string, enabled: boolean) {
  const [view, update] = useState<State>();
  const [once, setOnce] = useState(false);
  const [notice, report] = useState("");
  const selection = useRef<{ file?: File; once: boolean; playing: boolean }>({
    once: false,
    playing: false,
  });
  const prepare = useRef(async () => {
    const s = selection.current;
    if (!s.once || !s.file) return;
    const file = s.file;
    s.once = false;
    setOnce(false);
    try {
      const pcm = await decode(file);
      if (s.file !== file) throw Error("REPLACED");
      return pcm;
    } catch {
      report("无法交给本机播放。请使用 24 MB 以内、不超过 5 分钟的单声道或立体声音频。");
      throw Error("AUDIO_DECODE");
    }
  });
  useVisiblePoll(
    async (signal) => {
      try {
        const v: State = await post("playback", { op: "status", dream: app }, signal);
        if (signal.aborted) return false;
        update(v);
        selection.current.playing = v.playing;
        if (!v.available) {
          selection.current.once = false;
          setOnce(false);
        }
      } catch {
        if (!signal.aborted) {
          update(undefined);
          selection.current.playing = false;
          selection.current.once = false;
          setOnce(false);
        }
      }
    },
    { enabled: enabled && windowsClient, intervalMs: 1800, immediate: true, resetKey: app },
  );
  const transfer = useRef(async (dream: string, grant: string, pcm: ArrayBuffer) => {
    try {
      await sendPlayback(dream, grant, pcm);
      selection.current.playing = true;
      update({ available: true, playing: true });
      report("");
    } catch {
      report("酒店未能继续播放。请确认设备可用且仍有播放权限。");
      throw Error("AUDIO_DEVICE");
    }
  });
  return {
    selection,
    active: !!view?.playing,
    selectTrack(file: File) {
      selection.current.file = file;
      selection.current.once = false;
      setOnce(false);
      report("");
    },
    prepare,
    transfer,
    controls: view && (
      <>
        {view.playing && (
          <div className="row">
            <span>本机正在播放 · 本曲结束后停止</span>
            <Button
              onClick={() =>
                void post("playback", { op: "stop", dream: app })
                  .then((next) => {
                    selection.current.playing = next.playing;
                    update(next);
                  })
                  .catch(() => report("停止失败，请重试。"))
              }
            >
              停止本机播放
            </Button>
          </div>
        )}
        {view.available && selection.current.file && (
          <Checkbox
            label="下次播放这首音频时，允许关窗后继续播放一次"
            checked={once}
            onChange={(_, d) => {
              selection.current.once = d.checked === true;
              setOnce(d.checked === true);
              report("");
            }}
          />
        )}
        {notice && <output>{notice}</output>}
      </>
    ),
  };
}
