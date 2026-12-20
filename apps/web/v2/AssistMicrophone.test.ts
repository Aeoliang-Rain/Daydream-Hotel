import { randomUUID } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { microphoneHandoff } from "./AssistMicrophone";
import { type Task, validate } from "./AssistProtocol";

const task: Task = {
  kind: "requestMicrophone",
  caller: "QA",
  grant: randomUUID(),
  id: randomUUID(),
  account: randomUUID(),
  dream: randomUUID(),
  digest: "a".repeat(64),
  epoch: 9,
  expires: Math.floor(Date.now() / 1000) + 60,
  input: { purpose: "本人语音记录", automatic: false },
};

describe("foreground microphone handoff", () => {
  afterEach(() => vi.unstubAllGlobals());
  it("accepts only the host supplied purpose and flag", () => {
    validate(task, task.account);
    for (const input of [
      {},
      { ...task.input, automatic: "yes" },
      ...["background", "replay"].map((field) => ({ ...task.input, [field]: true })),
    ]) {
      expect(() => validate({ ...task, input }, task.account)).toThrow();
    }
  });
  it.each([false, true])(
    "never starts media, even with the device choice %s",
    async (automatic) => {
      const capture = vi.fn();
      const confirm = vi.fn(async () => false);
      const guard = vi.fn(async () => {});
      const query = vi.fn(async () => ({ state: "granted" }));
      vi.stubGlobal("MediaRecorder", class {});
      vi.stubGlobal("navigator", {
        permissions: { query },
        mediaDevices: { getUserMedia: capture },
      });
      const run = () =>
        microphoneHandoff({ ...task, input: { ...task.input, automatic } }, guard, confirm);
      expect(await run()).toEqual({ state: automatic ? "USER_GESTURE_REQUIRED" : "DECLINED" });
      expect(confirm).toHaveBeenCalledTimes(automatic ? 0 : 1);
      query.mockResolvedValue({ state: "denied" });
      expect(await run()).toEqual({ state: "SYSTEM_DENIED" });
      query.mockRejectedValue(Error("no API"));
      expect(await run()).toEqual({ state: "UNAVAILABLE" });
      expect(confirm).toHaveBeenCalledTimes(automatic ? 0 : 1);
      expect(capture).not.toHaveBeenCalled();
    },
  );
});
