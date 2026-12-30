import { afterEach, expect, test, vi } from "vitest";
import { observeEditions, watchBusiness } from "./EditionEvents";

const context = { dream: "trip", digest: "a".repeat(64), epoch: 8 };
const notice = { state: "UPDATE_AVAILABLE", target: "b".repeat(64), deadline: 123, epoch: 8 };
const stops: (() => void)[] = [];
afterEach(() => {
  for (const stop of stops.splice(0)) stop();
});

test("uses only a bound service envelope and never a nested dream result", async () => {
  const receive = vi.fn();
  stops.push(watchBusiness(context, receive));
  const send = vi
    .fn()
    .mockResolvedValueOnce({ result: notice })
    .mockResolvedValueOnce({ ...notice, target: "invalid" })
    .mockResolvedValue(notice);
  const rpc = observeEditions(send);
  await rpc("records", context);
  await rpc("sealed", context);
  await rpc("sealed", { ...context, digest: notice.target });
  await rpc("sealed", { ...context, dream: "other" });
  await rpc("sealed", { ...context, epoch: 7 });
  await rpc("open", context);
  await rpc("local", context);
  await rpc("peer", context);
  expect(receive).not.toHaveBeenCalled();
  expect(await rpc("sealed", context)).toBe(notice);
  expect(receive).toHaveBeenCalledExactlyOnceWith(notice);
  expect(send).toHaveBeenCalledTimes(9);
});

test.each([
  "UPDATE_REQUIRED",
  "VERSION_REVOKED",
  "DREAM_TERMS_REQUIRED",
  "DATA_GENERATION_CHANGED",
])("delivers %s without masking or replaying a failed write", async (state) => {
  const receive = vi.fn();
  stops.push(
    watchBusiness(context, () => {
      throw Error("observer failed");
    }),
  );
  stops.push(watchBusiness(context, receive));
  const error = Error(state);
  const send = vi.fn().mockRejectedValue(error);
  await expect(observeEditions(send)("records", context)).rejects.toBe(error);
  expect(send).toHaveBeenCalledOnce();
  expect(receive).toHaveBeenCalledExactlyOnceWith({ state });
});

test("a replaced instance cannot receive its predecessor's delayed reply", async () => {
  const receive = vi.fn();
  const stop = watchBusiness(context, receive);
  const rpc = observeEditions(vi.fn().mockResolvedValue(notice));
  const reply = rpc("mlsFetchCommits", context);
  stop();
  stops.push(watchBusiness(context, receive));
  await reply;
  expect(receive).not.toHaveBeenCalled();
});
