import { useFileUpload, useMiniAppCollection, useMiniAppKV, useSocialActions } from "@daydream/sdk";
import { MiniAppScopeProvider } from "@daydream/sdk/host";
import { renderHook } from "@testing-library/react";
import { expect, it } from "vitest";
it("rejects caller-selected scope at the public boundary", async () => {
  // @ts-expect-error only the host may choose the room
  expect(() => useSocialActions("other")).toThrow("作用域");
  // @ts-expect-error extra arguments are forbidden
  expect(() => useFileUpload("other")).toThrow("作用域");
  // @ts-expect-error target override
  expect(() => useMiniAppKV("key", { defaultValue: 0, appSlug: "other" })).toThrow("作用域");
  // @ts-expect-error target override
  expect(() => useMiniAppCollection("records", { explicitSlug: "other" })).toThrow("作用域");
  const { result, unmount } = renderHook(() => useFileUpload(), {
    wrapper: ({ children }) => <MiniAppScopeProvider slug="probe">{children}</MiniAppScopeProvider>,
  });
  // @ts-expect-error uploading to another room is forbidden
  await expect(result.current.upload(new File(["a"], "a.txt"), "other")).rejects.toThrow("作用域");
  unmount();
});
