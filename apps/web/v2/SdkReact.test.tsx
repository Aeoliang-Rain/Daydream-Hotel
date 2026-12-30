// @vitest-environment jsdom
import { act, renderHook } from "@testing-library/react";
import * as React from "react";
import { expect, it, vi } from "vitest";
import { bindHost } from "../../../platform/sdk/src/host";
import { type Environment, type Update, dream } from "../../../platform/sdk/src/index";
import { createDreamHooks } from "../../../platform/sdk/src/react";

const actual: Environment = {
  device: "desktop",
  platform: "windows",
  layout: "desktop",
  width: 1280,
  height: 720,
  orientation: "landscape",
  mode: "split",
  input: ["pointer"],
  density: "compact",
  visible: true,
  stage: "debug",
  safeArea: { top: 0, bottom: 0, left: 0, right: 0 },
  capsule: null,
};

it("caches cloned snapshots, keeps simulation separate, and releases each listener", () => {
  const initial = { actualEnvironment: actual, effectiveEnvironment: actual };
  const request = vi.fn(async (): Promise<never> => {
    throw Error("unexpected request");
  });
  const host = bindHost(
    { dream: "journey", digest: "pack", version: "1.0.0", sdk: 5 },
    initial,
    request,
    request,
    request,
    vi.fn(),
  );
  const sdk = dream(host.bridge);
  const release = vi.fn();
  const subscribe = sdk.subscribeEnv;
  sdk.subscribeEnv = (fn) => {
    const dispose = subscribe(fn);
    return () => {
      dispose();
      release();
    };
  };
  const hooks = createDreamHooks(React, sdk);
  const available = vi.fn();
  const required = vi.fn();
  const hook = renderHook(
    ({ update }) => {
      hooks.useUpdateAvailable(update);
      hooks.useUpdateRequired(required);
      return { env: hooks.useEnv(), visible: hooks.useVisibility() };
    },
    { initialProps: { update: available }, wrapper: React.StrictMode },
  );
  try {
    const first = hook.result.current.env;
    act(() => host.resize(structuredClone(initial)));
    expect(hook.result.current.env).toBe(first);
    act(() =>
      host.resize({
        actualEnvironment: actual,
        effectiveEnvironment: {
          ...actual,
          layout: "phone",
          stage: "simulation",
          width: 382,
          visible: false,
        },
      }),
    );
    expect(hook.result.current.visible).toBe(false);
    expect(hook.result.current.env.actualEnvironment.layout).toBe("desktop");
    expect(hook.result.current.env.effectiveEnvironment.layout).toBe("phone");
    const next = vi.fn();
    hook.rerender({ update: next });
    const update: Update = { state: "UPDATE_AVAILABLE", epoch: 1, target: "next", deadline: null };
    act(() => {
      host.notify(update);
      host.notify(update);
    });
    expect(available).not.toHaveBeenCalled();
    expect(next).toHaveBeenCalledTimes(1);
    act(() => host.notify({ ...update, state: "UPDATE_REQUIRED" }));
    expect(required).toHaveBeenCalledTimes(1);
    hook.unmount();
    expect(release).toHaveBeenCalled();
    expect(request).not.toHaveBeenCalled();
  } finally {
    host.close();
  }
});
