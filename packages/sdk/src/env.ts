import {
  type GuestAppInfo,
  type GuestEnvSnapshot,
  type GuestLaunchContext,
  getEnvSnapshot,
  getRuntimeState,
  registerBeforeUnmount,
  subscribeEnv,
  subscribeVisibility,
} from "./runtime.js";

/** Environment, launch, capability, visibility and lifecycle helpers. */
export const env = {
  /** Returns the current environment snapshot. */
  getSnapshot(): GuestEnvSnapshot {
    return getEnvSnapshot();
  },
  /** Returns immutable app metadata supplied by the host. */
  getApp(): GuestAppInfo {
    return getRuntimeState().app;
  },
  /** Returns the launch context supplied by the host. */
  getLaunch(): GuestLaunchContext {
    return getRuntimeState().launch;
  },
  /** Returns the capabilities granted to this app. */
  getCapabilities(): readonly string[] {
    return getRuntimeState().capabilities;
  },
  /** Returns true when the given capability token is granted. */
  hasCapability(capability: string): boolean {
    return getRuntimeState().capabilities.includes(capability);
  },
  /** Subscribes to environment snapshot changes. */
  onChange(callback: (snapshot: GuestEnvSnapshot) => void): () => void {
    return subscribeEnv(callback);
  },
  /** Subscribes to visibility changes. */
  onVisibilityChange(callback: (visible: boolean) => void): () => void {
    return subscribeVisibility(callback);
  },
  /** Registers a cleanup callback for the host beforeUnmount control. */
  onBeforeUnmount(callback: () => void | Promise<void>): () => void {
    return registerBeforeUnmount(callback);
  },
};
