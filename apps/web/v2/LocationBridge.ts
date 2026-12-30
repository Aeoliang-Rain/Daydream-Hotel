import {
  type LocationFix,
  type LocationMode,
  type LocationPrecision,
  locationVisibility,
} from "../../../platform/sdk/src/location";
import type { Invocation, Program } from "../../../platform/sdk/src/program";

import { type DeviceAuth, deviceGrant, revokedDevice } from "./DeviceGrant";

export type LocationRequest = {
  mode: LocationMode;
  precision: LocationPrecision;
  purpose: string;
  intervalMs: number;
  distanceMeters: number;
};
type Policy = {
  automaticDevice?: boolean;
  allowed: boolean;
  revision: string;
  locationIntervalMs: number;
};
type Sample = Pick<GeolocationCoordinates, "latitude" | "longitude" | "accuracy">;
type Event =
  | { name: "location.position"; value: { watch: string; fix: LocationFix } }
  | { name: "location.stopped"; value: { watch: string; reason: string } };
export type LocationDriver = {
  device: () => Pick<Geolocation, "watchPosition" | "clearWatch"> | undefined;
  policy: (
    probe: { source: string; mode: LocationMode; precision: LocationPrecision },
    signal: AbortSignal,
    auth: DeviceAuth,
  ) => Promise<Policy | undefined>;
  release?: (
    probe: { source: string; mode: LocationMode; precision: LocationPrecision },
    auth: DeviceAuth,
  ) => Promise<void>;

  prompt: (task: LocationRequest, signal: AbortSignal) => Promise<void>;
  foreground: () => boolean;
  available: () => boolean;
  indicator: (task: LocationRequest, stop: () => void) => () => void;
  event: (event: Event) => Promise<void>;
};

export function position(coords: Sample, precision: LocationPrecision): LocationFix {
  const { latitude, longitude, accuracy } = coords;
  if (
    ![latitude, longitude, accuracy].every(Number.isFinite) ||
    Math.abs(latitude) > 90 ||
    Math.abs(longitude) > 180 ||
    accuracy < 0
  )
    throw Error("LOCATION_UNAVAILABLE");
  if (precision === "precise") return { latitude, longitude, accuracy, precision };
  // A deterministic ~5.5 km latitude cell. Widen the longitude cells at
  // high latitudes. Do not reveal better accuracy or any other raw field.
  const lat = (Math.min(Math.floor((latitude + 90) * 20), 3599) + 0.5) / 20 - 90;
  const columns = Math.max(1, Math.floor(7200 * Math.cos((lat * Math.PI) / 180)));
  const lng =
    ((Math.min(Math.floor(((longitude + 180) * columns) / 360), columns - 1) + 0.5) * 360) /
      columns -
    180;
  return {
    latitude: lat,
    longitude: lng,
    accuracy: Math.max(10000, Math.ceil(accuracy / 10000) * 10000 + 10000),
    precision,
  };
}
function meters(a: LocationFix, b: LocationFix) {
  const r = Math.PI / 180;
  const arc =
    Math.sin(((a.latitude - b.latitude) * r) / 2) ** 2 +
    Math.cos(a.latitude * r) *
      Math.cos(b.latitude * r) *
      Math.sin(((a.longitude - b.longitude) * r) / 2) ** 2;
  return 12742000 * Math.asin(Math.sqrt(Math.min(1, arc)));
}

const maximumInterval = 600000;
const maximumDistance = 100000;
type Running = { cancel: (reason: string) => void; tick: () => void };
// A monotonic delivery clock only, never a cached position. The host passes
// a single clock per dream, surviving a frontend reload in the same window.
export function locationBridge(
  program: Program,
  source: string,
  driver: LocationDriver,
  clock = { last: Number.NEGATIVE_INFINITY },
) {
  const declared = program.location?.find((row) => row.layer === source);
  let disposed = false;
  let running: Running | undefined;
  function stop(reason = "LOCATION_STOPPED") {
    running?.cancel(reason);
  }
  async function invoke(call: Invocation, gesture: boolean, dreamCall?: string) {
    if (call.name === "location.stop") {
      stop();
      return { stopped: true };
    }
    if (disposed || !driver.available()) throw Error("LOCATION_STOPPED");
    const mode = call.input.mode as LocationMode;
    const precision = call.input.precision as LocationPrecision;
    const once = call.name === "location.once";
    const status = call.name === "location.status";
    if (
      call.version !== 1 ||
      (!once && !status && call.name !== "location.watch") ||
      (!status && once !== (mode === "once")) ||
      !declared?.modes.includes(mode) ||
      !declared.precision.includes(precision)
    )
      throw Error("UNDECLARED_OPERATION");
    if (!gesture || !driver.foreground()) throw Error("FOREGROUND_REQUIRED");
    if (!status && running) throw Error("LOCATION_ALREADY_ACTIVE");
    const distance = call.input.distanceMeters ?? 0;
    const requested = call.input.intervalMs ?? 5000;
    if (
      typeof distance !== "number" ||
      !Number.isSafeInteger(distance) ||
      distance < 0 ||
      distance > maximumDistance ||
      typeof requested !== "number" ||
      !Number.isSafeInteger(requested) ||
      requested < 1 ||
      requested > maximumInterval
    )
      throw Error("INVALID_LOCATION");
    const grant = deviceGrant(dreamCall);
    const controller = new AbortController();
    const signal = controller.signal;
    let revision: string | undefined;
    let auto = false;
    let preapproved = false;
    let started = false;
    const allowed = () =>
      !disposed &&
      !signal.aborted &&
      driver.available() &&
      ((started && mode === "background") || driver.foreground());
    const guard = () => {
      if (!allowed()) throw Error("FOREGROUND_REQUIRED");
    };
    async function check() {
      guard();
      const policy = await driver.policy({ source, mode, precision }, signal, grant.next(status));
      guard();
      if (
        !policy?.allowed ||
        !/^\d+$/.test(policy.revision) ||
        !Number.isSafeInteger(policy.locationIntervalMs) ||
        policy.locationIntervalMs < 1000 ||
        policy.locationIntervalMs > maximumInterval
      )
        throw Error("LOCATION_DENIED");
      if (revision !== undefined && policy.revision !== revision)
        throw Error("LOCATION_POLICY_CHANGED");
      preapproved = precision === "coarse" && policy.automaticDevice === true;
      if (auto && !preapproved) throw Error("LOCATION_DENIED");
      guard();
      revision = policy.revision;
      return policy.locationIntervalMs;
    }
    const floor = await check();
    const device = driver.device();
    if (status)
      return {
        available: !!device,
        minimumIntervalMs: floor,
        maximumIntervalMs: maximumInterval,
        maximumDistanceMeters: maximumDistance,
        ...locationVisibility,
        systemBackground: false,
      };
    if (!device) throw Error("DEVICE_UNSUPPORTED");
    if (running) throw Error("LOCATION_ALREADY_ACTIVE");
    if (performance.now() - clock.last < floor) throw Error("LOCATION_RATE_LIMIT");
    const task: LocationRequest = {
      mode,
      precision,
      purpose: declared.purpose,
      intervalMs: once ? floor : Math.max(floor, requested),
      distanceMeters: once ? 0 : distance,
    };
    const watch = crypto.randomUUID();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let hide: (() => void) | undefined;
    let sensor: number | undefined;
    let previous: LocationFix | undefined;
    let busy = false;
    let checkedAt = performance.now();
    let done: ((fix: LocationFix) => void) | undefined;
    let fail: ((reason: Error) => void) | undefined;
    function cancel(reason: string) {
      if (signal.aborted) return;
      controller.abort();
      const end = grant.finish();
      if (end) void driver.release?.({ source, mode, precision }, end).catch(() => {});
      clearInterval(lease);
      clearTimeout(timer);
      if (sensor !== undefined) {
        try {
          device?.clearWatch(sensor);
        } catch {
          /* Stale callbacks are also gated by signal.aborted. */
        }
      }
      hide?.();
      previous = undefined;
      running = undefined;
      if (once) fail?.(Error(reason));
      else if (started && !disposed)
        void driver.event({ name: "location.stopped", value: { watch, reason } }).catch(() => {});
    }
    function tick() {
      if (!allowed()) {
        cancel("FOREGROUND_REQUIRED");
        return;
      }
      if (!started) {
        if (performance.now() - checkedAt > 90000) cancel("LOCATION_TIMEOUT");
        return;
      }
      const age = performance.now() - checkedAt;
      if (age >= 12000) {
        cancel("LOCATION_LEASE_EXPIRED");
        return;
      }
      if (age < 5000 || busy) return;
      busy = true;
      void check()
        .then(
          () => {
            checkedAt = performance.now();
          },
          () => cancel("LOCATION_DENIED"),
        )
        .finally(() => {
          busy = false;
        });
    }
    running = { cancel, tick };
    const lease = setInterval(tick, 400);
    if (typeof window !== "undefined") {
      window.addEventListener("hotel-stop-location", () => cancel("FOREGROUND_REQUIRED"), {
        signal,
      });
      window.addEventListener(
        "hotel-device-revoked",
        (event) => {
          const permission = once ? "singleLocation" : "continuousLocation";
          if (auto && revokedDevice(event, permission)) cancel("LOCATION_DENIED");
        },
        { signal },
      );
      document.addEventListener("visibilitychange", tick, { signal });
    }
    async function sample(coords: Sample) {
      if (!allowed()) {
        cancel("FOREGROUND_REQUIRED");
        return;
      }
      if (!started || busy || performance.now() - clock.last < task.intervalMs) return;
      busy = true;
      try {
        const fix = position(coords, precision);
        // Movement is measured on the information the guest can see.
        if (previous && meters(previous, fix) < task.distanceMeters) return;
        await check();
        guard();
        clock.last = checkedAt = performance.now();
        if (once) {
          done?.(fix);
          cancel("LOCATION_COMPLETED");
          return;
        }
        previous = fix;
        await driver.event({ name: "location.position", value: { watch, fix } });
      } catch {
        cancel("LOCATION_DENIED");
      } finally {
        busy = false;
      }
    }
    try {
      auto = mode !== "background" && preapproved;
      guard();
      if (!auto) await driver.prompt(task, signal);
      await check();
      guard();
      checkedAt = performance.now();
      started = true;
      hide = driver.indicator(task, () => cancel("LOCATION_STOPPED"));
      sensor = device.watchPosition(
        (value) => {
          void sample(value.coords);
        },
        (error) =>
          cancel(
            error.code === 1
              ? "LOCATION_DENIED"
              : error.code === 3
                ? "LOCATION_TIMEOUT"
                : "LOCATION_UNAVAILABLE",
          ),
        { enableHighAccuracy: precision === "precise", maximumAge: 0, timeout: 30000 },
      );
      if (signal.aborted) {
        device.clearWatch(sensor);
        throw Error("LOCATION_STOPPED");
      }
      if (once)
        return await new Promise<LocationFix>((resolve, reject) => {
          done = resolve;
          fail = reject;
          timer = setTimeout(() => cancel("LOCATION_TIMEOUT"), 35000);
        });
      return {
        watch,
        mode,
        precision,
        intervalMs: task.intervalMs,
        distanceMeters: task.distanceMeters,
        ...locationVisibility,
      };
    } catch (error) {
      cancel("LOCATION_STOPPED");
      throw error;
    }
  }
  return {
    invoke,
    stop,
    tick: () => running?.tick(),
    dispose() {
      disposed = true;
      stop();
    },
  };
}
