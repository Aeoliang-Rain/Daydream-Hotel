import { act, cleanup, fireEvent, render as mount, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { Program } from "../../../platform/sdk/src/index";
import { StudioFrame } from "./StudioFrame";

const draw = vi.hoisted(() => vi.fn());
vi.mock("./connection", () => ({ hostPlatform: "web", hotelReachable: () => true }));
vi.mock("./StudioSession", () => ({
  explain: () => "",
  isolated: () => ({ session: "isolated" }),
  StudioSession: class {
    render = draw;
    close() {}
  },
}));
vi.mock("./ProgramSurface", () => ({ ProgramSurface: () => null }));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});
it("measures the host scrollport independently from expanded help and simulated rotation", async () => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      disconnect() {}
    },
  );
  vi.stubGlobal("matchMedia", () => ({
    matches: false,
    addEventListener: () => {},
    removeEventListener: () => {},
  }));
  let pageHeight = 2926;
  let host = new DOMRect(0, 0, 1148, 768);
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(function (
    this: HTMLElement,
  ) {
    if (this.matches("main.content")) return host;
    if (this.matches(".creator")) return new DOMRect(0, 0, 1024, pageHeight);
    return new DOMRect(0, 0, 100, 30);
  });
  const program = {
    defaultFrontend: "main",
    layers: { main: { role: "frontend", version: "1" } },
    requirements: {
      platforms: ["windows", "web"],
      devices: ["desktop"],
      inputAny: ["pointer"],
      orientation: ["landscape", "portrait"],
      minHeight: 240,
      minWidth: 240,
      memoryMiB: 8,
      windows: ["split"],
    },
  } as unknown as Program;
  await act(async () => {
    mount(
      <main className="content">
        <div className="creator">
          <StudioFrame program={program} />
        </div>
      </main>,
    );
  });
  fireEvent.click(screen.getByRole("button", { name: "环境详情" }));
  const data = (title: string) =>
    JSON.parse(screen.getByText(title).nextElementSibling?.textContent ?? "{}");
  expect(data("真实宿主")).toMatchObject({ width: 1148, height: 768, orientation: "landscape" });
  const count = draw.mock.calls.length;
  pageHeight = 3000;
  fireEvent(window, new Event("resize"));
  expect(draw).toHaveBeenCalledTimes(count);
  expect(data("真实宿主")).toMatchObject({ height: 768, orientation: "landscape" });
  expect(data("生效环境")).toMatchObject({ width: 840, height: 540 });
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "交换宽高" }));
  });
  expect(data("生效环境")).toMatchObject({ width: 540, height: 840, orientation: "portrait" });
  expect(data("真实宿主").orientation).toBe("landscape");
  host = new DOMRect(0, 0, 720, 940);
  await act(async () => {
    fireEvent(window, new Event("resize"));
  });
  expect(data("真实宿主")).toMatchObject({ width: 720, height: 940, orientation: "portrait" });
  expect(data("生效环境")).toMatchObject({ width: 540, height: 840 });
});
