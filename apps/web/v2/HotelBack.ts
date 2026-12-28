import { useLayoutEffect } from "react";

type Layer = "page" | "shelf" | "dream";
const handlers = new Map<Layer, () => void>();

function back(event: Event) {
  if (event.defaultPrevented) return;
  const modal = document.querySelector('dialog[open], [aria-modal="true"]');
  if (modal) {
    event.preventDefault();
    (modal.querySelector(":focus") ?? modal).dispatchEvent(
      new KeyboardEvent("keydown", {
        key: "Escape",
        code: "Escape",
        bubbles: true,
        cancelable: true,
      }),
    );
    return;
  }
  const handler = handlers.get("dream") ?? handlers.get("shelf") ?? handlers.get("page");
  if (handler) {
    event.preventDefault();
    handler();
  }
}

// Android asks the current UI to navigate one level. An unhandled back at
// the root backgrounds the activity and leaves the active document intact.
export function useHotelBack(layer: Layer, action?: () => void) {
  useLayoutEffect(() => {
    if (!action) return;
    if (!handlers.size) window.addEventListener("hotel-back", back);
    handlers.set(layer, action);
    return () => {
      if (handlers.get(layer) === action) handlers.delete(layer);
      if (!handlers.size) window.removeEventListener("hotel-back", back);
    };
  }, [layer, action]);
}
