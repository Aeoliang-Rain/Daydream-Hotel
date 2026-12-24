import { createRoot } from "react-dom/client";
import { read, start } from "./hotelStartup";
import { Hotel, syncThemeColor } from "./main";

const initialTone = read("ddh.tone");
syncThemeColor(
  initialTone === "night" ||
    (initialTone !== "day" &&
      typeof matchMedia === "function" &&
      matchMedia("(prefers-color-scheme: dark)").matches),
);

// Only mount the client once. Keep this entry outside the React refresh boundary.
void start().then((prepared) => {
  createRoot(document.getElementById("root")!).render(<Hotel prepared={prepared} />);
});
