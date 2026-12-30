import { renderConfirmation } from "./browser/confirmation";
import "./browser/confirmation.css";
import { createRoot } from "react-dom/client";
import { connectDisplay } from "./HotelDisplay";
import { native } from "./connection";
import { read, start } from "./hotelStartup";
import { Hotel, syncThemeColor } from "./main";

if (native) connectDisplay();
const initialTone = read("ddh.tone");
syncThemeColor(
  initialTone === "night" ||
    (initialTone !== "day" &&
      typeof matchMedia === "function" &&
      matchMedia("(prefers-color-scheme: dark)").matches),
);

// Only mount the client once. Keep this entry outside the React refresh boundary.
const localPrompt = new URLSearchParams(location.search).get("ddh-confirm");
if (localPrompt !== null) {
  const root = document.getElementById("root");
  if (root) renderConfirmation(root, localPrompt);
} else
  void start()
    .then((prepared) => {
      const root = document.getElementById("root");
      if (root) createRoot(root).render(<Hotel prepared={prepared} />);
    })
    .catch(() => {
      const root = document.getElementById("root");
      if (root) root.textContent = "客户端启动失败，请刷新页面或重新打开应用后重试。";
    });
