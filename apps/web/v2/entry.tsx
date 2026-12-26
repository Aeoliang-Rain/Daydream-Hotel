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
void start()
  .then((prepared) => {
    const root = document.getElementById("root");
    if (root) createRoot(root).render(<Hotel prepared={prepared} />);
  })
  .catch(() => {
    const root = document.getElementById("root");
    if (root) root.textContent = "客户端启动失败，请刷新页面或重新打开应用后重试。";
  });
