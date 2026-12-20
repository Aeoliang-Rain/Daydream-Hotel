import { createRoot } from "react-dom/client";
import { start } from "./hotelStartup";
import { Hotel } from "./main";

// Only mount the client once. Keep this entry outside the React refresh boundary.
void start().then((prepared) => {
  createRoot(document.getElementById("root")!).render(<Hotel prepared={prepared} />);
});
