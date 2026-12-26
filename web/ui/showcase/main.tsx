import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./showcase.css";
import { ThemeProvider } from "../src/index";
import { Showcase } from "./Showcase";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ThemeProvider>
      <Showcase />
    </ThemeProvider>
  </StrictMode>,
);
