import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// Dev-only showcase: `pnpm --filter @kestiro/ui dev`.
export default defineConfig({
  root: "showcase",
  publicDir: "public",
  plugins: [react(), tailwindcss()],
  server: { port: 5310, strictPort: false },
  preview: { port: 5311 },
  build: { outDir: "../.showcase-dist", emptyOutDir: true },
});
