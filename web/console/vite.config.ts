import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import type { ClientRequest, ServerResponse } from "node:http";

/** Where `kestiro ui` listens in development. Override with KESTIRO_API=http://127.0.0.1:7421. */
const API_TARGET = process.env.KESTIRO_API ?? "http://127.0.0.1:7420";
const API_ORIGIN = new URL(API_TARGET).origin;

/**
 * The local API only answers requests addressed to its own Host and Origin
 * (127.0.0.1:<port>). In `pnpm dev` the browser talks to Vite, so the proxy
 * sends the API's own Host (changeOrigin) and rewrites a browser Origin to the
 * API's. This applies to every proxied request, the event stream included.
 */
export function rewriteOrigin(proxyReq: Pick<ClientRequest, "getHeader" | "setHeader">): void {
  if (proxyReq.getHeader("origin") !== undefined) proxyReq.setHeader("origin", API_ORIGIN);
}

export default defineConfig({
  // Relative asset URLs so the Go binary can embed dist/ and serve it from any path.
  base: "./",
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // Maps would add ~4 MB to the Go binary; build with KESTIRO_SOURCEMAP=1 to get them.
    sourcemap: process.env.KESTIRO_SOURCEMAP === "1",
    // The Go binary embeds this folder; keep the 3D chunk and everything else split.
    chunkSizeWarningLimit: 900,
  },
  server: {
    port: 5320,
    strictPort: false,
    proxy: {
      "/api": {
        target: API_TARGET,
        changeOrigin: true,
        ws: false,
        configure(proxy) {
          proxy.on("proxyReq", (proxyReq) => rewriteOrigin(proxyReq));
          // When Kestiro is not running, answer like the console expects (503 + marker header)
          // instead of Vite's generic 500, so the "Kestiro is not running" screen shows.
          proxy.on("error", (_err, _req, res) => {
            const r = res as ServerResponse;
            if (r.headersSent || typeof r.writeHead !== "function") return;
            r.writeHead(503, { "content-type": "text/plain", "x-kestiro-unreachable": "1" });
            r.end("Kestiro is not running");
          });
        },
      },
    },
  },
});
