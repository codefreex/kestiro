import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")) as {
  dependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
};
const externalPkgs = [...Object.keys(pkg.dependencies ?? {}), ...Object.keys(pkg.peerDependencies ?? {})];
const isExternal = (id: string) => {
  // Shiki is loaded on demand from this package; apps do not depend on it themselves.
  if (id === "shiki" || id.startsWith("shiki/") || id.startsWith("@shikijs/")) return false;
  return externalPkgs.some((p) => id === p || id.startsWith(`${p}/`));
};

// Library build: ESM + separate entries for components, tokens and brand. CSS ships as source
// (dist/styles.css) for the app's Tailwind to compile; see scripts/copy-css.mjs.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
    emptyOutDir: false,
    sourcemap: true,
    minify: false,
    lib: {
      entry: {
        index: fileURLToPath(new URL("./src/index.ts", import.meta.url)),
        tokens: fileURLToPath(new URL("./src/tokens/index.ts", import.meta.url)),
        brand: fileURLToPath(new URL("./src/brand/index.ts", import.meta.url)),
      },
      formats: ["es"],
      fileName: (_format, name) => `${name}.js`,
    },
    rollupOptions: {
      external: isExternal,
      output: { chunkFileNames: "chunks/[name]-[hash].js" },
    },
  },
});
