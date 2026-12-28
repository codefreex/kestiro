// Copies the brand files, UI sounds and 3D models the console uses into public/, so Vite
// serves them in dev and copies them into dist/ (which the Go binary embeds).
// Sources: @kestiro/ui (favicons, app icons), and the sounds and 3d folders of the shared assets:
// /assets in the monorepo, shared/assets in the public repository.
// No illustrations: static pictures left the product UI (ADR 0003 R4); the sources stay in
// /assets/illustrations, marked "product_ui": false in its manifest.
// Runs before `dev` and `build`. The copies are generated: edit the sources, not public/.
import { copyFileSync, existsSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const app = resolve(here, "..");
const assets = findAssets();
const pub = join(app, "public");
const require = createRequire(import.meta.url);
const ui = dirname(require.resolve("@kestiro/ui/package.json"));

/** Sounds (docs/prd/24 section 6). Played only when the person turns sound on. */
export const SOUNDS = [
  "approval-needed",
  "approved",
  "blocked",
  "brand-sting",
  "critical-alert",
  "dome-ambient-loop",
  "kill-switch-engaged",
  "kill-switch-hold",
  "mission-complete",
  "scan-start",
];

/**
 * 3D models for the Protection map on the Coverage page (docs/prd/24 section 2), as the
 * meshopt-compressed web copies in /assets/3d/web (see its README). Loaded only by its lazy chunk.
 * Falcon-Mobile everywhere (24 section 2.1).
 */
export const MODELS = ["Kestiro-Infrastructure.meshopt.glb", "Kestiro-Falcon-Mobile.meshopt.glb"];

const APP_ICONS = ["icon-192.png", "icon-512.png", "maskable-192.png", "maskable-512.png"];

/** The shared assets folder: it lies beside the module in the monorepo, and in shared/ in a public clone. */
function findAssets() {
  const places = [resolve(app, "../../../assets"), resolve(app, "../../shared/assets")];
  const found = places.find((dir) => existsSync(join(dir, "sounds")) && existsSync(join(dir, "3d", "web")));
  if (!found) throw new Error(`sync-assets: the sounds and 3D models are in none of: ${places.join(", ")}`);
  return found;
}

function copy(from, to) {
  if (!existsSync(from)) throw new Error(`sync-assets: missing ${from}`);
  mkdirSync(dirname(to), { recursive: true });
  copyFileSync(from, to);
}

let n = 0;
const favDir = join(ui, "assets", "favicon");
for (const f of readdirSync(favDir)) {
  if (f === "head-snippet.html" || f === "site.webmanifest") continue;
  copy(join(favDir, f), join(pub, f));
  n++;
}
for (const f of APP_ICONS) {
  copy(join(ui, "assets", "app-icons", f), join(pub, "icons", f));
  n++;
}
// Remove copies left in public/ by earlier builds, so they never reach dist/.
rmSync(join(pub, "illustrations"), { recursive: true, force: true });
for (const name of SOUNDS) {
  copy(join(assets, "sounds", `${name}.mp3`), join(pub, "sounds", `${name}.mp3`));
  n++;
}
// Only the models in MODELS: remove earlier uncompressed copies so they never reach dist/.
rmSync(join(pub, "models"), { recursive: true, force: true });
for (const f of MODELS) {
  copy(join(assets, "3d", "web", f), join(pub, "models", f));
  n++;
}
console.log(`sync-assets: ${n} files copied into public/`);
