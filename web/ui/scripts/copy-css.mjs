// Ships src/styles.css as dist/styles.css. It stays Tailwind source (it holds @theme and @source),
// so the app's Tailwind compiles it together with the app's own classes. Its `@source "./"`
// then points at dist/, where the component code lives.
import { copyFileSync, existsSync } from "node:fs";
const from = new URL("../src/styles.css", import.meta.url);
const to = new URL("../dist/styles.css", import.meta.url);
copyFileSync(from, to);
if (!existsSync(to)) throw new Error("dist/styles.css was not written");
console.log("dist/styles.css written");
