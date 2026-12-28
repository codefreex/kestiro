import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const theme = readFileSync(join(__dirname, "../src/styles.css"), "utf8");
const names = (kind: "color" | "text") => [...theme.matchAll(new RegExp(`--${kind}-([a-z0-9-]+):`, "g"))].map((m) => m[1]!);
const COLORS = new Set([...names("color"), "transparent", "current", "inherit"]);
const TEXT_SIZES = new Set(names("text"));

const CLASS = /(?<![\w-])(bg|text|border|divide|ring-offset|ring|outline)-([a-z][a-z0-9-]*)(?=[\s"'`/])/g;
/** Classes that start like a colour and set something else. */
const NOT_A_COLOR = /^(text-(xs|sm|base|lg|xl|left|right|center|start|end|wrap|nowrap|balance|pretty|ellipsis|clip)|border-([xytrbl](-\d+)?|collapse|separate|dashed|dotted|solid|none)|divide-[xy]|outline-(none|hidden|offset-\d+)|ring-offset-\d+|bg-(cover|contain|center|no-repeat|fixed))$/;

/**
 * The colour and text-size classes in a source folder that the theme does not define, as "file: class".
 * Tailwind makes no style for them: a bar has no colour and nobody is told.
 */
export function unknownThemeClasses(dir: string): string[] {
  const found = new Set<string>();
  const files = readdirSync(dir, { recursive: true, encoding: "utf8" }).filter((f) => /\.tsx?$/.test(f) && !/\.test\./.test(f));
  for (const file of files) {
    for (const [cls, kind, rest] of readFileSync(join(dir, file), "utf8").matchAll(CLASS)) {
      const name = rest!.replace(/^[xytrbl]-/, "");
      const known = COLORS.has(name) || (kind === "text" && TEXT_SIZES.has(name)) || NOT_A_COLOR.test(cls);
      if (!known) found.add(`${file.replace(/\\/g, "/")}: ${cls}`);
    }
  }
  return [...found].sort();
}
