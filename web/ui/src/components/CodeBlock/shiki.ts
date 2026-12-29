import type { HighlighterCore, ThemedToken } from "shiki/core";

const LANGS: Record<string, () => Promise<unknown>> = {
  go: () => import("shiki/langs/go.mjs"),
  python: () => import("shiki/langs/python.mjs"),
  javascript: () => import("shiki/langs/javascript.mjs"),
  typescript: () => import("shiki/langs/typescript.mjs"),
  json: () => import("shiki/langs/json.mjs"),
  yaml: () => import("shiki/langs/yaml.mjs"),
  shell: () => import("shiki/langs/shellscript.mjs"),
  bash: () => import("shiki/langs/shellscript.mjs"),
  html: () => import("shiki/langs/html.mjs"),
  css: () => import("shiki/langs/css.mjs"),
  sql: () => import("shiki/langs/sql.mjs"),
  rust: () => import("shiki/langs/rust.mjs"),
  java: () => import("shiki/langs/java.mjs"),
  markdown: () => import("shiki/langs/markdown.mjs"),
  dockerfile: () => import("shiki/langs/dockerfile.mjs"),
  csharp: () => import("shiki/langs/csharp.mjs"),
  php: () => import("shiki/langs/php.mjs"),
  ruby: () => import("shiki/langs/ruby.mjs"),
  kotlin: () => import("shiki/langs/kotlin.mjs"),
};

const ALIAS: Record<string, string> = {
  js: "javascript",
  ts: "typescript",
  py: "python",
  sh: "shell",
  yml: "yaml",
  md: "markdown",
  "c#": "csharp",
  cs: "csharp",
};

let core: Promise<HighlighterCore> | null = null;
const loaded = new Set<string>();

function langOf(language?: string): string | undefined {
  if (!language) return undefined;
  const key = language.toLowerCase();
  const id = ALIAS[key] ?? key;
  return LANGS[id] ? id : undefined;
}

async function highlighter(): Promise<HighlighterCore> {
  if (!core) {
    core = (async () => {
      const { createHighlighterCore } = await import("shiki/core");
      const { createJavaScriptRegexEngine } = await import("shiki/engine/javascript");
      const [dark, light] = await Promise.all([import("shiki/themes/github-dark.mjs"), import("shiki/themes/github-light.mjs")]);
      return createHighlighterCore({
        themes: [dark.default, light.default],
        langs: [],
        engine: createJavaScriptRegexEngine(),
      });
    })();
  }
  return core;
}

/** Highlight `code` with Shiki. Unknown languages and load failures return null so the caller can keep the tokenizer. */
export async function highlightWithShiki(code: string, language?: string): Promise<ThemedToken[][] | null> {
  const id = langOf(language);
  if (!id) return null;
  try {
    const h = await highlighter();
    if (!loaded.has(id)) {
      const mod = (await LANGS[id]!()) as { default: unknown };
      await h.loadLanguage(mod.default as never);
      loaded.add(id);
    }
    const theme = typeof document !== "undefined" && document.documentElement.dataset.theme === "light" ? "github-light" : "github-dark";
    // The dark theme's grey for comments is too faint on our panels (below 4.5:1).
    const colorReplacements = theme === "github-dark" ? { "#6a737d": "#8b949e" } : undefined;
    return h.codeToTokens(code.replace(/\n$/, ""), { lang: id, theme, colorReplacements }).tokens;
  } catch {
    return null;
  }
}
