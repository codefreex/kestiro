# @kestiro/ui

Kestiro's design system for React 19: tokens for both themes (Midnight slate dark, Ink and paper light), the K-bird brand, and the components used by the local console (`web/console`) and by Kestiro's other web apps. Apache-2.0.

Visual values come from `docs/design-system/tokens.json` (in the public repository it is in `shared`); `test/tokens.sync.test.ts` fails if they drift.

## Use it in an app

```jsonc
// package.json
"dependencies": { "@kestiro/ui": "workspace:*" }
```

```css
/* src/app.css: the app must run Tailwind 4 (@tailwindcss/vite) */
@import "tailwindcss";
@import "@kestiro/ui/styles.css";
```

```tsx
import "./app.css";
import { ThemeProvider, ToastProvider, AppShell, Button } from "@kestiro/ui";
import { tokens } from "@kestiro/ui/tokens";
import { KestiroLogo, faviconLinks } from "@kestiro/ui/brand";

<ThemeProvider>          {/* system | dark | light, stored in localStorage, sets data-theme on <html> */}
  <ToastProvider>
    <App />
  </ToastProvider>
</ThemeProvider>
```

`styles.css` brings the self-hosted fonts (Instrument Sans, Schibsted Grotesk, JetBrains Mono), the CSS variables for both themes (`--k-bg`, `--k-text-2`, ... on `:root`/`[data-theme=dark]` and `[data-theme=light]`), a Tailwind `@theme` that maps utilities to them (`bg-card`, `text-text-2`, `border-border-1`, `rounded-control`, `h-control-md`, `shadow-popover`, `text-body-sm`, `font-display`...), base styles, reduced-motion rules, and an `@source` so Tailwind generates the classes the components use. The default Tailwind color palette is switched off on purpose: use the Kestiro tokens.

To avoid a flash of the wrong theme, put `themeInitScript()` in an inline `<script>` in `<head>`.

Favicons: copy `node_modules/@kestiro/ui/assets/favicon/*` into the app's `public/` and render `faviconLinks()` in `<head>` (or paste `assets/favicon/head-snippet.html`). Any brand file can be imported as a URL: `import icon from "@kestiro/ui/assets/logo/kestiro-icon.svg"`.

## Commands

```
pnpm --filter @kestiro/ui dev        # showcase at http://localhost:5310 (every component, both themes, 1440 and 390)
pnpm --filter @kestiro/ui build      # dist/: ESM + .d.ts + styles.css
pnpm --filter @kestiro/ui test       # render + axe in both themes, contrast, copy, behavior
pnpm --filter @kestiro/ui typecheck
```

## Rules the components enforce

- Severity, proof and status are never color alone: text plus a shape.
- Every text color passes 4.5:1 on bg, panel, card and popover in both themes (`test/contrast.test.ts`). Severity and success badges set their label in `text` and color the shape, because those colors on their own tints fall under 4.5:1 in places.
- Locked controls stay visible and focusable (`aria-disabled`) and say who can grant access (`PermissionGate`).
- Loading indicators appear only after 250 ms. Toast Undo lasts 10 seconds. The kill switch holds for 1 second, also under Reduce Motion: only the animation goes.
- No internal words in UI strings (`test/copy.test.tsx`): no level codes, names of parts of the program or requirement numbers.
- One shortcut registry (`useShortcut`); `ShortcutHelp` lists everything registered, the command palette shows shortcuts on every row.
