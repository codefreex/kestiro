# @kestiro/console

The local Kestiro console: the web app `kestiro ui` serves from the Go binary at
`http://127.0.0.1:<port>`. It talks only to the local API at `/api/v1` (same origin, session
cookie). The API contract is `docs/api/local-api.openapi.yaml`, explained in
`docs/api/local-api.md` (in the public repository both are in `shared`). Apache-2.0.

## Commands

```
pnpm --filter @kestiro/console dev         # http://localhost:5320, proxies /api to http://127.0.0.1:7420 (KESTIRO_API=... to change)
pnpm --filter @kestiro/console build       # dist/ with relative URLs, for the Go binary to embed
pnpm --filter @kestiro/console test        # vitest: API client, SSE, shell, overview, settings, axe in both themes
pnpm --filter @kestiro/console typecheck
pnpm --filter @kestiro/console lint        # copy check: fails on internal words
```

### Browser tests (e2e)

`e2e/` holds Playwright tests that drive the real console served by `kestiro ui`, in the Chrome
installed on the machine (`channel: "chrome"`, headless; Playwright's own browsers are not needed).
`e2e/stack.mjs` sets up throwaway data and starts the console in the background: a temporary
`KESTIRO_HOME`, a small project with a made-up AWS-shaped key and a SQL query built by joining
strings, a real `kestiro scan --no-review`, a Guard policy with hooks in enforce mode, and a SQLite
database recorded with `kestiro recover capture`. The tests sign in through the one-time link and use
the CLI on the same data (`kestiro guard status`, `findings update`, `guard kill`, `scan`).

```
pnpm --filter @kestiro/console e2e              # start the console, run every test, stop and delete the data
node e2e/stack.mjs start [--build]             # or: start it (--build rebuilds the console and bin/kestiro)
pnpm exec playwright test [file] [-g name]     #     run tests against it (later runs reuse the first sign-in)
node e2e/stack.mjs stop [--keep]               #     stop it and delete the data (--keep keeps it)
```

`KESTIRO_E2E_DIR` sets where data, logs and screenshots go (default: `<os tmp>/kestiro-e2e-console`);
`KESTIRO_E2E_PORT` the port (7420). The stack builds its own test binary with `go build -tags
kestiro_e2e` into `$KESTIRO_E2E_DIR/bin`, so `go` must be on PATH (`--build` also needs `pnpm`, and
rebuilds the console and `bin/kestiro.exe` first). The tag matters: `kestiro ui` started from a script
has no terminal, and a console without one refuses approvals, resuming and policy changes, as the CLI
does. Only the tagged test build lets `KESTIRO_E2E_INTERACTIVE=1` stand in for a terminal; release
builds never contain it. `KESTIRO_BIN` uses a binary you built that way instead. Evidence screenshots (every main page, both
themes, 1440 and 390 px) go to `$KESTIRO_E2E_DIR/shots`, failure screenshots to `shots/failures`.

The pictures in the README of the repository come from the same stack, with a larger made-up shop
(`e2e/sample-shop.mjs`) and agents that really run through Guard:

```
node e2e/pictures.mjs [--build] [--keep] [name...]   # all pictures, or: terminal overview findings finding
                                                     # code-map agent-session approvals recovery social-preview
```

It writes to `docs/images` of the program. Look at every picture before you commit it.

`90-pages.spec.ts` runs last, on the data the flows left: every main page at 1440x900, 1024x768 and
390x844 in both themes, checking for sideways scrolling, console errors, failed requests, axe-core
(WCAG 2.2 AA) violations, internal words (the rules of `scripts/check-copy.mjs`) and a visible focus ring.

`dev` and `build` first run `scripts/sync-assets.mjs`, which copies favicons and app icons from
`@kestiro/ui`, the illustrations from `/assets/illustrations/web` and the sounds from
`/assets/sounds` into `public/`. Those copies are generated (see `.gitignore`); edit the sources.

With no Kestiro running, `pnpm dev` shows the "Kestiro is not running" screen. That is correct:
the console never shows invented data.

## Layout

```
index.html                 <base href="/">, favicons, theme script (themeInitScript), manifest
public/manifest.webmanifest  PWA manifest: opens on Approvals, shortcut to Stop agents
public/sw.js               service worker; serves only /approvals and /stop, never /api
scripts/sync-assets.mjs    copies brand files, illustrations and sounds into public/
scripts/check-copy.mjs     fails on words that people should not have to read
src/
  main.tsx                 entry: providers + BrowserRouter (basename from <base href>)
  app.css                  @import "tailwindcss"; @import "@kestiro/ui/styles.css";
  api/
    types.ts               every type of the contract, hand-written, one file
    client.ts              fetch wrapper, ApiError (RFC 9457), unreachable/401 detection
    connection.ts          connection store: ok | unreachable | unauthorized
    sse.ts                 /events/stream with reconnect and last_event_id
    endpoints.ts           one function per endpoint
    keys.ts                TanStack Query keys (qk.*)
    queryClient.ts         defaults (networkMode "always": the API is local)
    hooks/*.ts             hooks per resource (useFindings, useKill, ...)
    index.ts               the public surface: import from "../../api"
  app/
    App.tsx                AppProviders + AppRoutes (route tree)
    routeMeta.ts           THE list of pages: nav, palette and g-shortcuts come from it
    routes.tsx             lazy route modules (routeModules)
    Shell.tsx              AppShell, banners, palette, shortcut help, live events, PWA hook
    useCommands.tsx        command palette items
    KillSwitchControl.tsx  global kill switch (POST /guard/kill {scope:"global"})
    ConnectionGate.tsx     "Kestiro is not running" and "Open the link from kestiro ui"
    AuthPage.tsx           /auth#token=...: one-time token for a session cookie
    StopAgentsPage.tsx     /stop: phone-first Stop agents view
    NotFoundPage.tsx       404 with the not-found illustration
    RouteErrorBoundary.tsx a page that crashes never takes the shell down
  components/
    States.tsx             QueryState (loading after 250 ms, error, no permission, offline, empty)
    PlaceholderPage.tsx    honest placeholder until a feature lands
    Illustration.tsx       decorative illustration (srcset 640/1280)
    AutomationLevelPicker.tsx  the five automation levels
    usePageTitle.ts
  features/<area>/<Name>Page.tsx   one route module per page (default export)
  lib/
    automation.ts          level names, default maximums per environment
    words.ts               customer words for API values (Confirmed, Unconfirmed, ...)
    format.ts              relative time, money
    sound.ts               sound player: off by default, 400 ms spacing, no repeats
  pwa/register.ts          registers the service worker from /approvals and /stop only
test/                      vitest tests, fixtures and a fake API (fetch stub)
```

## Feature builders: conventions

### Where your page goes

Each page is a route module at `src/features/<area>/<Name>Page.tsx` with a **default export**. It
owns every URL under its path (`/findings/*`): declare detail pages with React Router inside it.

```tsx
// src/features/findings/FindingsPage.tsx
import { Route, Routes } from "react-router";
export default function FindingsPage() {
  return (
    <Routes>
      <Route index element={<FindingsList />} />
      <Route path=":id" element={<FindingDetail />} />
    </Routes>
  );
}
```

Replace the placeholder file; do not change `routes.tsx` for an existing page.

| Page | Module | Path |
| --- | --- | --- |
| Findings | `features/findings/FindingsPage.tsx` | `/findings/*` |
| Fixes | `features/fixes/FixesPage.tsx` | `/fixes/*` |
| Reports | `features/reports/ReportsPage.tsx` | `/reports/*` |
| Agents | `features/agents/AgentsPage.tsx` | `/agents/*` (sessions at `/agents/sessions/:id`) |
| Approvals | `features/approvals/ApprovalsPage.tsx` | `/approvals/*` (PWA view) |
| Recovery | `features/recovery/RecoveryPage.tsx` | `/recovery/*` |
| Runtime monitoring | `features/runtime/RuntimePage.tsx` | `/runtime/*` |
| Assets | `features/assets/AssetsPage.tsx` | `/assets/*` |
| Incidents | `features/incidents/IncidentsPage.tsx` | `/incidents/*` |
| Coverage | `features/coverage/CoveragePage.tsx` | `/coverage/*` |

The Overview's recent activity links to `/findings/:id`, `/fixes/:id`, `/agents/:id`,
`/agents/sessions/:id`, `/approvals/:id`, `/recovery/:id`, `/assets/:id`, `/reports/:id` and
`/incidents/:id`; implement those detail routes.

### Adding a page or nav item

1. Add an entry to `routeMeta` in `src/app/routeMeta.ts` (id, path, title, description, group,
   lucide icon, `g` shortcut, keywords, CLI command, illustration, `mobile` for the phone bar).
2. Add its loader to `routeModules` in `src/app/routes.tsx`.
3. Create the module. The rail, phone bottom bar (up to 4 `mobile` items), command palette
   ("Go to ...") and the `g then letter` shortcut appear by themselves.

Nav counts (`Approvals 3 waiting`, `Findings 2 critical`) are computed in `Shell.tsx` from
`GET /status`; extend them there.

### Data

- Import from `src/api` (`import { useFindings, pageItems } from "../../api"`). Never call
  `fetch` directly.
- Hook names: `useX(id)` for one object, `useXs(filters)` for a list (cursor-paged infinite query:
  `pageItems(q.data)`, `q.fetchNextPage()`, `q.hasNextPage`), `useVerbX()` for a mutation
  (`useDecideApproval`, `useStartFix`, `useKill`). Mutations invalidate their own keys.
- Live updates arrive through the shell's single SSE connection: caches are invalidated by event
  kind (`invalidateForEvent` in `hooks/events.ts`). To react to events, use
  `useRuntimeEvents((e) => ...)`. Do not open another `EventSource`.
- Changing the contract: edit the YAML and `local-api.md`, then `types.ts`, `endpoints.ts` and the
  hook. `test/contract.test.ts` fails when `endpoints.ts` and the YAML disagree.

### States (every screen)

Wrap each query in `QueryState` (`src/components/States.tsx`): it shows the loading state after
250 ms, the error with Try again and the request id, the no-permission state on 403, the offline
state, then your empty state or your data. "Kestiro is not running" and "Open the link from
kestiro ui" are handled once by `ConnectionGate`; do not handle them per page. Every empty state
names what fills the page and gives the CLI command (`EmptyState command="..."`), with the
illustration from `routeMeta` when there is one.

### UI rules

- Components come from `@kestiro/ui` only; do not rebuild them. Tailwind's default palette is off:
  use token utilities (`bg-panel`, `text-text-2`, `border-border-1`).
- Words: use `src/lib/words.ts` and `src/lib/automation.ts`. Proof labels show as Confirmed (proof
  attached) / Likely / Unconfirmed, finding ids as KST-12, automation levels as Watch only,
  Suggest, Ask first, Act and tell me, Fully automatic. `pnpm lint` fails on internal words.
  Note: `@kestiro/ui`'s `ProofLabel` still prints "Verified" and "Lead"; until it changes, render
  the label text from `proofWords` next to `ProofShape`.
- Never show a number or row the API did not send. Sample data must say "Sample data".
- Severity and status never by color alone (`SeverityBadge`, `StatusPill` carry shape and text).
- Keyboard: register page shortcuts with `useShortcut` (group = your page title) so they show in
  the help (`?`) and the palette. Palette items for your objects: pass them via `useCommands` in
  `src/app/useCommands.tsx` (scope `finding`, `agent` or `setting`).
- Sounds: `sound.play(name, eventKey)` from `src/lib/sound.ts`; off by default and never the only
  signal.
- Tests: `renderApp(path, theme)` and `fakeApi({...})` from `test/`; check both themes with
  `expectNoAxeViolations()`.

## For the Go side (`kestiro ui`)

- Embed `web/console/dist` and serve it at `/`; unknown non-API paths return `index.html`.
- Implement `/api/v1` exactly as the contract says, including `POST /auth/session` (token from the
  printed link's fragment), the `X-Kestiro-Request` check on writes, the Host check, and SSE with
  `Last-Event-ID` / `last_event_id`.
- `index.html` has one inline script (the theme setter). A Content-Security-Policy must allow it by
  hash (`script-src 'self' 'sha256-...'`), computed from the built file.
