import * as React from "react";
import { Link, Outlet, useLocation, useNavigate } from "react-router";
import {
  Banner,
  CommandPalette,
  DropdownMenu,
  IconButton,
  KestiroLogo,
  OfflineBanner,
  PHONE_BAR_HEIGHT,
  PhoneBarContext,
  Sheet,
  ShortcutHelp,
  StopAgentsDialog,
  StopAgentsPlacementContext,
  cn,
  usePersistentState,
  useShortcut,
  useTheme,
  type StopAgentsPlacement,
} from "@kestiro/ui";
import { Cloud, Keyboard, Laptop, Menu as MenuIcon, Moon, MoreHorizontal, OctagonX, PanelLeftOpen, Plus, Search, Settings, ShieldAlert, Sun, MessagesSquare, ClipboardCheck } from "lucide-react";
import { useEventStreamBridge, useKillState, useRuntimeEvents, useStatus, useConnection } from "../api";
import { sound } from "../lib/sound";
import { plural } from "../lib/words";
import { isPwaPath, registerServiceWorker } from "../pwa/register";
import { KillSwitchControl, ShellStopAgents, STOP_COMMAND } from "./KillSwitchControl";
import { RouteErrorBoundary } from "./RouteErrorBoundary";
import { hrefFor, NEW_THREAD_PATH, routeMeta, STOP_PATH, type RouteMeta } from "./routeMeta";
import { useCommands } from "./useCommands";
import { useSingleKeys } from "./workspace/singleKeys";
import { ChromeProvider, useChrome } from "./workspace/chrome";
import { isCurrent, Sidebar } from "./workspace/Sidebar";

/** Registers "g then letter" for every page, so the help dialog and palette list them. */
function NavShortcut({ route, enabled, blocked }: { route: RouteMeta; enabled: boolean; blocked: boolean }) {
  const navigate = useNavigate();
  useShortcut({ id: `nav.${route.id}`, keys: route.shortcut, description: `Go to ${route.title}`, group: "Go to", enabled, handler: () => !blocked && navigate(hrefFor(route)) });
  return null;
}

function useWidth(ref: React.RefObject<HTMLElement | null>): number {
  const [w, setW] = React.useState(1440);
  React.useLayoutEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const measure = () => {
      const v = el.offsetWidth || el.getBoundingClientRect().width;
      if (v > 0) setW(v);
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref]);
  return w;
}

export const SIDEBAR_WIDTH = 260;

/** The title on the left of the top bar: the page's own (a thread's title pill) or the view name. */
function TopTitle({ fallback }: { fallback: string }) {
  const c = useChrome();
  return <div className="flex min-w-0 items-center gap-2">{c.title ?? <span className="truncate text-body-sm font-medium text-text">{fallback}</span>}</div>;
}

function TopActions() {
  const c = useChrome();
  return c.actions ? <div className="flex shrink-0 items-center gap-1">{c.actions}</div> : null;
}

/** The page area. Thread and split views fill it edge to edge and scroll themselves. */
function MainArea({ children, phone }: { children: React.ReactNode; phone: boolean }) {
  const c = useChrome();
  return (
    <main id="k-main" tabIndex={-1} className={cn("min-h-0 flex-1 outline-none", c.bleed ? "flex flex-col overflow-hidden" : "overflow-y-auto")}>
      {c.bleed ? children : <div className={cn("mx-auto w-full max-w-[1600px]", phone ? "px-4 py-4" : "px-6 py-6")}>{children}</div>}
    </main>
  );
}

/**
 * The account menu, last in the top bar as in Cloud and Admin. The console runs on this computer
 * and has no named user, so the button shows a computer instead of initials. It says whether this
 * computer is linked to Kestiro Cloud (from the status, never guessed) and holds the console-wide
 * options that used to sit behind the settings icon.
 */
export function AccountMenu({
  phone,
  singleKeys,
  onSingleKeysChange,
  cloud,
}: {
  phone: boolean;
  singleKeys: boolean;
  onSingleKeysChange: (on: boolean) => void;
  cloud?: { linked: boolean; organization?: string };
}) {
  const theme = useTheme();
  const cloudLine = !cloud ? undefined : cloud.linked ? (cloud.organization ? `Linked to ${cloud.organization}` : "Linked") : "Not linked. Run kestiro cloud login to link.";
  return (
    <DropdownMenu
      align="end"
      width={260}
      trigger={
        <button
          type="button"
          aria-label="Account menu, this computer"
          className="inline-flex shrink-0 cursor-pointer items-center justify-center rounded-pill focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
        >
          <span aria-hidden className="grid size-7 place-items-center rounded-pill border border-border-2 bg-hover text-text-2 [&_svg]:size-3.5">
            <Laptop />
          </span>
        </button>
      }
      items={[
        { type: "label", label: "Signed in on this computer" },
        { key: "cloud", label: "Kestiro Cloud", icon: <Cloud />, description: cloudLine ?? "Checking…", href: "/computers" },
        { type: "separator" },
        // Phones have no theme button in the top bar (as in the AppShell), so the switch lives here.
        ...(phone
          ? [{ key: "theme", label: theme.theme === "dark" ? "Switch to light theme" : "Switch to dark theme", icon: theme.theme === "dark" ? <Sun /> : <Moon />, onSelect: theme.toggle }]
          : []),
        { type: "checkbox", key: "single-keys", label: "Single-key shortcuts (c, j, k, g then a letter)", checked: singleKeys, onCheckedChange: onSingleKeysChange },
        { type: "separator" },
        { key: "stop", label: "Stop agents page", icon: <OctagonX />, href: STOP_PATH },
        { key: "settings", label: "Settings", icon: <Settings />, href: "/settings" },
      ]}
    />
  );
}

const BOTTOM: { id: RouteMeta["id"]; short: string; icon: React.ReactNode }[] = [
  { id: "findings", short: "Findings", icon: <ShieldAlert /> },
  { id: "threads", short: "Threads", icon: <MessagesSquare /> },
  { id: "approvals", short: "Approvals", icon: <ClipboardCheck /> },
];

function ShellFrame() {
  const location = useLocation();
  const navigate = useNavigate();
  const status = useStatus();
  const killState = useKillState();
  const conn = useConnection();
  const theme = useTheme();
  const rootRef = React.useRef<HTMLDivElement>(null);
  const width = useWidth(rootRef);
  const layout = width >= 900 ? "desktop" : width >= 640 ? "tablet" : "phone";
  const desktop = layout === "desktop";
  const phone = layout === "phone";
  const [paletteOpen, setPaletteOpen] = React.useState(false);
  const [helpOpen, setHelpOpen] = React.useState(false);
  const [stopOpen, setStopOpen] = React.useState(false);
  const [sheetOpen, setSheetOpen] = React.useState(false);
  // Phone: More opens the menu as a bottom sheet (redesign spec 3.6); the top-bar menu keeps the left drawer.
  const [moreOpen, setMoreOpen] = React.useState(false);
  const [hidden, setHidden] = usePersistentState<boolean>("kestiro.console.rail", false);
  const sidebarShown = desktop && !hidden;
  const current = routeMeta.find((r) => isCurrent(r, location.pathname));
  const commands = useCommands({
    openShortcuts: () => setHelpOpen(true),
    openStop: () => setStopOpen(true),
    currentPage: current ? { id: current.id, label: current.title, href: hrefFor(current) } : undefined,
  });

  useShortcut({ id: "rail.toggle", keys: "mod+b", description: "Show or hide the sidebar", group: "General", enabled: desktop, handler: () => setHidden(!hidden) });
  const [singleKeys, setSingleKeys] = useSingleKeys();
  // Not while a dialog, the command menu or the menu sheet is open: letters typed there are not shortcuts.
  const overlayOpen = paletteOpen || helpOpen || stopOpen || sheetOpen || moreOpen;
  useShortcut({ id: "thread.new", keys: "c", description: "New thread", group: "Threads", enabled: singleKeys, handler: () => !overlayOpen && navigate(NEW_THREAD_PATH) });

  useEventStreamBridge(conn.api === "ok");
  useRuntimeEvents((e) => {
    // Sounds follow docs/prd/24 section 6; each has a visual equivalent on screen.
    if (e.kind === "finding.verified" && e.severity === "critical") sound.play("critical-alert", e.subject?.id ?? e.id);
    else if (e.kind === "guard.approval_requested") sound.play("approval-needed", e.subject?.id ?? e.id);
  });

  React.useEffect(() => {
    if (isPwaPath(location.pathname)) void registerServiceWorker();
  }, [location.pathname]);
  React.useEffect(() => {
    setSheetOpen(false);
    setMoreOpen(false);
  }, [location.pathname]);

  const s = status.data;
  const connected = conn.api === "ok";
  const kill = killState.data ?? s?.kill;
  const killed = kill?.global_engaged;
  const killedBy = kill?.switches.find((w) => w.scope === "global")?.engaged_by.name;
  const banner = (
    <div className="flex flex-col gap-2 empty:hidden">
      <OfflineBanner whatStillWorks="Kestiro runs on this computer, so most pages still work. Answers from AI models, pull requests and Cloud features wait until you are back online." />
      {killed && location.pathname !== STOP_PATH ? (
        <Banner
          tone="danger"
          icon={<OctagonX />}
          title="All agents are stopped"
          action={
            <Link to={STOP_PATH} className="text-label font-semibold text-link underline-offset-2 hover:underline">
              Open Stop agents
            </Link>
          }
        >
          {killedBy ? `Stopped by ${killedBy}. ` : ""}
          Guard blocks every new agent action until someone resumes agents and gives a reason.
        </Banner>
      ) : null}
    </div>
  );

  const stopPlacement: StopAgentsPlacement = phone ? "slot" : desktop && width >= 1100 ? "pill" : "icon";
  const stopNode = (
    <StopAgentsPlacementContext.Provider value={stopPlacement}>
      <ShellStopAgents />
    </StopAgentsPlacementContext.Provider>
  );
  const fallbackTitle = location.pathname === STOP_PATH ? "Stop agents" : location.pathname === NEW_THREAD_PATH ? "New thread" : (current?.title ?? "");

  const sidebar = (label: string, inSheet: boolean) => (
    <Sidebar
      pathname={location.pathname}
      connected={connected}
      label={label}
      onSearch={() => {
        setSheetOpen(false);
        setPaletteOpen(true);
      }}
      onNavigate={inSheet ? () => setSheetOpen(false) : undefined}
      onCollapse={inSheet ? undefined : () => setHidden(true)}
      inSheet={inSheet}
    />
  );

  return (
    // On phones every sheet stops above the bottom bar, so Stop agents stays reachable (ADR 0003 R5).
    <PhoneBarContext.Provider value={phone}>
    <div ref={rootRef} data-layout={layout} data-rail={sidebarShown ? "expanded" : "collapsed"} className="k-workspace relative flex h-dvh w-full overflow-hidden bg-[var(--ws-canvas)] text-text">
      {routeMeta.map((r) => (
        <NavShortcut key={r.id} route={r} enabled={singleKeys} blocked={overlayOpen} />
      ))}
      <a
        href="#k-main"
        className="k-glass-overlay sr-only z-[60] rounded-control border border-border-2 bg-glass-overlay text-body-sm font-medium text-text shadow-popover focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:px-3 focus:py-2"
      >
        Skip to content
      </a>
      {sidebarShown ? (
        <aside style={{ width: SIDEBAR_WIDTH }} className="flex shrink-0 flex-col border-r border-border-1 bg-[var(--ws-sidebar)]">
          {sidebar("Main", false)}
        </aside>
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col">
        <header
          data-phone-top-bar={phone ? "" : undefined}
          className={cn(
            "flex h-12 shrink-0 items-center gap-1.5 border-b border-border-1",
            // Phone: every button in the top bar is a 44px touch target, as in the AppShell.
            phone ? "px-2 [&_button]:min-h-control-touch [&_button]:min-w-control-touch" : "px-3",
          )}
        >
          {!sidebarShown ? (
            desktop ? (
              <IconButton label="Show the sidebar" icon={<PanelLeftOpen />} shortcut="mod+b" onClick={() => setHidden(false)} />
            ) : (
              <>
                <IconButton label="Open the menu" icon={<MenuIcon />} noTooltip onClick={() => setSheetOpen(true)} />
                <Link to="/findings" aria-label="Kestiro, go to Findings" className="inline-flex shrink-0 rounded-control">
                  <KestiroLogo variant="mark" size={22} />
                </Link>
              </>
            )
          ) : null}
          <TopTitle fallback={fallbackTitle} />
          <div className="min-w-0 flex-1" />
          <TopActions />
          {!phone ? <IconButton label="New thread" icon={<Plus />} shortcut="c" onClick={() => navigate(NEW_THREAD_PATH)} /> : null}
          {/* The fixed controls, in the AppShell order (redesign spec 3.2): search when the sidebar is not shown, Stop agents, theme, shortcuts, account. */}
          {!sidebarShown ? <IconButton label="Search" icon={<Search />} shortcut="mod+k" onClick={() => setPaletteOpen(true)} /> : null}
          {!phone ? stopNode : null}
          {!phone ? (
            <IconButton label={theme.theme === "dark" ? "Switch to light theme" : "Switch to dark theme"} icon={theme.theme === "dark" ? <Sun /> : <Moon />} onClick={theme.toggle} />
          ) : null}
          {/* Shortcuts need a keyboard: not on phones or touch-only screens (as in Cloud and Admin). */}
          <span className="hidden md:inline-flex pointer-coarse:hidden">
            <IconButton label="Keyboard shortcuts" icon={<Keyboard />} shortcut="?" onClick={() => setHelpOpen(true)} />
          </span>
          <AccountMenu
            phone={phone}
            singleKeys={singleKeys}
            onSingleKeysChange={setSingleKeys}
            cloud={s?.cloud}
          />
        </header>
        <div className={cn("shrink-0 empty:hidden", phone ? "px-4" : "px-6")}>{banner}</div>
        <MainArea phone={phone}>
          <RouteErrorBoundary resetKey={location.pathname}>
            <Outlet />
          </RouteErrorBoundary>
        </MainArea>
        {phone ? (
          <nav
            aria-label="Main (bottom bar)"
            className="flex shrink-0 items-stretch gap-1 border-t border-border-1 bg-[var(--ws-sidebar)] px-2 pt-1"
            style={{ height: PHONE_BAR_HEIGHT, paddingBottom: "calc(4px + env(safe-area-inset-bottom, 0px))" }}
          >
            {BOTTOM.slice(0, 2).map((b) => (
              <BottomLink key={b.id} b={b} pathname={location.pathname} approvals={s?.approvals.pending ?? 0} />
            ))}
            {stopNode}
            {BOTTOM.slice(2).map((b) => (
              <BottomLink key={b.id} b={b} pathname={location.pathname} approvals={s?.approvals.pending ?? 0} />
            ))}
            <button
              type="button"
              onClick={() => setMoreOpen(true)}
              aria-haspopup="dialog"
              className="flex min-h-11 min-w-0 flex-1 cursor-pointer flex-col items-center justify-center gap-0.5 rounded-menu text-[11px] leading-[14px] font-medium text-text-2 focus-visible:outline-2 focus-visible:outline-focus [&_svg]:size-5"
            >
              <MoreHorizontal aria-hidden />
              More
            </button>
          </nav>
        ) : null}
      </div>

      {!desktop ? (
        <Sheet open={sheetOpen} onOpenChange={setSheetOpen} side="left" width={300} title="Menu">
          <div className="-mx-4 -my-2 flex h-[calc(100%+1rem)] flex-col bg-[var(--ws-sidebar)]">{sidebar("Main (menu)", true)}</div>
        </Sheet>
      ) : null}
      {phone ? (
        <Sheet open={moreOpen} onOpenChange={setMoreOpen} side="bottom" title="More">
          <div className="-mx-4 -my-2 flex max-h-[70vh] flex-col overflow-y-auto bg-[var(--ws-sidebar)]">{sidebar("Main (more)", true)}</div>
        </Sheet>
      ) : null}
      <CommandPalette items={commands} open={paletteOpen} onOpenChange={setPaletteOpen} suggestedIds={["action.stop", "go.findings", "go.threads", "go.approvals", "go.agents", "action.pin", "go.settings"]} />
      <StopAgentsDialog
        open={stopOpen}
        onOpenChange={setStopOpen}
        command={STOP_COMMAND}
        stopPage={
          <Link to={STOP_PATH} onClick={() => setStopOpen(false)} className="text-label font-semibold text-link underline-offset-2 hover:underline">
            Open Stop agents page
          </Link>
        }
      >
        <KillSwitchControl size="lg" />
      </StopAgentsDialog>
      <ShortcutHelp open={helpOpen} onOpenChange={setHelpOpen} />
      <span className="sr-only" aria-live="polite">
        {s && s.approvals.pending > 0 ? `${plural(s.approvals.pending, "approval")} waiting` : ""}
      </span>
    </div>
    </PhoneBarContext.Provider>
  );
}

function BottomLink({ b, pathname, approvals }: { b: (typeof BOTTOM)[number]; pathname: string; approvals: number }) {
  const route = routeMeta.find((r) => r.id === b.id)!;
  const current = isCurrent(route, pathname) || (b.id === "threads" && pathname === NEW_THREAD_PATH);
  const count = b.id === "approvals" && approvals > 0;
  return (
    <Link
      to={hrefFor(route)}
      aria-current={current ? "page" : undefined}
      className="relative flex min-h-11 min-w-0 flex-1 flex-col items-center justify-center gap-0.5 rounded-menu px-1 text-[11px] leading-[14px] font-medium text-text-2 no-underline focus-visible:outline-2 focus-visible:outline-focus aria-[current=page]:text-text [&_svg]:size-5"
    >
      <span aria-hidden className="relative inline-flex">
        {b.icon}
        {count ? <span className="absolute -top-0.5 -right-1 size-2 rounded-pill bg-medium ring-2 ring-[var(--ws-sidebar)]" /> : null}
      </span>
      {count ? (
        <>
          <span aria-hidden>{b.short}</span>
          <span className="sr-only">{`${b.short}, ${plural(approvals, "approval")} waiting`}</span>
        </>
      ) : (
        <span>{b.short}</span>
      )}
      {current ? <span aria-hidden className="absolute top-0 left-1/2 h-0.5 w-6 -translate-x-1/2 rounded-pill bg-brand-on-surface" /> : null}
    </Link>
  );
}

/** The app frame: sidebar, top bar, banners, Stop agents, command menu, shortcuts, live events. */
export function Shell() {
  return (
    <ChromeProvider>
      <ShellFrame />
    </ChromeProvider>
  );
}
