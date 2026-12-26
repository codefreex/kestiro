import * as React from "react";
import { ChevronDown, Menu as MenuIcon, Moon, MoreHorizontal, PanelLeftClose, PanelLeftOpen, Pin as PinIcon, PinOff, Search, Sun } from "lucide-react";
import { cn } from "../../lib/cn";
import { formatShortcut, useShortcut } from "../../lib/shortcuts";
import { usePersistentState, usePins, MAX_PINS, type Pin } from "../../lib/persist";
import { PHONE_BAR_HEIGHT, PhoneBarContext } from "../../lib/phoneBar";
import { useOptionalTheme } from "../../theme/ThemeProvider";
import { KestiroLogo } from "../../brand/Logo";
import { Badge } from "../Badge/Badge";
import { DropdownMenu } from "../DropdownMenu/DropdownMenu";
import { IconButton } from "../IconButton/IconButton";
import { ShortcutKeys } from "../Kbd/Kbd";
import { ResizablePanes } from "../ResizablePanes/ResizablePanes";
import { Sheet } from "../Sheet/Sheet";
import { Tooltip } from "../Tooltip/Tooltip";
import { StopAgentsPlacementContext, type StopAgentsPlacement } from "../StopAgentsButton/StopAgentsButton";

export interface NavItem {
  id: string;
  label: string;
  icon: React.ReactNode;
  href?: string;
  /** Marks the current page (aria-current="page"). */
  current?: boolean;
  /** A count with meaning: confirmed criticals, approvals waiting, agents guarded. Numbers cap at 99+. */
  count?: number | React.ReactNode;
  /** critical for confirmed criticals, medium for approvals waiting, live for running agents. */
  countTone?: "default" | "neutral" | "critical" | "medium" | "live";
  /** Sentence for screen readers and the collapsed-rail tooltip: "3 confirmed critical findings". */
  countLabel?: string;
  /** Countdown ring on the badge (the next approval expires soon). Seconds. */
  countdown?: { left: number; total: number };
  /** Shortcut shown in the collapsed-rail tooltip ("g f"). */
  shortcut?: string;
  onClick?: () => void;
  /** Show in the phone bottom bar. Default: the first items with this unset. */
  mobile?: boolean;
  /** A shorter label for the phone bottom bar, where five slots share 390px ("Access" for "Support access"). */
  shortLabel?: string;
  /** Offer "Pin to top" in the item's menu. Default true for links. */
  pinnable?: boolean;
}

export interface NavGroup {
  id: string;
  /** Quiet label above the group; click it to collapse the group. Leave empty for the first group. */
  label?: string;
  items: NavItem[];
  /** "footer" groups sit at the bottom of the rail (Settings, Help). */
  placement?: "main" | "footer";
}

export interface AppShellProps {
  nav: ReadonlyArray<NavGroup>;
  children?: React.ReactNode;
  /** Logo area. Default: the Kestiro lockup (the mark when the rail is collapsed). */
  brand?: React.ReactNode;
  /** Under the logo: the organization switcher (Cloud), the project (console), the Staff chip (Admin). */
  context?: React.ReactNode;
  /** Old name for `context`. */
  workspaceSwitcher?: React.ReactNode;
  /** Opens search (the command menu). Shows the search row with its shortcut. */
  onSearch?: () => void;
  searchShortcut?: string;
  /** User menu (an Avatar inside a DropdownMenu), last in the top bar. */
  userMenu?: React.ReactNode;
  /**
   * The Stop agents control (a StopAgentsButton wired to the app). Rendered exactly once: in the
   * top bar on desktop and tablet, in the middle of the phone bottom bar. Never in a menu.
   */
  stopAgents?: React.ReactNode;
  /** Left of the top bar. Default: the current page's name. */
  breadcrumbs?: React.ReactNode;
  /** Page actions in the top bar, before the fixed controls. */
  pageActions?: React.ReactNode;
  /** Extra items in the top bar: topBarStart after the breadcrumbs, topBarEnd before the user menu (shortcuts help). */
  topBarStart?: React.ReactNode;
  topBarEnd?: React.ReactNode;
  /** Banners above the page (offline, stopped, billing). */
  banner?: React.ReactNode;
  /** Hide the theme toggle (it shows when a ThemeProvider is present). */
  hideThemeToggle?: boolean;
  railCollapsed?: boolean;
  defaultRailCollapsed?: boolean;
  onRailCollapsedChange?: (collapsed: boolean) => void;
  /** Storage namespace ("console", "cloud", "admin"): remembers the collapsed rail, collapsed groups and pins. */
  app?: string;
  /** Bottom of the rail, above the collapse toggle: connection status. */
  railFooter?: React.ReactNode;
  /** Right work area (code, data flow, call inspector). A resizable pane from 1100px, a sheet below. */
  aside?: React.ReactNode;
  /** Remembers the right pane's width per page. */
  asideKey?: string;
  asideLabel?: string;
  /** Under 1100px the right work area is a sheet: control whether it is open. */
  asideOpen?: boolean;
  onAsideOpenChange?: (open: boolean) => void;
  /** Render nav links with your router: (item, props) => <Link to={item.href} {...props} />. */
  renderLink?: (item: NavItem, props: React.AnchorHTMLAttributes<HTMLAnchorElement> & { children: React.ReactNode }) => React.ReactElement;
  /** Label for the main navigation landmark. */
  navLabel?: string;
  className?: string;
}

function useElementWidth(ref: React.RefObject<HTMLElement | null>, fallback: number): number {
  const [width, setWidth] = React.useState(fallback);
  React.useLayoutEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    // Layout width, in the element's own CSS pixels (CSS zoom and transforms do not change it).
    const measure = (fromObserver?: number) => {
      const w = el.offsetWidth || fromObserver || el.getBoundingClientRect().width;
      if (w > 0) setWidth(w);
    };
    measure();
    const ro = new ResizeObserver((entries) => {
      const box = entries[0]?.borderBoxSize?.[0];
      measure(box?.inlineSize);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref]);
  return width;
}

export type AppShellLayout = "desktop" | "tablet" | "phone";

const RAIL_WIDE = 248;
const RAIL_NARROW = 60;
const focusRing = "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus";
const moreClass = cn(
  "inline-flex size-6 cursor-pointer items-center justify-center rounded-[6px] text-text-2 hover:bg-hover hover:text-text [&_svg]:size-4",
  focusRing,
);

type Tone = NonNullable<NavItem["countTone"]>;
const dotTone: Record<Tone, string> = {
  default: "bg-text-2",
  neutral: "bg-text-2",
  critical: "bg-critical",
  medium: "bg-medium",
  live: "bg-success shadow-glow-live",
};

function hasCount(item: NavItem) {
  return item.count !== undefined && item.count !== null && item.count !== 0 && item.count !== "";
}

/** The badge at the end of a rail item: a pill with a tabular count and a sentence for screen readers. */
function RailBadge({ item, className }: { item: NavItem; className?: string }) {
  if (!hasCount(item)) return null;
  const tone = item.countTone ?? "default";
  const badgeTone = tone === "critical" ? "critical" : tone === "medium" ? "medium" : "neutral";
  const sr = item.countLabel;
  // The visible number is hidden from screen readers; the label span carries the sentence instead
  // (see CountSentence), so the link reads "Findings, 3 confirmed critical findings".
  if (typeof item.count === "number")
    return <Badge aria-hidden tone={badgeTone} count={item.count} live={tone === "live"} countdown={item.countdown} className={cn("ml-auto", className)} />;
  return (
    <Badge tone={badgeTone} live={tone === "live"} countdown={item.countdown} className={cn("ml-auto", className)}>
      {item.count}
      {sr ? <span className="sr-only"> ({sr})</span> : null}
    </Badge>
  );
}

/**
 * The label, and for screen readers the count sentence. Links are named from their content (no
 * aria-label, so the visible text stays part of the name, WCAG 2.5.3). With a count, the name is
 * one hidden text run ("Findings, 3 confirmed critical findings") and the visible label is hidden
 * from assistive tech: browsers put a space before an out-of-flow span, so two runs would read
 * "Findings , 3 …".
 */
function ItemLabel({ item, text, className }: { item: NavItem; text?: string; className?: string }) {
  const visible = text ?? item.label;
  if (!hasCount(item) || !item.countLabel) return <span className={className}>{visible}</span>;
  return (
    <>
      <span aria-hidden className={className}>
        {visible}
      </span>
      <span className="sr-only">{`${visible}, ${item.countLabel}`}</span>
    </>
  );
}

function tooltipText(item: NavItem) {
  return [item.label, item.countLabel ?? (typeof item.count === "string" ? item.count : undefined)].filter(Boolean).join(" · ");
}

interface LinkContext {
  renderLink?: AppShellProps["renderLink"];
  onNavigate?: () => void;
}

/** A rail link. Extra props and the ref (from Tooltip) pass through to the element. */
function ItemLink({
  item,
  className,
  children,
  ctx,
  ariaLabel,
  ref,
  ...rest
}: {
  item: NavItem;
  className: string;
  children: React.ReactNode;
  ctx: LinkContext;
  ariaLabel?: string;
  ref?: React.Ref<HTMLAnchorElement>;
} & Omit<React.HTMLAttributes<HTMLElement>, "className" | "children">) {
  const props = {
    ...(rest as React.AnchorHTMLAttributes<HTMLAnchorElement>),
    ref,
    href: item.href,
    "aria-current": item.current ? ("page" as const) : undefined,
    "aria-label": ariaLabel,
    className,
    "data-rail-item": "",
    onClick: (e: React.MouseEvent<HTMLAnchorElement>) => {
      if (!item.href) e.preventDefault();
      (rest.onClick as React.MouseEventHandler<HTMLAnchorElement> | undefined)?.(e);
      item.onClick?.();
      ctx.onNavigate?.();
    },
    children,
  };
  if (ctx.renderLink && item.href) return ctx.renderLink(item, props as React.AnchorHTMLAttributes<HTMLAnchorElement> & { children: React.ReactNode });
  if (!item.href)
    return (
      <button
        {...(rest as React.ButtonHTMLAttributes<HTMLButtonElement>)}
        ref={ref as unknown as React.Ref<HTMLButtonElement>}
        type="button"
        aria-current={props["aria-current"]}
        aria-label={ariaLabel}
        data-rail-item=""
        className={className}
        onClick={() => {
          item.onClick?.();
          ctx.onNavigate?.();
        }}
      >
        {children}
      </button>
    );
  return <a {...props} />;
}

/** One rail row: icon, label, badge; the current page gets a purple bar on its left edge. */
function RailItem({
  item,
  collapsed,
  ctx,
  pins,
  pinned,
}: {
  item: NavItem;
  collapsed?: boolean;
  ctx: LinkContext;
  pins?: ReturnType<typeof usePins>;
  pinned?: boolean;
}) {
  const [armed, setArmed] = React.useState(false);
  const [menuOpen, setMenuOpen] = React.useState(false);
  const onArm = React.useCallback(() => setArmed(true), []);
  const indicator = item.current ? <span aria-hidden className="absolute top-1/2 left-0 h-4 w-0.5 -translate-y-1/2 rounded-pill bg-brand-on-surface" /> : null;
  if (collapsed) {
    const tone = item.countTone ?? "default";
    const link = (
      <ItemLink
        item={item}
        ctx={ctx}
        className={cn(
          "relative mx-auto flex size-10 cursor-pointer items-center justify-center rounded-menu text-text-2 no-underline [&_svg]:size-5",
          "hover:bg-hover hover:text-text aria-[current=page]:bg-selected aria-[current=page]:text-text",
          focusRing,
        )}
      >
        {indicator}
        <span aria-hidden className="inline-flex">
          {item.icon}
        </span>
        <ItemLabel item={item} className="sr-only" />
        {hasCount(item) ? <span aria-hidden data-dot={tone} className={cn("absolute top-1.5 right-1.5 size-2 rounded-pill ring-2 ring-[var(--k-bg)]", dotTone[tone])} /> : null}
      </ItemLink>
    );
    return (
      <Tooltip content={tooltipText(item)} shortcut={item.shortcut} side="right" delay={300}>
        {link}
      </Tooltip>
    );
  }
  const canPin = pins && item.href && item.pinnable !== false;
  // The row's menu has no Tab stop of its own: the link is the one stop, and Shift+F10, the context
  // menu key or the right arrow open the menu from it. A pointer uses the "…" button.
  const openMenuFromKeys = (e: React.KeyboardEvent<HTMLElement>) => {
    if (e.key === "ContextMenu" || e.key === "ArrowRight" || (e.shiftKey && e.key === "F10")) {
      e.preventDefault();
      setArmed(true);
      setMenuOpen(true);
    }
  };
  return (
    <div className="group/item relative">
      <ItemLink
        item={item}
        ctx={ctx}
        onPointerEnter={canPin ? onArm : undefined}
        onFocusCapture={canPin ? onArm : undefined}
        onKeyDown={canPin ? openMenuFromKeys : undefined}
        aria-keyshortcuts={canPin ? "Shift+F10" : undefined}
        className={cn(
          "relative flex h-[34px] w-full cursor-pointer items-center gap-2.5 overflow-hidden rounded-menu border-0 bg-transparent pr-2 pl-2.5 text-left text-body-sm whitespace-nowrap text-text-2 no-underline [&_svg]:size-[18px] [&_svg]:shrink-0",
          "hover:bg-hover hover:text-text aria-[current=page]:bg-selected aria-[current=page]:font-medium aria-[current=page]:text-text",
          focusRing,
          canPin && "pr-8",
        )}
      >
        {indicator}
        <span aria-hidden className="inline-flex">
          {item.icon}
        </span>
        <ItemLabel item={item} className="min-w-0 flex-1 truncate" />
        <RailBadge item={item} className={cn(canPin && "group-focus-within/item:opacity-0 group-hover/item:opacity-0")} />
      </ItemLink>
      {canPin ? (
        <div className="absolute top-1/2 right-1 -translate-y-1/2 opacity-0 group-focus-within/item:opacity-100 group-hover/item:opacity-100 has-[[aria-expanded=true]]:opacity-100">
          {/* The menu mounts on first hover or focus: a rail of 20 items does not pay for 20 menus. */}
          {!armed ? (
            <button
              type="button"
              aria-label={`More for ${item.label}`}
              aria-haspopup="menu"
              tabIndex={-1}
              onClick={() => {
                setArmed(true);
                setMenuOpen(true);
              }}
              className={moreClass}
            >
              <MoreHorizontal aria-hidden />
            </button>
          ) : (
          <DropdownMenu
            align="start"
            side="right"
            width={200}
            open={menuOpen}
            onOpenChange={setMenuOpen}
            trigger={
              <button type="button" aria-label={`More for ${item.label}`} tabIndex={-1} className={moreClass}>
                <MoreHorizontal aria-hidden />
              </button>
            }
            items={
              pinned || pins.isPinned(item.id)
                ? [{ key: "unpin", label: "Unpin from top", icon: <PinOff />, onSelect: () => pins.unpin(item.id) }]
                : [
                    {
                      key: "pin",
                      label: "Pin to top",
                      icon: <PinIcon />,
                      disabled: pins.full,
                      disabledReason: `Up to ${MAX_PINS} pins. Unpin one first.`,
                      onSelect: () => pins.pin({ id: item.id, label: item.label, href: item.href! }),
                    },
                  ]
            }
          />
          )}
        </div>
      ) : null}
    </div>
  );
}

function RailGroup({
  group,
  collapsed,
  ctx,
  pins,
  closedGroups,
  toggleGroup,
  pinnedGroup,
}: {
  group: NavGroup;
  collapsed?: boolean;
  ctx: LinkContext;
  pins?: ReturnType<typeof usePins>;
  closedGroups: ReadonlyArray<string>;
  toggleGroup: (id: string) => void;
  pinnedGroup?: boolean;
}) {
  const closed = !collapsed && !!group.label && closedGroups.includes(group.id);
  const listId = React.useId();
  return (
    <div role="group" aria-label={group.label} className="flex flex-col gap-0.5">
      {group.label ? (
        collapsed ? (
          <div aria-hidden className="mx-3 my-2 h-px bg-border-1" />
        ) : (
          <button
            type="button"
            aria-expanded={!closed}
            aria-controls={listId}
            onClick={() => toggleGroup(group.id)}
            className={cn(
              "group/label flex h-7 w-full cursor-pointer items-center gap-1 rounded-[6px] px-2.5 pt-2 text-left text-[11px] leading-[14px] font-semibold tracking-[0.04em] text-text-2 uppercase hover:text-text",
              focusRing,
            )}
          >
            <span className="min-w-0 flex-1 truncate">{group.label}</span>
            <ChevronDown
              aria-hidden
              className={cn("size-3.5 opacity-0 transition-[opacity,transform] duration-120 group-hover/label:opacity-100 group-focus-visible/label:opacity-100", closed && "-rotate-90 opacity-100")}
            />
          </button>
        )
      ) : null}
      {closed ? null : (
        <ul id={listId} className="flex flex-col gap-0.5">
          {group.items.map((item) => (
            <li key={item.id}>
              <RailItem item={item} collapsed={collapsed} ctx={ctx} pins={pins} pinned={pinnedGroup} />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** Arrow keys move between rail items; Home and End jump to the first and last. */
function onRailKeyDown(e: React.KeyboardEvent<HTMLElement>) {
  if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
  const target = e.target as HTMLElement;
  if (!target.hasAttribute("data-rail-item")) return;
  const items = Array.from(e.currentTarget.querySelectorAll<HTMLElement>("[data-rail-item]"));
  const i = items.indexOf(target);
  if (i < 0) return;
  const next = e.key === "ArrowDown" ? items[i + 1] : e.key === "ArrowUp" ? items[i - 1] : e.key === "Home" ? items[0] : items[items.length - 1];
  if (next) {
    e.preventDefault();
    next.focus();
  }
}

function SearchRow({ onSearch, shortcut, collapsed }: { onSearch: () => void; shortcut: string; collapsed?: boolean }) {
  if (collapsed)
    return (
      <div className="flex justify-center">
        <IconButton label="Search" icon={<Search />} shortcut={shortcut} tooltipSide="right" onClick={onSearch} className="size-10 [&_svg]:size-5" />
      </div>
    );
  return (
    <button
      type="button"
      onClick={onSearch}
      className={cn(
        "flex h-control-md w-full cursor-pointer items-center gap-2 rounded-menu border border-border-1 bg-hover px-2.5 text-body-sm text-text-2 hover:border-border-2 hover:text-text",
        focusRing,
      )}
    >
      <Search aria-hidden className="size-4" />
      <span className="flex-1 text-left">Search</span>
      <ShortcutKeys keys={shortcut} aria-hidden />
    </button>
  );
}

/**
 * The frame of every Kestiro app (redesign spec section 3): a glass rail on the ambient
 * background (search, pins, collapsible groups, badges, footer, ⌘B to collapse), the page as one
 * rounded inset with its top bar (breadcrumbs, page actions, Stop agents, theme, shortcuts,
 * user), and an optional resizable right work area. Under 900px the rail becomes a sheet; under
 * 640px a five-slot bottom bar carries four destinations and Stop agents in the middle.
 */
export function AppShell({
  nav,
  children,
  brand,
  context,
  workspaceSwitcher,
  onSearch,
  searchShortcut = "mod+k",
  userMenu,
  stopAgents,
  breadcrumbs,
  pageActions,
  topBarStart,
  topBarEnd,
  banner,
  hideThemeToggle,
  railCollapsed,
  defaultRailCollapsed = false,
  onRailCollapsedChange,
  app,
  railFooter,
  aside,
  asideKey,
  asideLabel = "Details",
  asideOpen,
  onAsideOpenChange,
  renderLink,
  navLabel = "Main",
  className,
}: AppShellProps) {
  const theme = useOptionalTheme();
  const railContext = context ?? workspaceSwitcher;

  const [storedCollapsed, setStoredCollapsed] = usePersistentState<boolean>(app ? `kestiro.${app}.rail` : null, defaultRailCollapsed);
  const [innerCollapsed, setInnerCollapsed] = React.useState(defaultRailCollapsed);
  const collapsed = railCollapsed ?? (app ? storedCollapsed : innerCollapsed);
  const setCollapsed = (c: boolean) => {
    if (railCollapsed === undefined) {
      if (app) setStoredCollapsed(c);
      else setInnerCollapsed(c);
    }
    onRailCollapsedChange?.(c);
  };

  const [storedGroups, setStoredGroups] = usePersistentState<string[]>(app ? `kestiro.${app}.groups` : null, []);
  const [innerGroups, setInnerGroups] = React.useState<string[]>([]);
  const closedGroups = (app ? storedGroups : innerGroups) ?? [];
  const toggleGroup = (id: string) => {
    const next = closedGroups.includes(id) ? closedGroups.filter((g) => g !== id) : [...closedGroups, id];
    if (app) setStoredGroups(next);
    else setInnerGroups(next);
  };

  const pins = usePins(app);

  const [drawerOpen, setDrawerOpen] = React.useState(false);
  const [moreOpen, setMoreOpen] = React.useState(false);
  const [innerAsideOpen, setInnerAsideOpen] = React.useState(false);
  const sheetAsideOpen = asideOpen ?? innerAsideOpen;
  const setSheetAsideOpen = (o: boolean) => {
    if (asideOpen === undefined) setInnerAsideOpen(o);
    onAsideOpenChange?.(o);
  };

  const rootRef = React.useRef<HTMLDivElement>(null);
  const width = useElementWidth(rootRef, 1440);
  const layout: AppShellLayout = width >= 900 ? "desktop" : width >= 640 ? "tablet" : "phone";
  const desktop = layout === "desktop";
  const phone = layout === "phone";
  const stopPlacement: StopAgentsPlacement = phone ? "slot" : desktop && width >= 1100 ? "pill" : "icon";
  const asideInline = desktop && width >= 1100;

  useShortcut({
    id: "rail.toggle",
    keys: "mod+b",
    description: "Collapse or expand the menu",
    group: "General",
    enabled: desktop,
    handler: () => setCollapsed(!collapsed),
  });

  const mainGroups = nav.filter((g) => g.placement !== "footer");
  const footerGroups = nav.filter((g) => g.placement === "footer");
  const allItems = nav.flatMap((g) => g.items);
  const current = allItems.find((i) => i.current);

  const pinGroup: NavGroup | null = pins.pins.length
    ? {
        id: "__pinned",
        label: "Pinned",
        items: pins.pins.map((p: Pin): NavItem => {
          const match = allItems.find((i) => i.id === p.id);
          return { id: p.id, label: p.label, href: p.href, icon: match?.icon ?? <PinIcon /> };
        }),
      }
    : null;

  const railCtx: LinkContext = { renderLink };
  const sheetCtx: LinkContext = {
    renderLink,
    onNavigate: () => {
      setDrawerOpen(false);
      setMoreOpen(false);
    },
  };

  const groupsFor = (ctx: LinkContext, isCollapsed: boolean) => (
    <>
      {pinGroup ? <RailGroup group={pinGroup} collapsed={isCollapsed} ctx={ctx} pins={app ? pins : undefined} closedGroups={closedGroups} toggleGroup={toggleGroup} pinnedGroup /> : null}
      {mainGroups.map((g) => (
        <RailGroup key={g.id} group={g} collapsed={isCollapsed} ctx={ctx} pins={app ? pins : undefined} closedGroups={closedGroups} toggleGroup={toggleGroup} />
      ))}
    </>
  );

  const brandNode = brand ?? <KestiroLogo variant={collapsed && desktop ? "mark" : "lockup"} size={22} />;

  const stopNode = stopAgents ? <StopAgentsPlacementContext.Provider value={stopPlacement}>{stopAgents}</StopAgentsPlacementContext.Provider> : null;

  const themeToggle =
    theme && !hideThemeToggle ? (
      <IconButton
        label={theme.theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
        icon={theme.theme === "dark" ? <Sun /> : <Moon />}
        onClick={theme.toggle}
      />
    ) : null;

  const crumbs = breadcrumbs ?? (current ? <span className="truncate text-body-sm font-medium text-text">{current.label}</span> : null);

  const page = (
    <div className={cn("mx-auto w-full max-w-[1600px]", phone ? "px-4 py-4" : "px-6 py-6")}>{children}</div>
  );

  const mainArea = (
    <main id="k-main" tabIndex={0} className="min-h-0 flex-1 scroll-pt-4 overflow-y-auto outline-none">
      {page}
    </main>
  );

  const sheetNav = (label: string) => (
    <nav aria-label={label} onKeyDown={onRailKeyDown} className="-mx-2 flex flex-col gap-2">
      {railContext ? <div className="px-2">{railContext}</div> : null}
      {onSearch ? (
        <div className="px-2">
          <SearchRow
            onSearch={() => {
              setDrawerOpen(false);
              setMoreOpen(false);
              onSearch();
            }}
            shortcut={searchShortcut}
          />
        </div>
      ) : null}
      <div className="flex flex-col gap-1 px-2">
        {groupsFor(sheetCtx, false)}
        {footerGroups.map((g) => (
          <RailGroup key={g.id} group={g} ctx={sheetCtx} pins={app ? pins : undefined} closedGroups={closedGroups} toggleGroup={toggleGroup} />
        ))}
      </div>
    </nav>
  );

  // Phone bottom bar: four destinations, or three and Stop agents in the middle, then More.
  const flagged = allItems.filter((i) => i.mobile);
  const candidates = flagged.length ? flagged : allItems.filter((i) => i.mobile !== false);
  const bottomItems = candidates.slice(0, stopNode ? 3 : 4);

  return (
    <PhoneBarContext.Provider value={phone}>
    <div ref={rootRef} data-layout={layout} data-rail={collapsed ? "collapsed" : "expanded"} className={cn("relative flex h-dvh w-full overflow-hidden text-text", className)}>
      <a
        href="#k-main"
        className="k-glass-overlay sr-only z-[60] rounded-control border border-border-2 bg-glass-overlay text-body-sm font-medium text-text shadow-popover focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:px-3 focus:py-2"
      >
        Skip to content
      </a>

      {desktop ? (
        <nav
          aria-label={navLabel}
          onKeyDown={onRailKeyDown}
          style={{ width: collapsed ? RAIL_NARROW : RAIL_WIDE }}
          className="k-glass-chrome flex shrink-0 flex-col bg-glass-chrome transition-[width] duration-160 ease-standard"
        >
          <div className={cn("flex h-[52px] shrink-0 items-center gap-2 px-4", collapsed && "justify-center px-0")}>{brandNode}</div>
          {railContext && !collapsed ? <div className="shrink-0 px-3 pb-2">{railContext}</div> : null}
          {onSearch ? (
            <div className={cn("shrink-0 pb-2", collapsed ? "px-0" : "px-3")}>
              <SearchRow onSearch={onSearch} shortcut={searchShortcut} collapsed={collapsed} />
            </div>
          ) : null}
          <div className={cn("flex min-h-0 flex-1 flex-col gap-1 overflow-y-auto pb-2", collapsed ? "px-0" : "px-3")}>{groupsFor(railCtx, collapsed)}</div>
          <div className={cn("flex shrink-0 flex-col gap-1 border-t border-border-1 py-2", collapsed ? "items-stretch px-0" : "px-3")}>
            {footerGroups.map((g) => (
              <RailGroup key={g.id} group={g} collapsed={collapsed} ctx={railCtx} pins={app ? pins : undefined} closedGroups={closedGroups} toggleGroup={toggleGroup} />
            ))}
            <div className={cn("flex items-center gap-2", collapsed ? "flex-col" : "pl-1")}>
              {railFooter && !collapsed ? <div className="min-w-0 flex-1 text-label text-text-2">{railFooter}</div> : null}
              <IconButton
                label={collapsed ? "Expand the menu" : "Collapse the menu"}
                icon={collapsed ? <PanelLeftOpen /> : <PanelLeftClose />}
                size="sm"
                shortcut="mod+b"
                onClick={() => setCollapsed(!collapsed)}
                tooltipSide="right"
                className={cn(!collapsed && "ml-auto")}
              />
            </div>
          </div>
        </nav>
      ) : null}

      <div className={cn("flex min-w-0 flex-1 flex-col", desktop && "py-2 pr-2")}>
        <div
          className={cn(
            "flex min-h-0 min-w-0 flex-1 flex-col",
            desktop && "k-inset overflow-hidden rounded-inset border border-border-1 bg-card shadow-glass",
          )}
        >
          {/* Top bar: inside the inset on desktop, so nothing scrolls under glass. */}
          <header
            className={cn(
              "flex shrink-0 items-center gap-2 border-b border-border-1",
              desktop ? "h-[52px] px-4" : "k-glass-chrome bg-glass-chrome",
              layout === "tablet" && "h-[52px] px-3",
              // Phone: every button in the top bar, the app's own included, is a 44px touch target.
              phone && "h-12 px-2 [&_button]:min-h-control-touch [&_button]:min-w-control-touch",
            )}
            data-phone-top-bar={phone ? "" : undefined}
          >
            {desktop ? null : (
              <>
                <IconButton label="Open the menu" icon={<MenuIcon />} onClick={() => setDrawerOpen(true)} noTooltip className={cn(phone && "size-control-touch")} />
                <span className="inline-flex shrink-0">{brand ?? <KestiroLogo variant="mark" size={22} />}</span>
              </>
            )}
            <div className="flex min-w-0 items-center gap-2">{crumbs}</div>
            {topBarStart}
            <div className="flex-1" />
            {pageActions ? <div className="flex items-center gap-2">{pageActions}</div> : null}
            {!desktop && onSearch ? <IconButton label="Search" icon={<Search />} onClick={onSearch} shortcut={searchShortcut} className={cn(phone && "size-control-touch")} /> : null}
            {!phone ? stopNode : null}
            {phone ? null : themeToggle}
            {topBarEnd}
            {userMenu}
          </header>

          {banner ? <div className={cn("shrink-0 pt-3", phone ? "px-4" : "px-6")}>{banner}</div> : null}

          {aside && asideInline ? (
            <ResizablePanes aside={aside} storageKey={asideKey} asideLabel={asideLabel} className="min-h-0 flex-1">
              <div className="flex h-full min-h-0 flex-col">{mainArea}</div>
            </ResizablePanes>
          ) : (
            mainArea
          )}
        </div>

        {phone ? (
          <nav
            aria-label={`${navLabel} (bottom bar)`}
            className="k-glass-chrome flex shrink-0 items-stretch gap-1 border-t border-border-1 bg-glass-chrome px-2 pt-1"
            style={{ height: PHONE_BAR_HEIGHT, paddingBottom: "calc(4px + env(safe-area-inset-bottom, 0px))" }}
          >
            {bottomItems.slice(0, 2).map((item) => (
              <BottomLink key={item.id} item={item} ctx={railCtx} />
            ))}
            {stopNode}
            {bottomItems.slice(2).map((item) => (
              <BottomLink key={item.id} item={item} ctx={railCtx} />
            ))}
            <button
              type="button"
              onClick={() => setMoreOpen(true)}
              className={cn(
                "flex min-h-11 min-w-0 flex-1 cursor-pointer flex-col items-center justify-center gap-0.5 rounded-menu text-[11px] leading-[14px] font-medium text-text-2 [&_svg]:size-5",
                focusRing,
              )}
            >
              <MoreHorizontal aria-hidden />
              More
            </button>
          </nav>
        ) : null}
      </div>

      {/* Tablet: the rail as a left sheet. */}
      <Sheet open={drawerOpen} onOpenChange={setDrawerOpen} side="left" width={300} title="Menu">
        {sheetNav(`${navLabel} (menu)`)}
      </Sheet>
      {/* Phone: More opens the full rail from the bottom. */}
      <Sheet open={moreOpen} onOpenChange={setMoreOpen} side="bottom" title="More">
        {sheetNav(`${navLabel} (more)`)}
      </Sheet>
      {aside && !asideInline ? (
        <Sheet open={sheetAsideOpen} onOpenChange={setSheetAsideOpen} side="right" width={480} title={asideLabel}>
          {aside}
        </Sheet>
      ) : null}
    </div>
    </PhoneBarContext.Provider>
  );
}

function BottomLink({ item, ctx }: { item: NavItem; ctx: LinkContext }) {
  const tone = item.countTone ?? "default";
  return (
    <ItemLink
      item={item}
      ctx={ctx}
      className={cn(
        "relative flex min-h-11 min-w-0 flex-1 flex-col items-center justify-center gap-0.5 rounded-menu px-1 text-[11px] leading-[14px] font-medium text-text-2 no-underline [&_svg]:size-5",
        "aria-[current=page]:text-text",
        focusRing,
      )}
    >
      <span aria-hidden className="relative inline-flex">
        {item.icon}
        {hasCount(item) ? <span data-dot={tone} className={cn("absolute -top-0.5 -right-1 size-2 rounded-pill ring-2 ring-[var(--k-bg)]", dotTone[tone])} /> : null}
      </span>
      <ItemLabel item={item} text={item.shortLabel} className="max-w-full truncate" />
      {item.current ? <span aria-hidden className="absolute top-0 left-1/2 h-0.5 w-6 -translate-x-1/2 rounded-pill bg-brand-on-surface" /> : null}
    </ItemLink>
  );
}
