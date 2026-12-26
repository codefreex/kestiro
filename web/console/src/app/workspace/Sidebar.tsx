import * as React from "react";
import { Link, useNavigate } from "react-router";
import { DropdownMenu, IconButton, Input, KestiroLogo, ShortcutKeys, Tooltip, cn, usePersistentState, usePins } from "@kestiro/ui";
import {
  Bot,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronsUpDown,
  CircleAlert,
  Cloud,
  GitBranch,
  GitPullRequest,
  Laptop,
  ListFilter,
  MoreHorizontal,
  PanelLeftClose,
  Pin as PinIcon,
  Plus,
  Search,
  Settings,
  SquarePen,
  X,
} from "lucide-react";
import { pageItems, useAgents, useFixes, useProjects, useStatus, type Agent, type Status } from "../../api";
import { useMissions, useRunLocations } from "../../features/missions/api/hooks";
import type { Mission, RunsOn } from "../../features/missions/api/types";
import { isActive } from "../../features/missions/api/reduce";
import { shortAge } from "../../lib/format";
import { plural } from "../../lib/words";
import { hrefFor, navGroups, NEW_THREAD_PATH, primaryRoutes, routeById, routeMeta, type RouteMeta } from "../routeMeta";
import { preloadPage } from "../routes";
import { placeLabel, placeWords, useDefaultPlace, withFallback } from "./place";

const focusRing = "focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-focus";
const rowBase = cn("flex w-full min-w-0 items-center gap-2.5 rounded-menu px-2 text-body-sm no-underline", focusRing);

export function isCurrent(route: RouteMeta, pathname: string): boolean {
  if (route.id === "threads") return pathname.startsWith("/threads") && pathname !== NEW_THREAD_PATH;
  return pathname === `/${route.path}` || pathname.startsWith(`/${route.path}/`);
}

interface Count {
  n: number;
  label: string;
  tone: "critical" | "medium" | "live";
}

function countFor(id: RouteMeta["id"], s: Status | undefined): Count | null {
  if (!s) return null;
  if (id === "approvals" && s.approvals.pending > 0) return { n: s.approvals.pending, label: `${plural(s.approvals.pending, "approval")} waiting`, tone: "medium" };
  if (id === "findings" && s.findings.open_critical_confirmed > 0)
    return { n: s.findings.open_critical_confirmed, label: plural(s.findings.open_critical_confirmed, "confirmed critical finding"), tone: "critical" };
  if (id === "agents" && s.guard.agents_guarded > 0) return { n: s.guard.agents_guarded, label: `${plural(s.guard.agents_guarded, "agent")} guarded`, tone: "live" };
  return null;
}

const countTone: Record<Count["tone"], string> = {
  critical: "bg-critical-bg text-critical",
  medium: "bg-medium-bg text-medium",
  live: "bg-success-bg text-success",
};

/**
 * A nav link. With a count the accessible name is one sentence ("Approvals, 1 approval waiting");
 * the visible label and number are hidden from screen readers so they are not read twice.
 */
function NavLink({ route, current, count, onNavigate, label }: { route: RouteMeta; current: boolean; count?: Count | null; onNavigate?: () => void; label?: string }) {
  const Icon = route.icon;
  const text = label ?? route.title;
  return (
    <Link
      to={hrefFor(route)}
      aria-current={current ? "page" : undefined}
      data-sidebar-item=""
      onClick={onNavigate}
      onMouseEnter={() => preloadPage(route.id)}
      onFocus={() => preloadPage(route.id)}
      className={cn(rowBase, "h-8 text-text-2 hover:bg-hover hover:text-text aria-[current=page]:bg-selected aria-[current=page]:font-medium aria-[current=page]:text-text")}
    >
      <Icon aria-hidden className="size-4 shrink-0" />
      {count ? (
        <>
          <span aria-hidden className="min-w-0 flex-1 truncate">
            {text}
          </span>
          <span className="sr-only">{`${text}, ${count.label}`}</span>
          <span aria-hidden className={cn("ml-auto rounded-pill px-1.5 font-mono text-[11px] leading-4 tabular-nums", countTone[count.tone])}>
            {count.n > 99 ? "99+" : count.n}
          </span>
        </>
      ) : (
        <span className="min-w-0 flex-1 truncate">{text}</span>
      )}
    </Link>
  );
}

/** Arrow keys move between sidebar items; Home and End jump. */
function onListKeyDown(e: React.KeyboardEvent<HTMLElement>) {
  if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
  const target = e.target as HTMLElement;
  if (!target.hasAttribute("data-sidebar-item")) return;
  const items = Array.from(e.currentTarget.querySelectorAll<HTMLElement>("[data-sidebar-item]"));
  const i = items.indexOf(target);
  const next = e.key === "ArrowDown" ? items[i + 1] : e.key === "ArrowUp" ? items[i - 1] : e.key === "Home" ? items[0] : items[items.length - 1];
  if (next) {
    e.preventDefault();
    next.focus();
  }
}

/** The group label text style, shared with the AppShell rail so all three apps read the same. */
export const SECTION_LABEL_TEXT = "text-[11px] leading-[14px] font-semibold tracking-[0.04em] text-text-2 uppercase";

/**
 * The search row at the top of the sidebar, styled like the AppShell rail's (Cloud, Admin): a
 * quiet field-like button with its shortcut. It opens the command menu.
 */
export function SearchRow({ onSearch, shortcut = "mod+k" }: { onSearch: () => void; shortcut?: string }) {
  return (
    <button
      type="button"
      onClick={onSearch}
      data-testid="sidebar-search"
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

function SectionLabel({ id, children, open, onToggle, count }: { id: string; children: React.ReactNode; open?: boolean; onToggle?: () => void; count?: number }) {
  const inner = (
    <>
      {onToggle ? <ChevronRight aria-hidden className={cn("size-3 shrink-0 transition-transform duration-120", open && "rotate-90")} /> : null}
      <span id={id} className="truncate">
        {children}
      </span>
      {count !== undefined ? <span className="font-mono tabular-nums text-text-3">{count}</span> : null}
    </>
  );
  // Same quiet label as the AppShell rail in Cloud and Admin (redesign spec 3.2): 11px, semibold, uppercase.
  const cls = `flex h-7 w-full items-center gap-1.5 px-2 ${SECTION_LABEL_TEXT}`;
  return onToggle ? (
    <button type="button" aria-expanded={open} onClick={onToggle} className={cn(cls, "cursor-pointer rounded-menu hover:text-text-2", focusRing)}>
      {inner}
    </button>
  ) : (
    <div className={cls}>{inner}</div>
  );
}

/* ----------------------------------------------------------------------------------- threads */

function RunningMark() {
  return (
    <span className="inline-flex h-3 items-end gap-[2px]" aria-hidden>
      {[0, 1, 2].map((i) => (
        <span key={i} className="w-[2px] animate-k-pulse rounded-pill bg-link motion-reduce:animate-none" style={{ height: `${6 + i * 2}px`, animationDelay: `${i * 160}ms` }} />
      ))}
    </span>
  );
}

function ProjectChip({ name }: { name: string }) {
  return (
    <span className="inline-flex min-w-0 items-center gap-1 text-[11px] leading-4 text-text-2">
      <span aria-hidden className="grid size-3.5 shrink-0 place-items-center rounded-[4px] bg-hover font-mono text-[9px] leading-none text-text-2 uppercase">
        {name.slice(0, 1)}
      </span>
      <span className="truncate">{name}</span>
    </span>
  );
}

function ThreadRow({ m, project, current, onNavigate, placeText }: { m: Mission; project?: string; current: boolean; onNavigate?: () => void; placeText: string }) {
  const running = isActive(m.status);
  const waiting = m.status === "waiting_for_approval";
  const state = waiting ? "needs your approval" : running ? "working" : m.status === "failed" ? "failed" : m.status === "stopped" ? "stopped" : "";
  return (
    <li>
      <Link
        to={`/threads/${encodeURIComponent(m.id)}`}
        aria-current={current ? "page" : undefined}
        data-sidebar-item=""
        data-testid="thread-row"
        onClick={onNavigate}
        className={cn(
          "flex w-full min-w-0 flex-col gap-0.5 rounded-menu px-2 py-1.5 no-underline hover:bg-hover aria-[current=page]:bg-selected",
          focusRing,
        )}
      >
        <span className="flex min-w-0 items-center gap-2">
          <span className="min-w-0 flex-1 truncate text-body-sm text-text">{m.title}</span>
          {running ? (
            waiting ? (
              <CircleAlert aria-hidden className="size-3.5 shrink-0 text-medium" />
            ) : (
              <RunningMark />
            )
          ) : m.status === "failed" || m.status === "stopped" ? (
            <span className="shrink-0 text-[11px] leading-4 text-medium">{m.status === "failed" ? "Failed" : "Stopped"}</span>
          ) : (
            <time dateTime={m.created_at} className="shrink-0 font-mono text-[11px] leading-4 tabular-nums text-text-2">
              {shortAge(m.created_at)}
            </time>
          )}
          {state && (running || waiting) ? <span className="sr-only">{`, ${state}`}</span> : null}
        </span>
        <span className="flex min-w-0 items-center justify-between gap-2">
          {project ? <ProjectChip name={project} /> : <span />}
          <span className="shrink-0 truncate text-[11px] leading-4 text-text-2">{placeText}</span>
        </span>
      </Link>
    </li>
  );
}

function ThreadsSection({ pathname, onNavigate }: { pathname: string; onNavigate?: () => void }) {
  const navigate = useNavigate();
  const threads = useMissions();
  const projects = useProjects();
  const fixes = useFixes({ status: "pr_opened", limit: 20 });
  const status = useStatus();
  const [query, setQuery] = React.useState("");
  const [searching, setSearching] = React.useState(false);
  const [byProject, setByProject] = usePersistentState<boolean>("kestiro.console.threads.by-project", true);
  const [closed, setClosed] = usePersistentState<string[]>("kestiro.console.threads.closed", []);
  const searchRef = React.useRef<HTMLInputElement>(null);
  const toggle = (id: string) => setClosed(closed.includes(id) ? closed.filter((c) => c !== id) : [...closed, id]);

  const names = new Map(pageItems(projects.data).map((p) => [p.id, p.name]));
  const all = threads.data?.items ?? [];
  const q = query.trim().toLowerCase();
  const list = q ? all.filter((m) => m.title.toLowerCase().includes(q) || (names.get(m.project_id) ?? "").toLowerCase().includes(q)) : all;
  const needsYou = list.filter((m) => m.status === "waiting_for_approval");
  const prs = pageItems(fixes.data).filter((f) => f.pr && f.pr.state === "open");
  const pendingApprovals = status.data?.approvals.pending ?? 0;
  const currentId = pathname.startsWith("/threads/") ? decodeURIComponent(pathname.slice("/threads/".length).split("/")[0] ?? "") : "";
  const place = (m: Mission) => placeWords[(m.runs_on ?? "this_computer") as RunsOn].label;

  const groups: { id: string; label: string; items: Mission[] }[] = [];
  if (byProject && !q) {
    const by = new Map<string, Mission[]>();
    for (const m of list) by.set(m.project_id, [...(by.get(m.project_id) ?? []), m]);
    for (const [pid, items] of by) groups.push({ id: `p:${pid}`, label: names.get(pid) ?? "Project", items });
  } else {
    groups.push({ id: "all", label: q ? "Matching threads" : "Recent", items: list });
  }

  return (
    <section aria-labelledby="sb-threads" className="flex min-h-0 flex-col">
      <div className="flex h-8 shrink-0 items-center gap-0.5 pr-1 pl-2">
        <h2 id="sb-threads" className="sr-only">
          Threads
        </h2>
        <span className="flex-1" />
        <IconButton
          label={searching ? "Close thread search" : "Search threads"}
          icon={searching ? <X /> : <Search />}
          size="sm"
          variant="ghost"
          onClick={() => {
            const next = !searching;
            setSearching(next);
            if (!next) setQuery("");
            else requestAnimationFrame(() => searchRef.current?.focus());
          }}
        />
        <IconButton label="New thread" icon={<Plus />} size="sm" variant="ghost" onClick={() => (navigate(NEW_THREAD_PATH), onNavigate?.())} />
        <DropdownMenu
          align="end"
          trigger={<IconButton label="Thread list options" icon={<MoreHorizontal />} size="sm" variant="ghost" />}
          items={[
            { type: "checkbox", key: "by-project", label: "Group by project", checked: byProject, onCheckedChange: setByProject },
            { type: "separator" },
            { key: "all", label: "All threads", icon: <ListFilter />, onSelect: () => navigate("/threads") },
          ]}
        />
      </div>
      {searching ? (
        <div className="px-2 pb-1.5">
          <Input ref={searchRef} type="search" size="sm" aria-label="Search threads" placeholder="Search threads" value={query} onChange={(e) => setQuery(e.target.value)} />
        </div>
      ) : null}
      <div className="flex flex-col gap-1">
        {needsYou.length > 0 || pendingApprovals > 0 ? (
          <div role="group" aria-labelledby="sb-needs">
            <SectionLabel id="sb-needs" open={!closed.includes("needs")} onToggle={() => toggle("needs")} count={needsYou.length || pendingApprovals}>
              Needs you
            </SectionLabel>
            {!closed.includes("needs") ? (
              <ul className="flex flex-col gap-px">
                {needsYou.map((m) => (
                  <ThreadRow key={m.id} m={m} project={names.get(m.project_id)} current={currentId === m.id} onNavigate={onNavigate} placeText={place(m)} />
                ))}
                {pendingApprovals > needsYou.length ? (
                  <li>
                    <Link
                      to="/approvals"
                      onClick={onNavigate}
                      data-sidebar-item=""
                      className={cn(rowBase, "h-8 text-text-2 hover:bg-hover hover:text-text")}
                    >
                      <CircleAlert aria-hidden className="size-3.5 shrink-0 text-medium" />
                      <span className="truncate">{`${plural(pendingApprovals, "approval")} waiting`}</span>
                    </Link>
                  </li>
                ) : null}
              </ul>
            ) : null}
          </div>
        ) : null}
        {prs.length > 0 ? (
          <div role="group" aria-labelledby="sb-prs">
            <SectionLabel id="sb-prs" open={!closed.includes("prs")} onToggle={() => toggle("prs")} count={prs.length}>
              Pull requests
            </SectionLabel>
            {!closed.includes("prs") ? (
              <ul className="flex flex-col gap-px">
                {prs.map((f) => (
                  <li key={f.id}>
                    <Link to={`/fixes/${encodeURIComponent(f.id)}`} onClick={onNavigate} data-sidebar-item="" className={cn(rowBase, "h-8 text-text hover:bg-hover")}>
                      <GitPullRequest aria-hidden className="size-3.5 shrink-0 text-success" />
                      <span className="min-w-0 flex-1 truncate">{f.finding_title ?? `Fix for ${f.finding_id}`}</span>
                      <span className="shrink-0 font-mono text-[11px] text-text-3">#{f.pr!.number}</span>
                    </Link>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        ) : null}
        {all.length === 0 && !threads.isPending ? (
          <p className="px-2 py-2 text-label text-text-3">
            No threads yet.{" "}
            <Link to={NEW_THREAD_PATH} onClick={onNavigate} className="text-link underline underline-offset-2">
              Start one
            </Link>
          </p>
        ) : null}
        {q && list.length === 0 ? <p className="px-2 py-2 text-label text-text-3">No thread matches “{query}”.</p> : null}
        {groups.map((g) =>
          g.items.length === 0 ? null : (
            <div key={g.id} role="group" aria-labelledby={`sb-${g.id}`}>
              <SectionLabel id={`sb-${g.id}`} open={!closed.includes(g.id)} onToggle={() => toggle(g.id)} count={g.items.length}>
                {g.label}
              </SectionLabel>
              {!closed.includes(g.id) ? (
                <ul className="flex flex-col gap-px">
                  {g.items.map((m) => (
                    <ThreadRow key={m.id} m={m} project={byProject && !q ? undefined : names.get(m.project_id)} current={currentId === m.id} onNavigate={onNavigate} placeText={place(m)} />
                  ))}
                </ul>
              ) : null}
            </div>
          ),
        )}
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------------------------ agents */

const agentDot: Record<Agent["status"], string> = { live: "bg-success shadow-glow-live", idle: "bg-text-3", stopped: "bg-critical", offline: "bg-text-3 opacity-50" };
const agentWords: Record<Agent["status"], string> = { live: "Live", idle: "Idle", stopped: "Stopped", offline: "Offline" };

function AgentsSection({ onNavigate }: { onNavigate?: () => void }) {
  const agents = useAgents();
  const list = pageItems(agents.data);
  return (
    <section aria-labelledby="sb-agents" className="flex flex-col">
      <div className="flex h-8 items-center pr-1 pl-2">
        <h2 id="sb-agents" className="sr-only">
          Agents
        </h2>
        <span className="flex-1" />
        <Link to="/agents" onClick={onNavigate} className={cn("rounded-menu px-1.5 text-label text-text-2 no-underline hover:text-text", focusRing)}>
          All agents
        </Link>
      </div>
      {list.length === 0 && !agents.isPending ? (
        <p className="px-2 py-2 text-label text-text-3">No agents yet. Guard lists coding agents and tools here once their hooks are installed.</p>
      ) : (
        <ul className="flex flex-col gap-px">
          {list.map((a) => (
            <li key={a.id}>
              <Link
                to={`/agents/${encodeURIComponent(a.id)}`}
                onClick={onNavigate}
                data-sidebar-item=""
                className={cn("flex min-w-0 flex-col gap-0.5 rounded-menu px-2 py-1.5 no-underline hover:bg-hover", focusRing)}
              >
                <span className="flex min-w-0 items-center gap-2">
                  <Bot aria-hidden className="size-3.5 shrink-0 text-text-2" />
                  <span className="min-w-0 flex-1 truncate text-body-sm text-text">{a.name}</span>
                  {a.last_seen_at ? <span className="shrink-0 font-mono text-[11px] text-text-3">{shortAge(a.last_seen_at)}</span> : null}
                </span>
                <span className="flex items-center gap-1.5 pl-5.5 text-[11px] leading-4 text-text-3">
                  <span aria-hidden className={cn("size-1.5 rounded-pill", agentDot[a.status])} />
                  {agentWords[a.status]}
                  {a.guarded ? " · Guarded" : " · Not guarded"}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------------------------ footer */

const placeIcon: Record<RunsOn, React.ReactNode> = { this_computer: <Laptop />, kestiro_cloud: <Cloud />, repository: <GitBranch /> };

/** Footer: where the engine runs and where new threads go by default, with the switcher. */
export function PlaceSwitcher({ connected, onNavigate }: { connected: boolean; onNavigate?: () => void }) {
  const status = useStatus();
  const projectId = status.data?.project?.id;
  const locations = useRunLocations(projectId);
  const [place, setPlace] = useDefaultPlace();
  const items = withFallback(locations.data?.items);
  const label = placeLabel(place, items);
  return (
    <div className="flex items-center gap-1">
      <DropdownMenu
        side="top"
        align="start"
        width={300}
        trigger={
          <button
            type="button"
            className={cn("flex min-w-0 flex-1 cursor-pointer items-center gap-2 rounded-menu px-1.5 py-1 text-left hover:bg-hover", focusRing)}
          >
            <span aria-hidden className="relative grid size-7 shrink-0 place-items-center rounded-control bg-hover text-[12px] font-semibold text-text">
              {placeWords[place].short.slice(0, 1)}
              <span className={cn("absolute -right-0.5 -bottom-0.5 size-2 rounded-pill ring-2 ring-[var(--ws-sidebar)]", connected ? "bg-success" : "animate-k-pulse bg-medium")} />
            </span>
            <span className="flex min-w-0 flex-1 flex-col">
              <span className="truncate text-body-sm font-medium text-text">{placeWords[place].short}</span>
              <span className="truncate text-[11px] leading-4 text-text-3">{label}</span>
              <span className="sr-only">{`, where new threads run. ${connected ? "Kestiro is running." : "Connecting to Kestiro."} Change`}</span>
            </span>
            <ChevronsUpDown aria-hidden className="size-3.5 shrink-0 text-text-3" />
          </button>
        }
        items={[
          { type: "label", label: "New threads run on" },
          ...(items.length
            ? items.map((l) => ({
                key: l.id,
                label: l.id === "repository" && l.repository ? placeLabel("repository", items) : l.label,
                icon: l.id === place ? <Check /> : placeIcon[l.id],
                description: l.available ? l.code_goes : undefined,
                disabled: !l.available,
                disabledReason: l.reason,
                onSelect: () => setPlace(l.id),
              }))
            : [{ key: "loading", label: "This computer", icon: <Check />, description: "Checking the other places…", onSelect: () => setPlace("this_computer") }]),
          { type: "separator" as const },
          { key: "computers", label: "Manage computers", icon: <Laptop />, href: "/computers", onSelect: onNavigate },
          { key: "settings", label: "Settings", icon: <Settings />, href: "/settings", onSelect: onNavigate },
        ]}
      />
    </div>
  );
}

/* ----------------------------------------------------------------------------------- sidebar */

export interface SidebarProps {
  pathname: string;
  connected: boolean;
  /** Close the sheet after a link is followed (tablet and phone). */
  onNavigate?: () => void;
  /** Hide the sidebar (desktop). */
  onCollapse?: () => void;
  onSearch: () => void;
  label?: string;
  /** Inside the menu sheet: the sheet has its own header, so the brand row is left out. */
  inSheet?: boolean;
}

export function Sidebar({ pathname, connected, onNavigate, onCollapse, onSearch, label = "Main", inSheet }: SidebarProps) {
  const status = useStatus();
  const s = status.data;
  const pins = usePins("console");
  const [moreOpen, setMoreOpen] = usePersistentState<boolean>("kestiro.console.more", false);
  const [list, setList] = usePersistentState<"threads" | "agents">("kestiro.console.sidebar-list", "threads");
  const primary = primaryRoutes();
  const primaryIds = new Set(primary.map((r) => r.id));
  // Threads live in the list below (and New thread above), so they are not repeated under More.
  const rest = routeMeta.filter((r) => !primaryIds.has(r.id) && r.group !== "settings" && r.id !== "threads");
  const moreCurrent = rest.some((r) => isCurrent(r, pathname));
  const moreShown = moreOpen || moreCurrent;
  const newThreadCurrent = pathname === NEW_THREAD_PATH;
  const moreCount = rest.reduce((n, r) => n + (countFor(r.id, s)?.tone === "medium" ? (countFor(r.id, s)?.n ?? 0) : 0), 0);

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className={cn("flex h-12 shrink-0 items-center gap-1 pr-2 pl-3", inSheet && "hidden")}>
        <Link to="/findings" onClick={onNavigate} aria-label="Kestiro, go to Findings" className={cn("mr-auto inline-flex rounded-control", focusRing)}>
          <KestiroLogo variant="lockup" size={20} />
        </Link>
        {onCollapse ? <IconButton label="Hide the sidebar" icon={<PanelLeftClose />} size="sm" variant="ghost" shortcut="mod+b" onClick={onCollapse} /> : null}
      </div>
      <div className={cn("shrink-0 px-2 pb-2", inSheet && "pt-2")}>
        <SearchRow onSearch={onSearch} />
      </div>
      <nav aria-label={label} onKeyDown={onListKeyDown} className="flex min-h-0 flex-1 flex-col overflow-y-auto overscroll-contain px-2 pb-2">
        <div role="group" aria-label="Go to" className="flex flex-col gap-px">
          <Link
            to={NEW_THREAD_PATH}
            onClick={onNavigate}
            aria-current={newThreadCurrent ? "page" : undefined}
            data-sidebar-item=""
            onMouseEnter={() => preloadPage("threads")}
            className={cn(rowBase, "h-8 text-text-2 hover:bg-hover hover:text-text aria-[current=page]:bg-selected aria-[current=page]:text-text")}
          >
            <SquarePen aria-hidden className="size-4 shrink-0" />
            <span className="flex-1 truncate">New thread</span>
          </Link>
          {primary.map((r) => (
            <NavLink key={r.id} route={r} current={isCurrent(r, pathname)} count={countFor(r.id, s)} onNavigate={onNavigate} />
          ))}
        </div>
        {pins.pins.length > 0 ? (
          <div role="group" aria-labelledby="sb-pinned" className="mt-2 flex flex-col gap-px">
            <SectionLabel id="sb-pinned">Pinned</SectionLabel>
            {pins.pins.map((p) => {
              const r = routeMeta.find((x) => x.id === p.id);
              return r ? (
                <NavLink key={p.id} route={r} current={isCurrent(r, pathname)} onNavigate={onNavigate} label={p.label} />
              ) : (
                <Link key={p.id} to={p.href} onClick={onNavigate} data-sidebar-item="" className={cn(rowBase, "h-8 text-text-2 hover:bg-hover")}>
                  <PinIcon aria-hidden className="size-4" />
                  <span className="truncate">{p.label}</span>
                </Link>
              );
            })}
          </div>
        ) : null}
        <div className="mt-1">
          <button
            type="button"
            aria-expanded={moreShown}
            aria-controls="sb-more"
            onClick={() => setMoreOpen(!moreShown)}
            className={cn(rowBase, "h-8 cursor-pointer text-text-2 hover:bg-hover hover:text-text")}
          >
            <MoreHorizontal aria-hidden className="size-4 shrink-0" />
            <span className="flex-1 truncate text-left">More</span>
            {moreCount > 0 && !moreShown ? (
              <span className="rounded-pill bg-medium-bg px-1.5 font-mono text-[11px] leading-4 text-medium">
                {moreCount}
                <span className="sr-only"> waiting</span>
              </span>
            ) : null}
            <ChevronDown aria-hidden className={cn("size-3.5 transition-transform duration-120", !moreShown && "-rotate-90")} />
          </button>
          {moreShown ? (
            <div id="sb-more" className="flex flex-col gap-1 pb-1 pl-2">
              {navGroups
                .filter((g) => g.placement !== "footer")
                .map((g) => {
                  const items = rest.filter((r) => r.group === g.id);
                  if (!items.length) return null;
                  return (
                    <div key={g.id} role="group" aria-label={g.label ?? "General"} className="flex flex-col gap-px">
                      {g.label ? <SectionLabel id={`sb-g-${g.id}`}>{g.label}</SectionLabel> : null}
                      {items.map((r) => (
                        <NavLink key={r.id} route={r} current={isCurrent(r, pathname)} count={countFor(r.id, s)} onNavigate={onNavigate} />
                      ))}
                    </div>
                  );
                })}
            </div>
          ) : null}
        </div>

        <div className="mt-3 mb-1 grid grid-cols-2 gap-0.5 rounded-control bg-hover p-0.5" role="group" aria-label="Show in the list">
          {(["agents", "threads"] as const).map((k) => (
            <button
              key={k}
              type="button"
              aria-pressed={list === k}
              onClick={() => setList(k)}
              className={cn(
                "h-7 cursor-pointer rounded-[6px] text-label font-medium text-text-2 hover:text-text aria-pressed:bg-[var(--ws-surface)] aria-pressed:text-text aria-pressed:shadow-[0_1px_0_var(--k-border-2)]",
                focusRing,
              )}
            >
              {k === "agents" ? "Agents" : "Threads"}
            </button>
          ))}
        </div>
        {list === "threads" ? <ThreadsSection pathname={pathname} onNavigate={onNavigate} /> : <AgentsSection onNavigate={onNavigate} />}
      </nav>
      <div className="shrink-0 border-t border-border-1 p-2">
        <div className="flex items-center gap-1">
          <div className="min-w-0 flex-1">
            <PlaceSwitcher connected={connected} onNavigate={onNavigate} />
          </div>
          <Tooltip content="Settings">
            <Link
              to={hrefFor(routeById("settings"))}
              onClick={onNavigate}
              aria-label="Settings"
              aria-current={isCurrent(routeById("settings"), pathname) ? "page" : undefined}
              className={cn("grid size-8 place-items-center rounded-control text-text-2 hover:bg-hover hover:text-text aria-[current=page]:bg-selected", focusRing)}
            >
              <Settings aria-hidden className="size-4" />
            </Link>
          </Tooltip>
        </div>
      </div>
    </div>
  );
}
