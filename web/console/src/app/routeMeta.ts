import type { LucideIcon } from "lucide-react";
import {
  Activity,
  BellRing,
  BookOpenCheck,
  CalendarClock,
  ClipboardCheck,
  Cloud,
  Crosshair,
  FlaskConical,
  MessagesSquare,
  Brain,
  MonitorSmartphone,
  Puzzle,
  FileText,
  Flame,
  Gauge,
  Globe,
  HeartHandshake,
  History,
  LayoutGrid,
  ListChecks,
  Radar,
  Settings,
  ShieldAlert,
  Wrench,
  Bot,
} from "lucide-react";

/**
 * The console's pages, in one list. The nav rail, the phone bottom bar, the command palette and
 * the "g then letter" shortcuts are all generated from it. To add a page: add an entry here, add
 * its module to `routeModules` in routes.tsx, and create src/features/<area>/<Name>Page.tsx.
 */
export type NavGroupId = "overview" | "find" | "protect" | "respond" | "automate" | "settings";

/** Rail groups in order. "settings" sits in the rail footer. */
export const navGroups: { id: NavGroupId; label?: string; placement?: "footer" }[] = [
  { id: "overview" },
  { id: "find", label: "Find and fix" },
  { id: "protect", label: "Protect" },
  { id: "respond", label: "Respond" },
  { id: "automate", label: "Automate" },
  { id: "settings", placement: "footer" },
];

export type RouteId =
  | "overview"
  | "findings"
  | "scans"
  | "fixes"
  | "live-tests"
  | "disclosure"
  | "reports"
  | "agents"
  | "approvals"
  | "recovery"
  | "runtime"
  | "assets"
  | "accounts"
  | "incidents"
  | "coverage"
  | "protection-tests"
  | "threads"
  | "memory"
  | "fix-memory"
  | "computers"
  | "scheduled-jobs"
  | "skills"
  | "extensions"
  | "model-tests"
  | "settings";

export interface RouteMeta {
  id: RouteId;
  /** URL path without leading slash; "" is the index. Sub-pages live under `${path}/*`. */
  path: string;
  title: string;
  /** One line under the page title. */
  description: string;
  group: NavGroupId;
  icon: LucideIcon;
  /** Registry syntax: "g f" means press g, then f. */
  shortcut: string;
  keywords?: string[];
  /** The terminal command that shows the same information (empty states). */
  command?: string;
  /** In the phone bottom bar (up to 4). */
  mobile?: boolean;
  /**
   * In the sidebar's top list (New thread, Findings, Skills, Memory, Computers, Extensions), in
   * this order. Everything else sits under "More", grouped by `group`.
   */
  primary?: number;
}

export const routeMeta: RouteMeta[] = [
  {
    id: "overview",
    path: "overview",
    title: "Overview",
    description: "What Kestiro is doing on this computer, what needs you, and what to do next.",
    group: "overview",
    icon: LayoutGrid,
    shortcut: "g o",
    keywords: ["home", "status", "dashboard"],
    mobile: true,
  },
  {
    id: "findings",
    path: "findings",
    title: "Findings",
    description: "Security problems in your code and setup, with proof when Kestiro could reproduce them.",
    group: "find",
    icon: ShieldAlert,
    shortcut: "g f",
    keywords: ["issues", "vulnerabilities", "bugs"],
    command: "kestiro findings list",
    mobile: true,
    primary: 1,
  },
  {
    id: "scans",
    path: "scans",
    title: "Scans",
    description: "Start a scan with a budget, follow it live, and see what earlier scans found.",
    group: "find",
    icon: Radar,
    shortcut: "g n",
    keywords: ["scan", "run", "check", "budget", "cost"],
    command: "kestiro scan .",
  },
  {
    id: "fixes",
    path: "fixes",
    title: "Fixes",
    description: "Fix candidates for findings, their test results and pull requests.",
    group: "find",
    icon: Wrench,
    shortcut: "g x",
    keywords: ["patches", "pull requests", "pr"],
    command: "kestiro fix --help",
  },
  {
    id: "live-tests",
    path: "live-tests",
    title: "Live tests",
    description: "Test a verified web app or API for real attacks, see the attack map, and play back the proof.",
    group: "find",
    icon: Crosshair,
    shortcut: "g v",
    keywords: ["pentest", "attack map", "web", "api", "dast", "live"],
    command: "kestiro pentest --help",
  },
  {
    id: "disclosure",
    path: "disclosure",
    title: "Disclosure",
    description: "Find flaws in open-source projects and bug bounty programmes, prove them, and report them yourself.",
    group: "find",
    icon: HeartHandshake,
    shortcut: "g d",
    keywords: ["bug bounty", "report", "cve", "open source", "maintainer", "programme", "hackerone"],
    command: "kestiro disclose",
  },
  {
    id: "reports",
    path: "reports",
    title: "Reports",
    description: "Reports of your findings to download and share.",
    group: "find",
    icon: FileText,
    shortcut: "g r",
    keywords: ["pdf", "export", "sarif", "evidence"],
    command: "kestiro report --help",
  },
  {
    id: "agents",
    path: "agents",
    title: "Agents",
    description: "AI agents Guard watches, their policies, sessions and every action.",
    group: "protect",
    icon: Bot,
    shortcut: "g a",
    keywords: ["guard", "policies", "sessions", "mcp", "coding agents"],
    command: "kestiro guard --help",
    mobile: true,
  },
  {
    id: "approvals",
    path: "approvals",
    title: "Approvals",
    description: "Actions waiting for a person. Anything not decided in time is denied.",
    group: "protect",
    icon: ClipboardCheck,
    shortcut: "g p",
    keywords: ["pending", "approve", "deny", "decide"],
    command: "kestiro guard --help",
    mobile: true,
  },
  {
    id: "recovery",
    path: "recovery",
    title: "Recovery",
    description: "Undo what an agent changed, and make sure you can get back to work after an attack or a mistake.",
    group: "protect",
    icon: History,
    shortcut: "g u",
    keywords: ["undo", "restore", "roll back", "backup", "ransomware", "payments", "orders", "stripe", "wordpress", "shopify", "data quality"],
    command: "kestiro recover --help",
  },
  {
    id: "runtime",
    path: "runtime",
    title: "Runtime monitoring",
    description: "Live events from Guard, scans and the sensors on your systems.",
    group: "protect",
    icon: Activity,
    shortcut: "g m",
    keywords: ["events", "live", "stream", "alerts"],
    command: "kestiro watch --help",
  },
  {
    id: "assets",
    path: "assets",
    title: "Assets",
    description: "Domains, hosts and systems you own. Kestiro tests nothing that is not here and verified.",
    group: "protect",
    icon: Globe,
    shortcut: "g t",
    keywords: ["targets", "domains", "scope", "verify"],
    command: "kestiro assets list",
  },
  {
    id: "accounts",
    path: "accounts",
    title: "Accounts",
    description: "Cloud accounts, sign-in directories, GitHub and databases: what is open, who can reach it and which companies have access.",
    group: "protect",
    icon: Cloud,
    shortcut: "g z",
    keywords: ["cloud", "aws", "google cloud", "azure", "entra", "okta", "github", "database", "identity", "people", "suppliers", "vendors", "sensitive data", "attack paths"],
    command: "kestiro accounts list",
  },
  {
    id: "incidents",
    path: "incidents",
    title: "Incidents",
    description: "What happened, in order, and the notification deadlines that apply.",
    group: "respond",
    icon: Flame,
    shortcut: "g i",
    keywords: ["timeline", "deadlines", "breach"],
    command: "kestiro incident --help",
  },
  {
    id: "coverage",
    path: "coverage",
    title: "Coverage",
    description: "The twelve areas Kestiro protects, what covers each one, and how to close gaps.",
    group: "respond",
    icon: Gauge,
    shortcut: "g c",
    keywords: ["controls", "playbooks", "protection map"],
    command: "kestiro coverage --help",
  },
  {
    id: "protection-tests",
    path: "protection-tests",
    title: "Protection tests",
    description: "Harmless tests that show whether your protection notices and stops an attack.",
    group: "protect",
    icon: ListChecks,
    shortcut: "g b",
    keywords: ["control validation", "wrong alarms", "limits", "simulation", "mitre"],
    command: "kestiro coverage test --help",
  },
  {
    id: "model-tests",
    path: "model-tests",
    title: "Model tests",
    description: "Test your AI agents against attacks such as prompt injection, and see what they did.",
    group: "protect",
    icon: FlaskConical,
    shortcut: "g y",
    keywords: ["red team", "prompt injection", "attack", "jailbreak", "agent test"],
  },
  {
    id: "threads",
    path: "threads",
    title: "Threads",
    description: "Ask Kestiro to do a security job in plain words and follow every step.",
    group: "automate",
    icon: MessagesSquare,
    shortcut: "g k",
    keywords: ["ask", "job", "chat", "conversation", "new thread", "agent"],
    command: "kestiro threads list",
    mobile: true,
  },
  {
    id: "scheduled-jobs",
    path: "scheduled-jobs",
    title: "Scheduled jobs",
    description: "Jobs that run on a schedule or when something happens, within a budget you set.",
    group: "automate",
    icon: CalendarClock,
    shortcut: "g j",
    keywords: ["schedule", "cron", "trigger", "watch", "recurring"],
  },
  {
    id: "skills",
    path: "skills",
    title: "Skills",
    description: "Know-how Kestiro can load for a job: a framework, a kind of bug, a review style.",
    group: "automate",
    icon: BookOpenCheck,
    shortcut: "g l",
    keywords: ["knowledge", "playbook", "technique"],
    primary: 2,
  },
  {
    id: "memory",
    path: "memory",
    title: "Memory",
    description: "What threads can look up: your project's code, its findings and folders of notes you add.",
    group: "automate",
    icon: Brain,
    shortcut: "g h",
    keywords: ["knowledge", "sources", "documents", "index", "retrieval", "notes"],
    command: "kestiro knowledge sources",
    primary: 3,
  },
  {
    id: "fix-memory",
    path: "fix-memory",
    title: "Fix memory",
    description: "How earlier findings on this computer were fixed, so a similar finding can use that work.",
    group: "find",
    icon: Brain,
    shortcut: "g q",
    keywords: ["learned", "earlier fixes", "reuse", "patch", "memory"],
    command: "kestiro memory list",
  },
  {
    id: "computers",
    path: "computers",
    title: "Computers",
    description: "Where threads run: this computer, Kestiro Cloud or a GitHub repository, and where code goes for each.",
    group: "automate",
    icon: MonitorSmartphone,
    shortcut: "g w",
    keywords: ["where it runs", "cloud", "isolated", "repository", "github", "machines", "run location"],
    primary: 4,
  },
  {
    id: "extensions",
    path: "extensions",
    title: "Extensions",
    description: "Tools and services Kestiro can use, with every call checked by Guard.",
    group: "automate",
    icon: Puzzle,
    shortcut: "g e",
    keywords: ["connectors", "integrations", "tools", "plugins"],
    primary: 5,
  },
  {
    id: "settings",
    path: "settings",
    title: "Settings",
    description: "Models, budgets, automation levels, notifications, sound and theme.",
    group: "settings",
    icon: Settings,
    shortcut: "g s",
    keywords: ["preferences", "models", "budget", "automation", "theme", "sound"],
    command: "kestiro config get",
  },
];

export function routeById(id: RouteId): RouteMeta {
  const r = routeMeta.find((m) => m.id === id);
  if (!r) throw new Error(`unknown route ${id}`);
  return r;
}

export function hrefFor(route: RouteMeta): string {
  return `/${route.path}`;
}

/** The view people land on (the founder's brief: Findings first). */
export const HOME_PATH = "/findings";
/** Starts a new thread. */
export const NEW_THREAD_PATH = "/threads/new";

/** Sidebar top list, in order (New thread is drawn before these). */
export function primaryRoutes(): RouteMeta[] {
  return routeMeta.filter((r) => r.primary !== undefined).sort((a, b) => a.primary! - b.primary!);
}

/** The Stop agents view (phone first, UI-016). Not in the rail: the kill switch is there already. */
export const STOP_PATH = "/stop";
export const StopIcon = BellRing;
