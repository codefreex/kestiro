import * as React from "react";
import {
  Bot,
  CheckSquare,
  FileText,
  FolderGit2,
  LayoutGrid,
  MoreHorizontal,
  Plus,
  Search as SearchIcon,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Undo2,
} from "lucide-react";
import {
  AppShell,
  ApprovalCard,
  AutonomyPicker,
  type AutonomyMode,
  Avatar,
  Badge,
  Banner,
  BillingPeriodToggle,
  Breadcrumbs,
  Button,
  Card,
  CardFooter,
  CardHeader,
  Checkbox,
  CodeBlock,
  CommandPalette,
  ConfirmDialog,
  DataTable,
  Dialog,
  DiffViewer,
  DropdownMenu,
  EmptyState,
  EnvironmentBadge,
  ErrorState,
  Field,
  FilterBar,
  IconButton,
  Input,
  KestiroGlyph,
  KestiroLogo,
  KestiroMark,
  KestiroWordmark,
  KillSwitch,
  StopAgentsButton,
  LoadingState,
  OfflineBanner,
  PageHeader,
  Pagination,
  PermissionGate,
  PlanCard,
  ProofLabel,
  RadioGroup,
  ReadOnlyBanner,
  Select,
  SeverityBadge,
  Sheet,
  ShortcutHelp,
  ShortcutKeys,
  Skeleton,
  SkeletonText,
  Stat,
  StatusPill,
  Stepper,
  Switch,
  Tabs,
  Textarea,
  ToastProvider,
  Tooltip,
  UsageMeter,
  parseFilterQuery,
  useShortcut,
  useTheme,
  useToast,
  type BillingPeriod,
  type CommandItem,
  type DataTableColumn,
  type Filter,
  type NavGroup,
  type Proof,
  type Severity,
} from "../src/index";
import { colors, colorTokenNames, typeScale, type ThemeName } from "../src/tokens/tokens";

type Width = 1440 | 390;

const ShowcaseContext = React.createContext<{ openPalette: () => void; openHelp: () => void }>({
  openPalette: () => {},
  openHelp: () => {},
});

function Frames({ id, title, note, children, height }: { id: string; title: string; note?: string; children: (theme: ThemeName, width: Width) => React.ReactNode; height?: number }) {
  const { width, fit } = React.useContext(LayoutContext);
  return (
    <section id={id} aria-labelledby={`${id}-h`} className="flex scroll-mt-16 flex-col gap-3">
      <div>
        <h2 id={`${id}-h`} className="text-heading text-text">
          {title}
        </h2>
        {note ? <p className="text-body-sm text-text-2">{note}</p> : null}
      </div>
      <div className="flex gap-4 overflow-x-auto pb-2">
        {(["dark", "light"] as const).map((theme) => (
          <Scaled key={theme} scale={fit && width === 1440 ? 0.5 : 1}>
            <p className="mb-1 text-label text-text-2">
              {theme === "dark" ? "Midnight slate (dark)" : "Ink and paper (light)"} · {width}px
            </p>
            <div
              data-theme={theme}
              className="overflow-hidden rounded-panel border border-border-2 bg-bg p-5 text-text"
              style={{ width, height, colorScheme: theme }}
            >
              {children(theme, width)}
            </div>
          </Scaled>
        ))}
      </div>
    </section>
  );
}

/**
 * Scales a frame down with a transform (not CSS zoom), so components that measure their own
 * width (AppShell) still see the real frame width.
 */
function Scaled({ scale, children }: { scale: number; children: React.ReactNode }) {
  const inner = React.useRef<HTMLDivElement>(null);
  const [size, setSize] = React.useState<{ w: number; h: number } | null>(null);
  React.useLayoutEffect(() => {
    const el = inner.current;
    if (!el || scale === 1) return;
    const measure = () => setSize({ w: el.offsetWidth, h: el.offsetHeight });
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [scale]);
  if (scale === 1) return <div className="shrink-0">{children}</div>;
  return (
    <div className="shrink-0 overflow-hidden" style={size ? { width: size.w * scale, height: size.h * scale } : undefined}>
      <div ref={inner} className="w-max origin-top-left" style={{ transform: `scale(${scale})` }}>
        {children}
      </div>
    </div>
  );
}

const LayoutContext = React.createContext<{ width: Width; fit: boolean }>({ width: 1440, fit: true });

const navGroups: NavGroup[] = [
  {
    id: "main",
    items: [
      { id: "home", label: "Home", icon: <LayoutGrid />, href: "#home", current: true },
      { id: "findings", label: "Findings", icon: <ShieldAlert />, href: "#findings", count: "3 crit", countTone: "critical" },
      { id: "agents", label: "Agents", icon: <Bot />, href: "#agents", count: "7 live" },
      { id: "approvals", label: "Approvals", icon: <CheckSquare />, href: "#approvals", count: 3, countTone: "medium" },
      { id: "recovery", label: "Recovery", icon: <Undo2 />, href: "#recovery" },
    ],
  },
  {
    id: "missions",
    label: "Missions",
    items: [
      { id: "m1", label: "Webhook signatures", icon: <StatusDot tone="success" />, href: "#m1", count: "PR #41" },
      { id: "m2", label: "Refund rewind", icon: <StatusDot tone="medium" />, href: "#m2", count: "approve" },
    ],
  },
  { id: "ws", label: "Workspace", items: [{ id: "settings", label: "Settings", icon: <Settings />, href: "#settings" }] },
];

function StatusDot({ tone }: { tone: "success" | "medium" }) {
  return <span className={tone === "success" ? "block size-2 rounded-pill bg-success" : "block size-2 rounded-pill bg-medium"} />;
}

interface FindingRow {
  id: string;
  n: number;
  title: string;
  severity: Severity;
  proof: Proof;
  repo: string;
  age: number;
}

const severities: Severity[] = ["critical", "high", "medium", "low", "info"];
const proofs: Proof[] = ["verified", "likely", "lead"];
const titles = [
  "SQL injection in /refunds",
  "Webhook signature not checked",
  "Open redirect after sign-in",
  "Secret in build log",
  "Missing rate limit on /login",
  "Outdated package with a known flaw",
];
const repos = ["payments-api", "web-app", "billing-worker", "auth-service"];

function makeRows(n: number): FindingRow[] {
  return Array.from({ length: n }, (_, i) => ({
    id: `row-${i}`,
    n: i + 1,
    title: titles[i % titles.length]!,
    severity: severities[(i * 7) % severities.length]!,
    proof: proofs[(i * 5) % proofs.length]!,
    repo: repos[(i * 3) % repos.length]!,
    age: (i * 13) % 90,
  }));
}

const findingColumns: DataTableColumn<FindingRow>[] = [
  { id: "title", header: "Finding", cell: (r) => <span className="truncate">{`Finding ${r.n}: ${r.title}`}</span>, sortValue: (r) => r.title, width: "40%" },
  { id: "severity", header: "Severity", cell: (r) => <SeverityBadge severity={r.severity} />, sortValue: (r) => severities.indexOf(r.severity), width: 120 },
  { id: "proof", header: "Proof", cell: (r) => <ProofLabel proof={r.proof} />, sortValue: (r) => proofs.indexOf(r.proof), width: 110 },
  { id: "repo", header: "Repository", cell: (r) => r.repo, mono: true, sortValue: (r) => r.repo },
  { id: "age", header: "Age", cell: (r) => `${r.age} d`, sortValue: (r) => r.age, align: "right", width: 80 },
];

const diffSample = `diff --git a/src/refunds.ts b/src/refunds.ts
--- a/src/refunds.ts
+++ b/src/refunds.ts
@@ -10,18 +10,18 @@ export async function refund(id: string) {
 import { db } from "./db";
-  const rows = await db.query("SELECT * FROM orders WHERE id=" + id);
+  const rows = await db.query("SELECT * FROM orders WHERE id=$1", [id]);
   if (rows.length === 0) throw new NotFound(id);
   const order = rows[0];
   const amount = order.total;
   const currency = order.currency;
   const customer = order.customer_id;
   const reason = "requested_by_customer";
   const meta = { order: id };
   const key = idempotencyKey(id);
   log.info("refund", { id });
-  return stripe.refunds.create({ amount, currency });
+  return stripe.refunds.create({ amount, currency }, { idempotencyKey: key });
 }
`;

function ToastDemo() {
  const toast = useToast();
  return (
    <div className="flex flex-wrap gap-2">
      <Button onClick={() => toast.success("Archived 3 findings", { undo: () => {}, undoneTitle: "Restored 3 findings" })}>Archive 3 findings</Button>
      <Button onClick={() => toast.show({ title: "Opened PR #41", description: "payments-api · fix/sql-injection" })}>Open fix PR</Button>
      <Button
        onClick={() =>
          toast.error("Could not open PR #41", {
            description: "Your patch is saved. Reconnect GitHub, then try again.",
            action: { label: "Reconnect", onClick: () => {} },
          })
        }
      >
        Show an error toast
      </Button>
    </div>
  );
}

function OverlayDemo() {
  const [dialog, setDialog] = React.useState(false);
  const [confirm, setConfirm] = React.useState(false);
  const [sheet, setSheet] = React.useState(false);
  const { openPalette, openHelp } = React.useContext(ShowcaseContext);
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Button onClick={() => setDialog(true)}>Rename workspace</Button>
      <Button variant="danger" onClick={() => setConfirm(true)}>
        Delete workspace
      </Button>
      <Button onClick={() => setSheet(true)}>Open finding details</Button>
      <DropdownMenu
        trigger={<IconButton label="More actions" icon={<MoreHorizontal />} variant="secondary" noTooltip />}
        items={[
          { type: "label", label: "Finding 12" },
          { label: "Open fix PR", shortcut: "mod+enter", onSelect: () => {} },
          { label: "Copy link", onSelect: () => {} },
          { type: "separator" },
          { label: "Mark not reproduced", description: "Moves it out of the open list" },
          { label: "Delete evidence", danger: true, disabled: true, disabledReason: "Owners can do this" },
        ]}
      />
      <Tooltip content="Search everything" shortcut="mod+k">
        <Button icon={<SearchIcon aria-hidden />} onClick={openPalette}>
          Search
        </Button>
      </Tooltip>
      <Button variant="ghost" onClick={openHelp}>
        Keyboard shortcuts
      </Button>
      <Dialog
        open={dialog}
        onOpenChange={setDialog}
        title="Rename workspace"
        description="Everyone in the workspace sees the new name."
        footer={
          <>
            <Button variant="ghost" onClick={() => setDialog(false)}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => setDialog(false)}>
              Rename workspace
            </Button>
          </>
        }
      >
        <Field label="Workspace name">
          <Input defaultValue="acme-prod" />
        </Field>
      </Dialog>
      <ConfirmDialog
        open={confirm}
        onOpenChange={setConfirm}
        title="Delete workspace acme-prod?"
        description="Findings, proofs, policies and settings are removed for everyone."
        undoNote="This cannot be undone."
        confirmText="acme-prod"
        confirmLabel="Delete workspace"
        confirmingLabel="Deleting…"
        onConfirm={() => new Promise((r) => setTimeout(r, 800))}
      />
      <Sheet open={sheet} onOpenChange={setSheet} title="Finding 12: SQL injection in /refunds" footer={<Button variant="primary">Open fix PR</Button>}>
        <div className="flex flex-col gap-3">
          <div className="flex gap-2">
            <SeverityBadge severity="critical" />
            <ProofLabel proof="verified" />
          </div>
          <p className="text-body text-text-2">The order id goes straight into the query. The proof sent a crafted id and read another customer's order.</p>
          <CodeBlock code={`curl "https://staging.example/refunds?id=1%20OR%201=1"`} language="shell" compact />
        </div>
      </Sheet>
    </div>
  );
}

function TableDemo({ width }: { width: Width }) {
  const [filters, setFilters] = React.useState<Filter[]>(() => parseFilterQuery("severity:critical -label:lead"));
  const [density, setDensity] = React.useState<"comfortable" | "compact">("comfortable");
  const rows = React.useMemo(() => makeRows(10_000), []);
  const toast = useToast();
  return (
    <div className="flex flex-col gap-3">
      <FilterBar
        filters={filters}
        onFiltersChange={setFilters}
        views={[
          { id: "mine", name: "My criticals" },
          { id: "team", name: "Payments team", note: "Shared with the team" },
        ]}
        activeViewId="mine"
        onViewChange={() => {}}
        onSaveView={() => {}}
        density={density}
        onDensityChange={setDensity}
        onClear={(prev) => toast.show({ title: "Cleared filters", undo: () => setFilters(prev), undoneTitle: "Restored filters" })}
      />
      <DataTable
        aria-label="Findings (10,000 rows, sample data)"
        rows={rows}
        columns={width === 390 ? findingColumns.slice(0, 2) : findingColumns}
        getRowId={(r) => r.id}
        selectable
        rowLabel={(r) => `Select finding ${r.n}`}
        density={density}
        height={360}
        onRowOpen={() => {}}
        bulkActions={(sel) => (
          <>
            <Button size="sm" variant="primary">
              Fix {sel.length} selected
            </Button>
            <Button size="sm">Export</Button>
          </>
        )}
      />
      <Pagination prevCursor={null} nextCursor="c2" onPageChange={() => {}} summary="Showing 1–10,000 of 10,000" />
    </div>
  );
}

function PricingDemo({ width }: { width: Width }) {
  const [period, setPeriod] = React.useState<BillingPeriod>("monthly");
  const features = [
    { label: "Scans and verified findings" },
    { label: "Fix pull requests", note: "with signed proof" },
    { label: "Guard for AI agents" },
    { label: "Single sign-on", included: false },
  ];
  return (
    <div className="flex flex-col items-center gap-4">
      <BillingPeriodToggle value={period} onValueChange={setPeriod} yearlyNote="2 months free" />
      <div className={width === 390 ? "flex w-full flex-col gap-3" : "grid w-full grid-cols-3 gap-4"}>
        <PlanCard name="Free" tagline="One person, open-source projects" price={{ monthly: "$0", yearly: "$0" }} period={period} features={features.slice(0, 2)} current />
        <PlanCard
          name="Team"
          tagline="Teams shipping every day"
          price={{ monthly: "$49", yearly: "$490" }}
          periodNote={{ yearly: "2 months free" }}
          period={period}
          features={features.slice(0, 3)}
          highlight="Sample price"
          cta={
            <Button variant="primary" size="lg" block>
              Choose Team
            </Button>
          }
        />
        <PlanCard
          name="Enterprise"
          tagline="Security teams with many workspaces"
          price={{ monthly: "Talk to us", yearly: "Talk to us" }}
          priceSuffix={{ monthly: "", yearly: "" }}
          period={period}
          features={features.map((f) => ({ ...f, included: true }))}
          cta={
            <Button size="lg" block>
              Contact sales
            </Button>
          }
        />
      </div>
    </div>
  );
}

function LoadingDemo() {
  const [loading, setLoading] = React.useState(false);
  return (
    <div className="flex flex-col gap-2">
      <Button size="sm" onClick={() => setLoading((l) => !l)}>
        {loading ? "Finish loading" : "Start loading (shows after 250 ms)"}
      </Button>
      <LoadingState loading={loading} variant="table" label="Loading findings" rows={3}>
        <p className="text-body-sm text-text-2">Content is here.</p>
      </LoadingState>
    </div>
  );
}

function Swatches({ theme }: { theme: ThemeName }) {
  return (
    <div className="grid grid-cols-[repeat(auto-fill,minmax(150px,1fr))] gap-2">
      {colorTokenNames
        .filter((n) => n !== "rufous")
        .map((n) => (
          <div key={n} className="flex items-center gap-2 rounded-menu border border-border-1 p-1.5">
            <span className="size-6 shrink-0 rounded-[4px] border border-border-2" style={{ background: `var(--k-${n})` }} />
            <span className="min-w-0">
              <span className="block truncate font-mono text-[11px] text-text">{n}</span>
              <span className="block truncate font-mono text-[11px] text-text-2">{colors[theme][n]}</span>
            </span>
          </div>
        ))}
    </div>
  );
}

function Shortcuts() {
  const { openPalette } = React.useContext(ShowcaseContext);
  useShortcut({ id: "showcase.new", keys: "n", description: "New mission", group: "General", handler: () => openPalette() });
  useShortcut({ id: "showcase.findings", keys: "g f", description: "Go to findings", group: "Navigation", handler: () => document.getElementById("table")?.scrollIntoView() });
  return null;
}

export interface ShowcaseProps {
  initialWidth?: Width;
}

/** Every component in both themes, at 1440 and 390. Dev only. */
export function Showcase({ initialWidth = 1440 }: ShowcaseProps) {
  const [width, setWidth] = React.useState<Width>(initialWidth);
  const [fit, setFit] = React.useState(true);
  const [paletteOpen, setPaletteOpen] = React.useState(false);
  const [helpOpen, setHelpOpen] = React.useState(false);
  const [autonomy, setAutonomy] = React.useState<AutonomyMode>("ask");
  const theme = useTheme();
  const expires = React.useMemo(() => Date.now() + 14 * 60_000 + 52_000, []);

  const commands: CommandItem[] = [
    { id: "new", label: "New mission", shortcut: "n", icon: <Plus />, onSelect: () => {} },
    { id: "scan", label: "Scan a repository", icon: <FolderGit2 />, keywords: ["audit"], onSelect: () => {} },
    { id: "theme", label: "Switch theme", onSelect: () => theme.toggle() },
    { id: "f12", label: "Finding 12: SQL injection in /refunds", scope: "finding", description: "payments-api · Critical · Verified", icon: <ShieldAlert />, onSelect: () => {} },
    { id: "a1", label: "billing-bot", scope: "agent", description: "Enforce · 3 calls held today", icon: <Bot />, onSelect: () => {} },
    { id: "s1", label: "Members and roles", scope: "setting", icon: <Settings />, onSelect: () => {} },
    { id: "docs", label: "Read the Guard guide", icon: <FileText />, onSelect: () => {} },
  ];

  const sections: [string, string][] = [
    ["brand", "Brand"],
    ["tokens", "Tokens"],
    ["buttons", "Buttons"],
    ["forms", "Forms"],
    ["badges", "Badges"],
    ["cards", "Cards and numbers"],
    ["nav", "Navigation"],
    ["overlays", "Overlays"],
    ["states", "States"],
    ["table", "Table and filters"],
    ["guardrails", "Guardrails"],
    ["code", "Code and diffs"],
    ["pricing", "Pricing"],
    ["shell", "App shell"],
  ];

  return (
    <ShowcaseContext.Provider value={{ openPalette: () => setPaletteOpen(true), openHelp: () => setHelpOpen(true) }}>
      <LayoutContext.Provider value={{ width, fit }}>
        <ToastProvider>
          <Shortcuts />
          <CommandPalette items={commands} open={paletteOpen} onOpenChange={setPaletteOpen} suggestedIds={["new", "scan", "f12", "a1"]} onAsk={() => {}} />
          <ShortcutHelp open={helpOpen} onOpenChange={setHelpOpen} />
          <div className="min-h-dvh bg-bg text-text">
            <header className="sticky top-0 z-30 flex flex-wrap items-center gap-3 border-b border-border-1 bg-bg/95 px-6 py-2 backdrop-blur">
              <KestiroLogo size={22} />
              <span className="text-label text-text-2">@kestiro/ui showcase · sample data only</span>
              <div className="flex-1" />
              <div role="radiogroup" aria-label="Frame width" className="inline-flex gap-0.5 rounded-control bg-hover p-0.5">
                {([1440, 390] as const).map((w) => (
                  <button
                    key={w}
                    type="button"
                    role="radio"
                    aria-checked={width === w}
                    onClick={() => setWidth(w)}
                    className={`h-6 cursor-pointer rounded-[4px] px-2.5 text-label font-medium ${width === w ? "bg-card text-text shadow-[0_0_0_1px_var(--k-border-2)]" : "text-text-2"}`}
                  >
                    {w}px
                  </button>
                ))}
              </div>
              {width === 1440 ? <Checkbox label="Scale 1440 frames to fit" checked={fit} onCheckedChange={setFit} /> : null}
              <Button size="sm" variant="secondary" onClick={() => theme.toggle()}>
                Page theme: {theme.theme === "dark" ? "dark" : "light"}
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setPaletteOpen(true)} iconEnd={<ShortcutKeys keys="mod+k" />}>
                Search
              </Button>
            </header>
            <nav aria-label="Sections" className="flex flex-wrap gap-1 px-6 pt-4">
              {sections.map(([id, label]) => (
                <a key={id} href={`#${id}`} className="rounded-control px-2 py-1 text-label text-text-2 no-underline hover:bg-hover hover:text-text">
                  {label}
                </a>
              ))}
            </nav>
            <main className="flex flex-col gap-10 px-6 py-6">
              <Banner tone="info" title="Sample data">
                Names, numbers and findings on this page are made up to show the components. Overlays (dialogs, menus, toasts) open in the page theme.
              </Banner>

              <Frames id="brand" title="Brand" note="K-bird logo; the plate uses deep blue on light and bright blue on dark.">
                {() => (
                  <div className="flex flex-wrap items-center gap-6">
                    <KestiroLogo size={28} />
                    <KestiroWordmark height={28} />
                    <KestiroMark size={40} />
                    <span className="text-brand-on-surface">
                      <KestiroGlyph size={32} />
                    </span>
                    <KestiroMark size={16} />
                  </div>
                )}
              </Frames>

              <Frames id="tokens" title="Tokens" note="Every color token, then the type scale.">
                {(t) => (
                  <div className="flex flex-col gap-4">
                    <Swatches theme={t} />
                    <div className="flex flex-col gap-1">
                      {Object.entries(typeScale).map(([name, s]) => (
                        <p key={name} style={{ fontFamily: `var(--font-${s.family})`, fontSize: s.fontSize, lineHeight: s.lineHeight, fontWeight: s.fontWeight, letterSpacing: "letterSpacing" in s ? s.letterSpacing : undefined }}>
                          <span className="mr-3 inline-block w-24 font-mono text-[11px] font-normal tracking-normal text-text-2">{name}</span>
                          Find it first. Fix it fast.
                        </p>
                      ))}
                    </div>
                  </div>
                )}
              </Frames>

              <Frames id="buttons" title="Buttons">
                {() => (
                  <div className="flex flex-col gap-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <Button variant="primary">Open fix PR</Button>
                      <Button>Export</Button>
                      <Button variant="ghost">Copy link</Button>
                      <Button variant="danger">Revoke token</Button>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button size="sm">Small</Button>
                      <Button size="md">Medium</Button>
                      <Button size="lg" variant="primary">
                        Large
                      </Button>
                      <Button loading loadingLabel="Scanning…">
                        Scan now
                      </Button>
                      <Button disabled>Not available</Button>
                      <IconButton label="Settings" icon={<Settings />} shortcut="g s" />
                      <IconButton label="Search" icon={<SearchIcon />} variant="secondary" shortcut="mod+k" />
                    </div>
                  </div>
                )}
              </Frames>

              <Frames id="forms" title="Forms">
                {(_, w) => (
                  <div className={w === 390 ? "flex flex-col gap-4" : "grid grid-cols-2 gap-6"}>
                    <div className="flex flex-col gap-4">
                      <Field label="Workspace name" description="Shown to everyone in the workspace.">
                        <Input defaultValue="acme-prod" />
                      </Field>
                      <Field label="Repository URL" error="Use the HTTPS address, for example https://github.com/acme/api.">
                        <Input defaultValue="git@github.com:acme/api" />
                      </Field>
                      <Field label="Notes" optional>
                        <Textarea placeholder="Anything the team should know" />
                      </Field>
                    </div>
                    <div className="flex flex-col gap-4">
                      <Field label="Environment">
                        <Select
                          defaultValue="staging"
                          options={[
                            { value: "lab", label: "Lab", meta: "Act and tell me" },
                            { value: "staging", label: "Staging", meta: "Act and tell me" },
                            { value: "prod", label: "Production", description: "A person approves every change", meta: "Ask first" },
                          ]}
                        />
                      </Field>
                      <Field label="Model">
                        <Select
                          placeholder="Choose a model"
                          options={Array.from({ length: 9 }, (_, i) => ({
                            value: `m${i}`,
                            label: `Model ${i + 1}`,
                            group: i < 5 ? "Provider one" : "Provider two",
                            meta: `$${(i + 1) * 2}/day`,
                          }))}
                        />
                      </Field>
                      <Checkbox label="Email me about approvals" description="At most one email an hour." defaultChecked />
                      <Switch label="Sounds" description="Off by default. Never the only signal." />
                      <RadioGroup
                        label="Send alerts to"
                        defaultValue="email"
                        orientation="horizontal"
                        options={[
                          { value: "email", label: "Email" },
                          { value: "slack", label: "Slack" },
                          { value: "pager", label: "Pager" },
                        ]}
                      />
                    </div>
                  </div>
                )}
              </Frames>

              <Frames id="badges" title="Badges" note="Severity and proof always pair a shape with text.">
                {() => (
                  <div className="flex flex-col gap-3">
                    <div className="flex flex-wrap gap-2">
                      {severities.map((s) => (
                        <SeverityBadge key={s} severity={s} />
                      ))}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {proofs.map((p) => (
                        <ProofLabel key={p} proof={p} explain />
                      ))}
                    </div>
                    <div className="flex flex-wrap gap-3">
                      {(["live", "running", "waiting", "failed", "stopped", "done", "idle"] as const).map((s) => (
                        <StatusPill key={s} status={s} />
                      ))}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <Badge>Neutral</Badge>
                      <Badge tone="outline">7 agents · Enforce</Badge>
                      <Badge tone="success">Fixed</Badge>
                      <EnvironmentBadge environment="production" />
                      <EnvironmentBadge environment="staging" />
                      <Avatar name="Priya Shah" />
                      <Avatar name="billing-bot" kind="agent" />
                    </div>
                  </div>
                )}
              </Frames>

              <Frames id="cards" title="Cards and numbers">
                {(_, w) => (
                  <div className="flex flex-col gap-4">
                    <div className={w === 390 ? "flex flex-col gap-3" : "grid grid-cols-4 gap-3"}>
                      <Stat label="Verified critical findings" value="3" delta={{ value: "−2", direction: "down", good: true, period: "since last week" }} sample />
                      <Stat label="Agents live" value="7" hint="2 in Enforce" sample />
                      <Stat label="Calls held today" value="14" delta={{ value: "+5", direction: "up", good: false }} sample />
                      <Stat label="Open incidents" value="1" sample />
                    </div>
                    <div className={w === 390 ? "flex flex-col gap-3" : "grid grid-cols-2 gap-3"}>
                      <Card>
                        <CardHeader title="Webhook signatures" description="payments-api · main · 2 minutes ago" actions={<StatusPill status="done">2 verified · PR #41</StatusPill>} />
                        <CardFooter>
                          <Button variant="primary">Open PR #41</Button>
                          <Button variant="ghost">View proof</Button>
                        </CardFooter>
                      </Card>
                      <Card className="flex flex-col gap-3">
                        <UsageMeter label="Scans this month" used={1240} limit={2000} unit="scans" hint="Resets on 1 January" />
                        <UsageMeter label="Seats" used={9} limit={10} unit="seats" />
                        <UsageMeter label="Guarded agents" used={12} limit={10} unit="agents" />
                      </Card>
                    </div>
                  </div>
                )}
              </Frames>

              <Frames id="nav" title="Navigation">
                {() => (
                  <div className="flex flex-col gap-5">
                    <PageHeader
                      title="Findings"
                      description="Everything Kestiro found in this workspace, proof first."
                      breadcrumbs={[{ label: "acme", href: "#" }, { label: "payments-api", href: "#" }, { label: "Findings" }]}
                      meta={<EnvironmentBadge environment="production" />}
                      actions={
                        <>
                          <Button>Export</Button>
                          <Button variant="primary">Scan now</Button>
                        </>
                      }
                    />
                    <Tabs
                      aria-label="Finding"
                      items={[
                        { value: "proof", label: "Proof", content: <p className="text-body-sm text-text-2">The exploit ran in the sandbox and read another order.</p> },
                        { value: "fix", label: "Fix", count: 2, content: <p className="text-body-sm text-text-2">Two fix candidates.</p> },
                        { value: "history", label: "History", content: <p className="text-body-sm text-text-2">Every change, with who and when.</p> },
                      ]}
                    />
                    <Breadcrumbs items={[{ label: "Settings", href: "#" }, { label: "Members" }]} />
                    <Stepper
                      current={1}
                      steps={[
                        { id: "ws", label: "Name your workspace" },
                        { id: "repo", label: "Connect a repository", description: "GitHub or GitLab" },
                        { id: "scan", label: "Run the first scan" },
                        { id: "team", label: "Invite your team" },
                      ]}
                    />
                  </div>
                )}
              </Frames>

              <Frames id="overlays" title="Overlays" note="Dialog, typed confirmation, sheet, menu, tooltip, toasts, command palette (Ctrl K) and the shortcut help (?).">
                {() => (
                  <div className="flex flex-col gap-4">
                    <OverlayDemo />
                    <ToastDemo />
                  </div>
                )}
              </Frames>

              <Frames id="states" title="States" note="Empty, loading (after 250 ms), error, offline, no permission, read-only.">
                {(_, w) => (
                  <div className={w === 390 ? "flex flex-col gap-4" : "grid grid-cols-2 gap-4"}>
                    <EmptyState
                      icon={<ShieldCheck />}
                      title="No findings yet"
                      description="Run a scan to find flaws in this repository. Only reproduced flaws are marked Verified."
                      action={<Button variant="primary">Scan payments-api</Button>}
                      command="kestiro scan ."
                    />
                    <ErrorState title="Could not load findings" description="Your filters are saved. Check the connection, then try again." onRetry={() => new Promise((r) => setTimeout(r, 800))} reference="Request 7f2c91" />
                    <div className="flex flex-col gap-3">
                      <OfflineBanner offline />
                      <ReadOnlyBanner role="Auditor" />
                      <Banner tone="warn" title="3 approvals are waiting">The oldest is denied automatically in 12 minutes.</Banner>
                      <PermissionGate allowed={false} grantedBy="Owners" reason="Changing the plan needs the Owner role." onRequestAccess={() => {}}>
                        <Button variant="primary">Change plan</Button>
                      </PermissionGate>
                    </div>
                    <div className="flex flex-col gap-3">
                      <LoadingDemo />
                      <div className="flex items-center gap-3">
                        <Skeleton circle width={28} height={28} />
                        <SkeletonText lines={2} className="flex-1" />
                      </div>
                      <ErrorState inline title="Could not load usage" description="Billing numbers will show again when the connection is back." onRetry={() => {}} />
                    </div>
                  </div>
                )}
              </Frames>

              <Frames id="table" title="Table and filters" note="10,000 sample rows, virtualized. Click into the table, then j/k, x, Shift+j, Enter, Esc.">
                {(_, w) => <TableDemo width={w} />}
              </Frames>

              <Frames id="guardrails" title="Guardrails" note="Kill switch (hold 1 second), approval card with auto-deny, how much Kestiro can do.">
                {(_, w) => (
                  <div className={w === 390 ? "flex flex-col gap-4" : "grid grid-cols-[320px_minmax(0,1fr)] gap-6"}>
                    <div className="flex flex-col gap-4">
                      <KillSwitch onStop={() => new Promise((r) => setTimeout(() => r({ stopped: 7, ms: 400 }), 400))} onResume={() => {}} />
                      <KillSwitch size="lg" confirm="typed" scopeLabel="billing-bot" onStop={() => ({ stopped: 1, ms: 200 })} />
                      <AutonomyPicker
                        value={autonomy}
                        onValueChange={setAutonomy}
                        maxMode="ask"
                        environment="production"
                        lockedReason="Production allows up to Ask first. An Owner can raise it in Settings."
                      />
                    </div>
                    <ApprovalCard
                      action="Refund $820.00 to order #88231"
                      requestedBy="billing-bot · session 4c1e"
                      mode="Ask first"
                      tool='stripe.create_refund(amount=82000, order="88231")'
                      reason={
                        <>
                          Rule <b>refunds-large</b>: refunds over $50 need Finance
                        </>
                      }
                      undo="Not reversible once sent. Card refunds cannot be recalled."
                      expiresAt={expires}
                      approveLabel="Approve refund"
                      onApprove={() => {}}
                      onDeny={() => {}}
                      onViewSession={() => {}}
                      approvals={{ current: 1, required: 2, who: "Finance" }}
                    />
                  </div>
                )}
              </Frames>

              <Frames id="code" title="Code and diffs">
                {(_, w) => (
                  <div className="flex flex-col gap-4">
                    <DiffViewer diff={diffSample} position={{ index: 1, total: 2 }} defaultLayout={w === 390 ? "unified" : "split"} />
                    <CodeBlock language="shell" code={"kestiro scan .\nkestiro fix --open-pr\nkestiro guard enable --mode monitor"} lineNumbers label="Get started" />
                  </div>
                )}
              </Frames>

              <Frames id="pricing" title="Pricing">
                {(_, w) => <PricingDemo width={w} />}
              </Frames>

              <Frames id="shell" title="App shell" note="Rail with groups and the kill switch at 1440; bottom bar, drawer and pinned kill switch at 390." height={620}>
                {() => (
                  <AppShell
                    className="h-full rounded-menu border border-border-1"
                    nav={navGroups}
                    onSearch={() => setPaletteOpen(true)}
                    workspaceSwitcher={
                      <Select
                        aria-label="Workspace"
                        size="sm"
                        defaultValue="acme"
                        options={[
                          { value: "acme", label: "acme-prod" },
                          { value: "lab", label: "acme-lab" },
                        ]}
                      />
                    }
                    userMenu={
                      <DropdownMenu
                        align="end"
                        trigger={
                          <button type="button" aria-label="Account menu" className="cursor-pointer rounded-pill">
                            <Avatar name="Priya Shah" />
                          </button>
                        }
                        items={[{ label: "Profile" }, { label: "Sign out" }]}
                      />
                    }
                    stopAgents={<StopAgentsButton onStop={() => ({ stopped: 7, ms: 400 })} chord={null} />}
                    banner={<Banner tone="warn">3 approvals are waiting.</Banner>}
                  >
                    <PageHeader title="Home" description="State before chat: what is verified, what is running, what needs you." />
                    <div className="grid grid-cols-[repeat(auto-fit,minmax(160px,1fr))] gap-3">
                      <Stat label="Verified critical" value="3" sample />
                      <Stat label="Agents live" value="7" sample />
                      <Stat label="Approvals waiting" value="3" sample />
                    </div>
                  </AppShell>
                )}
              </Frames>
            </main>
          </div>
        </ToastProvider>
      </LayoutContext.Provider>
    </ShowcaseContext.Provider>
  );
}
