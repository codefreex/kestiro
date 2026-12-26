import * as React from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import {
  Banner,
  Button,
  Checkbox,
  Dialog,
  DropdownMenu,
  EmptyState,
  Field,
  FilterBar,
  GlyphAllClear,
  IconButton,
  Input,
  ProofLabel,
  Sheet,
  SeverityShape,
  cn,
  parseFilterQuery,
  serializeFilters,
  useMediaQuery,
  usePersistentState,
  useShortcut,
  useToast,
  type Filter,
} from "@kestiro/ui";
import {
  CheckCircle2,
  ChevronRight,
  CircleDashed,
  CircleDot,
  Columns3,
  Download,
  List,
  ListFilter,
  Map as MapIcon,
  Loader,
  MoreHorizontal,
  Radar,
  RotateCcw,
  Save,
  ShieldCheck,
  CircleSlash,
  SlidersHorizontal,
  Eye,
  UserRound,
} from "lucide-react";
import {
  describeError,
  pageItems,
  useBulkUpdateFindings,
  useDeleteFindingView,
  useFindingViews,
  useFindings,
  useGenerateReport,
  useSaveFindingView,
  useStatus,
  useUndoBulkFindings,
  type FindingFilters,
  type FindingPage,
  type FindingSort,
  type FindingSummary,
  type GenerateReportRequest,
} from "../../../api";
import { QueryState } from "../../../components/States";
import { usePageTitle } from "../../../components/usePageTitle";
import { PageChrome } from "../../../app/workspace/chrome";
import { useSingleKeys } from "../../../app/workspace/singleKeys";
import { absoluteTime, count, shortAge } from "../../../lib/format";
import { findingKindWords, plural, proofWords, reportFormatWords, severityWords } from "../../../lib/words";
import { filterFieldLabels, filterPlaceholder, filtersToParams, isSort, sortOptions } from "../query";
import { AcceptRiskDialog, NotReproducedDialog, type StatusBody } from "../StatusDialogs";
import { FindingPane } from "./FindingPane";
import { ACCEPT_RISK_LABEL, NOT_REPRODUCED_LABEL } from "../detail/FindingBody";
import { groupFindings, groupWords, visibleOrder, type Group, type GroupBy, type GroupId } from "./groups";
import { findingTitle } from "../../../lib/findingTitle";

/** Rows the list loads at most; past this people narrow the filters. */
export const MAX_ROWS = 10_000;
const PAGE_SIZE = 200;
/** Rows drawn per group before "Show more" (keeps 10,000 findings light). */
export const GROUP_CHUNK = 100;
const exportFormats: GenerateReportRequest["format"][] = ["csv", "sarif", "md", "html", "json"];
const focusRing = "focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-focus";

const groupIcon: Record<GroupId, React.ReactNode> = {
  review: <Eye aria-hidden className="size-3.5 text-link" />,
  progress: <Loader aria-hidden className="size-3.5 text-medium" />,
  todo: <CircleDot aria-hidden className="size-3.5 text-text-2" />,
  backlog: <CircleDashed aria-hidden className="size-3.5 text-text-3" />,
  done: <CheckCircle2 aria-hidden className="size-3.5 text-success" />,
};

/** Severity colours from the brief: crimson, orange, amber, blue; the shape carries it too (never colour alone). */
const sevTone: Record<FindingSummary["severity"], string> = { critical: "text-critical", high: "text-high", medium: "text-medium", low: "text-low", info: "text-text-3" };

/** The severity shape in its colour, with its word (never the shape alone). */
function SeverityGlyph({ s, fixed }: { s: FindingSummary["severity"]; fixed?: boolean }) {
  return (
    <span className={cn("inline-flex shrink-0 items-center gap-1", fixed && "sm:w-[62px]")} data-severity={s}>
      <span className={cn("inline-flex w-3 justify-center", sevTone[s])}>
        <SeverityShape severity={s} size={12} />
      </span>
      <span className="text-[11px] leading-4 text-text-2">{severityWords[s]}</span>
    </span>
  );
}

export default function TriageView() {
  usePageTitle("Findings");
  const navigate = useNavigate();
  const toast = useToast();
  const [search, setSearch] = useSearchParams();
  const query = search.get("q") ?? "";
  const sortParam = search.get("sort");
  const sort: FindingSort = isSort(sortParam) ? sortParam : "priority";
  const viewId = search.get("view") ?? undefined;
  const openUid = search.get("open") ?? undefined;
  const filters = React.useMemo(() => parseFilterQuery(query), [query]);
  const { params, problems, impossible } = React.useMemo(() => filtersToParams(filters), [filters]);
  const views = useFindingViews();
  const saveView = useSaveFindingView();
  const deleteView = useDeleteFindingView();
  const generate = useGenerateReport();
  const [groupBy, setGroupBy] = usePersistentState<GroupBy>("kestiro.findings.group-by", "status");
  const [mode, setMode] = usePersistentState<"list" | "board">("kestiro.findings.layout", "list");
  const [saveOpen, setSaveOpen] = React.useState(false);
  const filterRef = React.useRef<HTMLDivElement>(null);

  const update = React.useCallback(
    (next: { q?: string; sort?: FindingSort; view?: string | null; open?: string | null }) => {
      setSearch(
        (cur) => {
          const sp = new URLSearchParams(cur);
          if (next.q !== undefined) sp.set("q", next.q);
          if (next.sort !== undefined) sp.set("sort", next.sort);
          if (next.view === null) sp.delete("view");
          else if (next.view !== undefined) sp.set("view", next.view);
          if (next.open === null) sp.delete("open");
          else if (next.open !== undefined) sp.set("open", next.open);
          return sp;
        },
        { replace: true },
      );
    },
    [setSearch],
  );

  const [singleKeys] = useSingleKeys();
  useShortcut({ id: "findings.filter", keys: "f", description: "Filter findings", group: "Findings", enabled: singleKeys, handler: () => filterRef.current?.querySelector<HTMLInputElement>('input[type="search"]')?.focus() });

  const viewList = views.data?.items ?? [];
  const sameQuery = (a: string) => serializeFilters(parseFilterQuery(a)) === serializeFilters(filters);
  const activeView = viewList.find((v) => v.id === viewId) ?? viewList.find((v) => sameQuery(v.query) && (v.sort ?? "priority") === sort);
  const allView = { id: "__all", name: "All", note: "Every finding, grouped by status" };

  const startExport = async (format: GenerateReportRequest["format"]) => {
    try {
      const r = await generate.mutateAsync({ kind: "findings", format, filters: { ...params, sort } as Record<string, unknown> });
      toast.show({
        tone: "success",
        title: `Started the ${reportFormatWords[format].label} export`,
        description: "It is listed under Reports when it is ready.",
        action: { label: "Open", onClick: () => navigate(`/reports/${encodeURIComponent(r.id)}`) },
      });
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: "Could not start the export", description: d.detail ?? d.title });
    }
  };

  const toolbar = (
    <div ref={filterRef} className="flex flex-col gap-2">
      <FilterBar
        filters={filters}
        onFiltersChange={(next: Filter[]) => update({ q: serializeFilters(next), view: null })}
        fieldLabels={filterFieldLabels}
        placeholder={filterPlaceholder}
        views={[allView, ...viewList.map((v) => ({ id: v.id, name: v.name, note: v.builtin ? "Built in" : "Saved by you" }))]}
        activeViewId={activeView?.id ?? (query.trim() === "" ? allView.id : undefined)}
        onViewChange={(id) => {
          if (id === allView.id) return update({ q: "", sort: "priority", view: null });
          const v = viewList.find((x) => x.id === id);
          if (v) update({ q: v.query, sort: v.sort ?? "priority", view: v.id });
        }}
        onSaveView={() => setSaveOpen(true)}
        onClear={(prev) => toast.show({ title: "Cleared the filters", undo: () => update({ q: serializeFilters(prev) }), undoneTitle: "Put the filters back" })}
        actions={
          <div className="flex items-center gap-1">
            <DropdownMenu
              align="end"
              width={240}
              trigger={<IconButton label="Display options" icon={<SlidersHorizontal />} size="sm" variant="ghost" />}
              items={[
                { type: "label", label: "Group by" },
                { type: "checkbox", key: "g-status", label: "Status", checked: groupBy === "status", onCheckedChange: () => setGroupBy("status") },
                { type: "checkbox", key: "g-sev", label: "Severity", checked: groupBy === "severity", onCheckedChange: () => setGroupBy("severity") },
                { type: "separator" },
                { type: "label", label: "Order" },
                ...sortOptions.map((o) => ({ type: "checkbox" as const, key: `s-${o.value}`, label: o.label, checked: sort === o.value, onCheckedChange: () => update({ sort: o.value }) })),
              ]}
            />
            <div role="group" aria-label="Layout" className="flex items-center rounded-control bg-hover p-0.5">
              <button
                type="button"
                aria-pressed={mode === "list"}
                aria-label="List"
                title="List"
                onClick={() => setMode("list")}
                className={cn("grid size-6 cursor-pointer place-items-center rounded-[6px] text-text-2 aria-pressed:bg-[var(--ws-surface)] aria-pressed:text-text", focusRing)}
              >
                <List aria-hidden className="size-3.5" />
              </button>
              <button
                type="button"
                aria-pressed={mode === "board"}
                aria-label="Board"
                title="Board"
                onClick={() => setMode("board")}
                className={cn("grid size-6 cursor-pointer place-items-center rounded-[6px] text-text-2 aria-pressed:bg-[var(--ws-surface)] aria-pressed:text-text", focusRing)}
              >
                <Columns3 aria-hidden className="size-3.5" />
              </button>
            </div>
            <Link
              to="/findings/map"
              className={cn("inline-flex h-7 items-center gap-1 rounded-control px-2 text-label font-medium text-text-2 hover:bg-hover hover:text-text", focusRing)}
            >
              <MapIcon aria-hidden className="size-3.5" />
              Map
            </Link>
            <DropdownMenu
              align="end"
              width={260}
              trigger={<IconButton label="More findings actions" icon={<MoreHorizontal />} size="sm" variant="ghost" />}
              items={[
                { key: "scan", label: "Start a scan", icon: <Radar />, onSelect: () => navigate("/scans/new") },
                { key: "save", label: "Save this view", icon: <Save />, onSelect: () => setSaveOpen(true) },
                ...(activeView && !activeView.builtin
                  ? [
                      {
                        key: "delete-view",
                        label: `Delete the view “${activeView.name}”`,
                        danger: true,
                        onSelect: async () => {
                          try {
                            await deleteView.mutateAsync(activeView.id);
                            update({ view: null });
                            toast.show({ title: `Deleted the view “${activeView.name}”` });
                          } catch (e) {
                            toast.show({ tone: "error", title: "Could not delete the view", description: describeError(e).detail });
                          }
                        },
                      },
                    ]
                  : []),
                { type: "separator" as const },
                { type: "label" as const, label: "Export" },
                ...exportFormats.map((f) => ({ key: `x-${f}`, label: reportFormatWords[f].label, description: reportFormatWords[f].description, icon: <Download />, onSelect: () => void startExport(f) })),
              ]}
            />
          </div>
        }
      />
      {problems.length > 0 ? (
        <Banner tone="info" icon={<ListFilter />} title="Part of the filter was not used">
          <ul className="list-disc pl-4">
            {problems.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
        </Banner>
      ) : null}
    </div>
  );

  return (
    <>
      <PageChrome bleed title={<h1 className="truncate text-body-sm font-medium text-text">Findings</h1>} />
      {impossible ? (
        <div className="flex flex-col gap-3 overflow-y-auto px-4 py-3">
          {toolbar}
          <EmptyState icon={<ListFilter />} title="Nothing matches these filters" description="Remove a filter or clear them all to see every finding." action={<Button onClick={() => update({ q: "", view: null })}>Clear filters</Button>} />
        </div>
      ) : (
        <TriageBody
          toolbar={toolbar}
          params={params}
          sort={sort}
          groupBy={groupBy}
          mode={mode}
          openUid={openUid}
          onOpen={(uid) => update({ open: uid })}
          isDefault={query.trim() === ""}
          onClear={() => update({ q: "", view: null })}
        />
      )}
      <SaveViewDialog
        open={saveOpen}
        onOpenChange={setSaveOpen}
        busy={saveView.isPending}
        onSave={async (name) => {
          const v = await saveView.mutateAsync({ name, query, sort });
          update({ view: v.id });
          toast.show({ tone: "success", title: `Saved the view “${v.name}”` });
        }}
      />
    </>
  );
}

interface BodyProps {
  toolbar: React.ReactNode;
  params: FindingFilters;
  sort: FindingSort;
  groupBy: GroupBy;
  mode: "list" | "board";
  openUid?: string;
  onOpen: (uid: string | null) => void;
  isDefault: boolean;
  onClear: () => void;
}

function TriageBody({ toolbar, params, sort, groupBy, mode, openUid, onOpen, isDefault, onClear }: BodyProps) {
  const navigate = useNavigate();
  const toast = useToast();
  const status = useStatus();
  const narrow = useMediaQuery("(max-width: 899px)");
  const q = useFindings({ ...params, sort, limit: PAGE_SIZE });
  const bulk = useBulkUpdateFindings();
  const undo = useUndoBulkFindings();
  const [selected, setSelected] = React.useState<Set<string>>(new Set());
  const [closed, setClosed] = usePersistentState<string[]>("kestiro.findings.closed-groups", ["done"]);
  const [shown, setShown] = React.useState<Record<string, number>>({});
  const [dialog, setDialog] = React.useState<null | { kind: "accept" | "not_reproduced"; rows: FindingSummary[] }>(null);
  const listRef = React.useRef<HTMLDivElement>(null);

  const rows = React.useMemo(() => pageItems(q.data).slice(0, MAX_ROWS), [q.data]);
  const total = (q.data?.pages[0] as FindingPage | undefined)?.total;
  const { hasNextPage, isFetchingNextPage, isError, fetchNextPage } = q;
  React.useEffect(() => {
    if (hasNextPage && !isFetchingNextPage && !isError && rows.length < MAX_ROWS) void fetchNextPage();
  }, [hasNextPage, isFetchingNextPage, isError, rows.length, fetchNextPage]);
  React.useEffect(() => {
    setSelected((prev) => {
      if (prev.size === 0) return prev;
      const ids = new Set(rows.map((r) => r.uid));
      const next = new Set([...prev].filter((id) => ids.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [rows]);

  const groups = React.useMemo(() => groupFindings(rows, groupBy), [rows, groupBy]);
  // When the filters leave one group, it shows open even if it was collapsed (Done starts collapsed).
  const filled = groups.filter((g) => g.items.length > 0);
  const [toggled, setToggled] = React.useState<ReadonlySet<string>>(new Set());
  const only = filled.length === 1 && !toggled.has(filled[0]!.id) ? filled[0]!.id : "";
  const closedNow = React.useMemo(() => (only ? closed.filter((c) => c !== only) : closed), [closed, only]);
  const order = React.useMemo(() => visibleOrder(groups, closedNow), [groups, closedNow]);
  const openIndex = openUid ? order.findIndex((r) => r.uid === openUid || r.id === openUid) : -1;
  const move = React.useCallback(
    (delta: number) => {
      if (order.length === 0) return;
      const i = openIndex < 0 ? (delta > 0 ? 0 : order.length - 1) : Math.min(order.length - 1, Math.max(0, openIndex + delta));
      const next = order[i]!;
      // A row past the drawn part of its group is drawn before it is opened.
      const g = groups.find((x) => x.items.includes(next));
      if (g) {
        const at = g.items.indexOf(next);
        setShown((s) => ((s[g.id] ?? GROUP_CHUNK) > at ? s : { ...s, [g.id]: at + GROUP_CHUNK }));
      }
      onOpen(next.uid);
      requestAnimationFrame(() => listRef.current?.querySelector<HTMLElement>(`[data-row-uid="${CSS.escape(next.uid)}"]`)?.scrollIntoView({ block: "nearest" }));
    },
    [order, openIndex, onOpen, groups],
  );
  const [singleKeys] = useSingleKeys();
  useShortcut({ id: "findings.next", keys: "j", description: "Next finding", group: "Findings", enabled: singleKeys, handler: () => move(1) });
  useShortcut({ id: "findings.prev", keys: "k", description: "Previous finding", group: "Findings", enabled: singleKeys, handler: () => move(-1) });
  // Closing gives focus back to the row the finding came from.
  const close = React.useCallback(() => {
    const uid = openUid;
    onOpen(null);
    if (uid) requestAnimationFrame(() => listRef.current?.querySelector<HTMLElement>(`[data-row-uid="${CSS.escape(uid)}"] button:not([role=checkbox])`)?.focus());
  }, [openUid, onOpen]);
  useShortcut({ id: "findings.close", keys: "escape", description: "Close the finding", group: "Findings", enabled: !!openUid && !dialog, handler: close });

  const runBulk = async (targets: FindingSummary[], body: StatusBody, title: (what: string) => string) => {
    const res = await bulk.mutateAsync({ ids: targets.map((r) => r.uid), ...body });
    setSelected(new Set());
    const token = res.undo_token ?? undefined;
    if (res.updated > 0) {
      toast.show({
        tone: "success",
        title: title(plural(res.updated, "finding")),
        description: res.failed > 0 ? `${plural(res.failed, "finding")} could not be changed.` : undefined,
        undo: token
          ? async () => {
              try {
                await undo.mutateAsync(token);
              } catch (e) {
                toast.show({ tone: "error", title: "Could not undo the change", description: describeError(e).detail ?? "The undo window may have passed. Change the findings back one by one." });
                throw e;
              }
            }
          : undefined,
        undoneTitle: `Put ${plural(res.updated, "finding")} back`,
      });
    }
    if (res.failed > 0) {
      const first = res.results.find((r) => !r.ok)?.error;
      toast.show({ tone: "error", title: res.updated > 0 ? `${plural(res.failed, "finding")} ${res.failed === 1 ? "was" : "were"} not changed` : `Could not change ${plural(res.failed, "finding")}`, description: first?.detail ?? first?.title ?? "Open one of them to see why." });
    }
  };
  const reopen = async (targets: FindingSummary[]) => {
    try {
      await runBulk(targets, { status: "open" }, (w) => `Reopened ${w}`);
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: "Could not reopen the findings", description: d.detail ?? d.title });
    }
  };
  const toggle = (uid: string, on: boolean) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (on) next.add(uid);
      else next.delete(uid);
      return next;
    });
  const selRows = rows.filter((r) => selected.has(r.uid));
  const firstScanDone = status.data?.setup.first_scan_done;
  const paneOpen = !!openUid;

  const list = (
    <QueryState
      query={q}
      loadingLabel="Loading findings"
      errorTitle="Could not load findings"
      loadingVariant="table"
      what="findings"
      isEmpty={(d) => pageItems(d).length === 0}
      empty={
        !isDefault ? (
          <EmptyState icon={<ListFilter />} title="Nothing matches these filters" description="Remove a filter or clear them all to see every finding." action={<Button onClick={onClear}>Clear filters</Button>} />
        ) : firstScanDone === false ? (
          <EmptyState
            icon={<Radar />}
            title="No scan has run yet"
            description="Kestiro lists security problems in your code here after the first scan, with proof when it can reproduce them."
            action={
              <Button variant="primary" onClick={() => navigate("/scans/new")}>
                Start a scan
              </Button>
            }
            command="kestiro scan ."
          />
        ) : (
          <EmptyState glyph={<GlyphAllClear />} title="No findings" description="Nothing needs you right now. Scan again after changes, or when new checks arrive with an update." action={<Button onClick={() => navigate("/scans/new")}>Start a scan</Button>} command="kestiro findings list" />
        )
      }
    >
      {() => (
        <div className="flex flex-col gap-2">
          <p className="px-1 text-label text-text-2" aria-live="polite">
            {total !== undefined ? `Showing ${count(rows.length)} of ${plural(total, "finding")}` : plural(rows.length, "finding")}
            {isFetchingNextPage ? ". Loading more…" : ""}
            {rows.length >= MAX_ROWS && (total ?? 0) > MAX_ROWS ? `. The list stops at ${count(MAX_ROWS)}: narrow the filters to see the rest.` : ""}
          </p>
          {mode === "board" ? (
            <Board groups={groups} groupBy={groupBy} openUid={openUid} onOpen={onOpen} />
          ) : (
            <div ref={listRef} role="list" aria-label="Findings" className="flex flex-col gap-1">
              {groups.map((g) =>
                g.items.length === 0 ? null : (
                  <GroupBlock
                    key={g.id}
                    g={g}
                    groupBy={groupBy}
                    closed={closedNow.includes(g.id)}
                    onToggle={() => {
                      setToggled((t) => new Set(t).add(g.id));
                      setClosed(closedNow.includes(g.id) ? closed.filter((c) => c !== g.id) : [...closed.filter((c) => c !== g.id), g.id]);
                    }}
                    limit={shown[g.id] ?? GROUP_CHUNK}
                    onMore={() => setShown((s) => ({ ...s, [g.id]: (s[g.id] ?? GROUP_CHUNK) + GROUP_CHUNK * 5 }))}
                    selected={selected}
                    selecting={selected.size > 0}
                    onSelect={toggle}
                    openUid={openUid}
                    onOpen={onOpen}
                    compact={paneOpen && !narrow}
                  />
                ),
              )}
            </div>
          )}
        </div>
      )}
    </QueryState>
  );

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="shrink-0 border-b border-border-1 px-4 pt-3 pb-2">{toolbar}</div>
      <div className="flex min-h-0 flex-1">
      <div className={cn("relative flex min-w-0 flex-1 flex-col pt-2", paneOpen && !narrow && "border-r border-border-1")}>
        {selRows.length > 0 ? (
          // Floats over the bottom of the list, so ticking the first box does not push the rows down.
          <div role="region" aria-label="Bulk actions" className="absolute inset-x-4 bottom-3 z-10 flex flex-wrap items-center gap-2 rounded-control border border-border-2 bg-[var(--ws-surface)] px-3 py-1.5 shadow-popover">
            <span className="text-body-sm font-medium text-text">{`${selRows.length} selected`}</span>
            <span className="flex-1" />
            {selRows.some((r) => r.status === "open" || r.status === "fixing") ? (
              <>
                <Button size="sm" icon={<CircleSlash />} onClick={() => setDialog({ kind: "not_reproduced", rows: selRows })}>
                  {NOT_REPRODUCED_LABEL}
                </Button>
                <Button size="sm" icon={<ShieldCheck />} onClick={() => setDialog({ kind: "accept", rows: selRows })}>
                  {ACCEPT_RISK_LABEL}
                </Button>
              </>
            ) : null}
            {selRows.some((r) => r.status !== "open" && r.status !== "fixing") ? (
              <Button size="sm" variant="ghost" icon={<RotateCcw />} loading={bulk.isPending && !dialog} onClick={() => void reopen(selRows.filter((r) => r.status !== "open" && r.status !== "fixing"))}>
                Reopen
              </Button>
            ) : null}
            <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
              Clear selection
            </Button>
          </div>
        ) : null}
        <div className={cn("min-h-0 flex-1 overflow-y-auto px-3", selRows.length > 0 ? "pb-20" : "pb-6")}>{list}</div>
      </div>
      {paneOpen && !narrow ? (
        <div className="ws-slide flex w-[44%] min-w-[380px] max-w-[640px] shrink-0 flex-col">
          <FindingPane
            uid={openUid!}
            onClose={close}
            onPrev={openIndex > 0 ? () => move(-1) : undefined}
            onNext={openIndex >= 0 && openIndex < order.length - 1 ? () => move(1) : undefined}
            position={openIndex >= 0 ? `${openIndex + 1} of ${order.length}` : undefined}
            onOpenFinding={(uid) => onOpen(uid)}
          />
        </div>
      ) : null}
      {narrow ? (
        <Sheet open={paneOpen} onOpenChange={(o) => !o && onOpen(null)} side="right" width={560} title="Finding">
          {openUid ? (
            <div className="-mx-4 -my-2 h-full">
              <FindingPane
                uid={openUid}
                inSheet
                onClose={close}
                onPrev={openIndex > 0 ? () => move(-1) : undefined}
                onNext={openIndex >= 0 && openIndex < order.length - 1 ? () => move(1) : undefined}
                position={openIndex >= 0 ? `${openIndex + 1} of ${order.length}` : undefined}
                onOpenFinding={(uid) => onOpen(uid)}
              />
            </div>
          ) : null}
        </Sheet>
      ) : null}
      </div>
      <AcceptRiskDialog
        open={dialog?.kind === "accept"}
        onOpenChange={(o) => !o && setDialog(null)}
        count={dialog?.rows.length ?? 0}
        label={dialog?.rows[0]?.id}
        onSubmit={(body) => runBulk(dialog!.rows, body, (w) => `Accepted the risk of ${w}`)}
      />
      <NotReproducedDialog
        open={dialog?.kind === "not_reproduced"}
        onOpenChange={(o) => !o && setDialog(null)}
        count={dialog?.rows.length ?? 0}
        label={dialog?.rows[0]?.id}
        onSubmit={(body) => runBulk(dialog!.rows, body, (w) => `Marked ${w} not reproduced`)}
      />
    </div>
  );
}

function groupLabel(id: string, by: GroupBy) {
  return by === "status" ? groupWords[id as GroupId].label : severityWords[id as FindingSummary["severity"]];
}

function GroupBlock({
  g,
  groupBy,
  closed,
  onToggle,
  limit,
  onMore,
  selected,
  selecting,
  onSelect,
  openUid,
  onOpen,
  compact,
}: {
  g: Group;
  groupBy: GroupBy;
  closed: boolean;
  onToggle: () => void;
  limit: number;
  onMore: () => void;
  selected: Set<string>;
  selecting: boolean;
  onSelect: (uid: string, on: boolean) => void;
  openUid?: string;
  onOpen: (uid: string) => void;
  compact: boolean;
}) {
  const label = groupLabel(g.id, groupBy);
  const listId = `fg-${g.id}`;
  const drawn = g.items.slice(0, limit);
  return (
    <div role="listitem" className="flex flex-col" data-testid={`group-${g.id}`}>
      <button
        type="button"
        aria-expanded={!closed}
        aria-controls={listId}
        onClick={onToggle}
        title={groupBy === "status" ? groupWords[g.id as GroupId].hint : undefined}
        className={cn("sticky top-0 z-[1] flex h-9 cursor-pointer items-center gap-2 rounded-control bg-[var(--ws-canvas)] px-2 text-left hover:bg-hover", focusRing)}
      >
        <ChevronRight aria-hidden className={cn("size-3.5 text-text-3 transition-transform duration-120", !closed && "rotate-90")} />
        {groupBy === "status" ? groupIcon[g.id as GroupId] : <SeverityShape severity={g.id as FindingSummary["severity"]} />}
        <span className="text-body-sm font-medium text-text">{label}</span>
        <span className="font-mono text-label tabular-nums text-text-3">{g.items.length}</span>
      </button>
      {closed ? null : (
        <ul id={listId} aria-label={`${label}, ${plural(g.items.length, "finding")}`} className="flex flex-col">
          {drawn.map((r) => (
            <Row key={r.uid} r={r} checked={selected.has(r.uid)} selecting={selecting} onSelect={onSelect} open={openUid === r.uid || openUid === r.id} onOpen={onOpen} compact={compact} />
          ))}
          {g.items.length > drawn.length ? (
            <li className="px-9 py-1">
              <Button size="sm" variant="ghost" onClick={onMore}>
                {`Show ${count(Math.min(g.items.length - drawn.length, GROUP_CHUNK * 5))} more of ${count(g.items.length - drawn.length)}`}
              </Button>
            </li>
          ) : null}
        </ul>
      )}
    </div>
  );
}

const Row = React.memo(function Row({
  r,
  checked,
  selecting,
  onSelect,
  open,
  onOpen,
  compact,
}: {
  r: FindingSummary;
  checked: boolean;
  selecting: boolean;
  onSelect: (uid: string, on: boolean) => void;
  open: boolean;
  onOpen: (uid: string) => void;
  compact: boolean;
}) {
  return (
    <li
      data-row-uid={r.uid}
      data-finding-row=""
      className={cn(
        // k-focus-plain: a composite row, so the shared focus halo stays off its buttons.
        "k-focus-plain group/row relative flex h-11 min-w-0 items-center gap-2.5 rounded-control px-2 hover:bg-hover",
        open && "bg-selected outline-2 -outline-offset-2 outline-[var(--k-link)]",
        checked && "bg-selected",
        // Keyboard focus is drawn once, on the whole row, not on the button inside it.
        "has-[[data-row-open]:focus-visible]:outline-2 has-[[data-row-open]:focus-visible]:-outline-offset-2 has-[[data-row-open]:focus-visible]:outline-focus",
      )}
    >
      <span className={cn("relative z-[1] flex w-4 shrink-0 items-center", !selecting && !checked && "opacity-0 group-hover/row:opacity-100 group-focus-within/row:opacity-100")}>
        <Checkbox aria-label={`Select ${r.id}`} checked={checked} onCheckedChange={(c) => onSelect(r.uid, c)} />
      </span>
      <SeverityGlyph s={r.severity} fixed />
      <button
        type="button"
        onClick={() => onOpen(r.uid)}
        aria-current={open ? "true" : undefined}
        data-row-open=""
        className="flex h-full min-w-0 flex-1 cursor-pointer items-center gap-2.5 text-left outline-none after:absolute after:inset-0 after:content-[''] focus-visible:outline-none"
      >
        <span className="shrink-0 truncate font-mono text-[11px] text-text-2 sm:w-[68px] sm:text-[12px]">{r.id}</span>
        <span className="min-w-0 flex-1 truncate text-body-sm text-text">{findingTitle(r.title, r.rule_id)}</span>
      </button>
      <span className="relative z-[1] flex shrink-0 items-center gap-2">
        <ProofLabel proof={r.label} title={proofWords[r.label].description}>
          {proofWords[r.label].label}
        </ProofLabel>
        {r.assignee && !compact ? (
          <span className="hidden max-w-[120px] items-center gap-1 truncate text-[11px] text-text-2 lg:inline-flex" title={`Assigned to ${r.assignee}`}>
            <UserRound aria-hidden className="size-3 shrink-0 text-text-3" />
            <span className="sr-only">Assigned to </span>
            <span className="truncate">{r.assignee}</span>
          </span>
        ) : null}
        {!compact ? (
          <span className="hidden max-w-[180px] truncate font-mono text-[11px] text-text-3 xl:inline" title={`${r.location.file}:${r.location.start_line}`}>
            {`${r.location.file.split("/").pop()}:${r.location.start_line}`}
          </span>
        ) : null}
        <span className={cn("hidden truncate rounded-pill border border-border-2 px-2 text-[11px] leading-[18px] text-text-2 md:inline", compact ? "max-w-[96px]" : "max-w-[150px]")} title={r.cwe ?? r.rule_id}>
          {findingKindWords[r.kind]}
        </span>
        <time dateTime={r.first_seen} title={absoluteTime(r.first_seen)} className="w-7 text-right font-mono text-[11px] tabular-nums text-text-3">
          {shortAge(r.first_seen)}
        </time>
      </span>
    </li>
  );
});

function Board({ groups, groupBy, openUid, onOpen }: { groups: Group[]; groupBy: GroupBy; openUid?: string; onOpen: (uid: string) => void }) {
  return (
    <div className="flex gap-3 overflow-x-auto pb-2" role="list" aria-label="Findings">
      {groups.map((g) => (
        <div key={g.id} role="listitem" aria-label={`${groupLabel(g.id, groupBy)}, ${plural(g.items.length, "finding")}`} className="flex w-[280px] shrink-0 flex-col gap-2 rounded-panel bg-[var(--ws-surface-2)] p-2">
          <h2 className="flex items-center gap-2 px-1 text-body-sm font-medium text-text">
            {groupBy === "status" ? groupIcon[g.id as GroupId] : <SeverityShape severity={g.id as FindingSummary["severity"]} />}
            {groupLabel(g.id, groupBy)}
            <span className="font-mono text-label text-text-3">{g.items.length}</span>
          </h2>
          <ul className="flex flex-col gap-1.5">
            {g.items.slice(0, GROUP_CHUNK).map((r) => (
              <li key={r.uid}>
                <button
                  type="button"
                  onClick={() => onOpen(r.uid)}
                  aria-current={openUid === r.uid ? "true" : undefined}
                  className={cn("flex w-full cursor-pointer flex-col gap-1 rounded-control border border-border-1 bg-[var(--ws-surface)] p-2 text-left hover:border-border-3 aria-[current=true]:border-border-3", focusRing)}
                >
                  <span className="flex items-center gap-2">
                    <SeverityGlyph s={r.severity} />
                    <span className="font-mono text-[11px] text-text-2">{r.id}</span>
                    <span className="ml-auto">
                      <ProofLabel proof={r.label}>{proofWords[r.label].label}</ProofLabel>
                    </span>
                  </span>
                  <span className="line-clamp-2 text-body-sm text-text">{findingTitle(r.title, r.rule_id)}</span>
                </button>
              </li>
            ))}
            {g.items.length > GROUP_CHUNK ? <li className="px-1 text-label text-text-3">{`${count(g.items.length - GROUP_CHUNK)} more in the list view`}</li> : null}
          </ul>
        </div>
      ))}
    </div>
  );
}

function SaveViewDialog({ open, onOpenChange, onSave, busy }: { open: boolean; onOpenChange: (o: boolean) => void; onSave: (name: string) => Promise<void>; busy: boolean }) {
  const [name, setName] = React.useState("");
  const [error, setError] = React.useState<string | undefined>();
  React.useEffect(() => {
    if (open) {
      setName("");
      setError(undefined);
    }
  }, [open]);
  const submit = async () => {
    if (name.trim() === "") {
      setError("Give the view a name.");
      return;
    }
    try {
      await onSave(name.trim());
      onOpenChange(false);
    } catch (e) {
      const d = describeError(e);
      setError(d.detail ?? d.title);
    }
  };
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      size="sm"
      title="Save this view"
      description="Saves the filters and sort order, so you can come back to them from the view menu."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" loading={busy} onClick={submit}>
            Save view
          </Button>
        </>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="Name" error={error}>
          <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={60} autoFocus />
        </Field>
      </form>
    </Dialog>
  );
}
