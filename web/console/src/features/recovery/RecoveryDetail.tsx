import * as React from "react";
import { Link, useParams } from "react-router";
import { Badge, Banner, Button, Card, ConfirmDialog, EmptyState, LoadingState, PageHeader, RadioGroup, Stat, StatusPill, Tabs, useToast, type Status as PillStatus } from "@kestiro/ui";
import { CircleCheck, CircleX, FileSearch, RotateCcw, ShieldCheck } from "lucide-react";
import {
  describeError,
  useApplyRecovery,
  useContinueRecovery,
  useRecovery,
  useRecoveryPreview,
  useUndoRecovery,
  useVerifyRecovery,
  type Money,
  type Recovery,
  type RecoveryAction,
  type RecoveryCheckResult,
  type RecoveryOperation,
  type RecoveryPreview,
  type RecoveryStatus,
  type RecoveryTotals,
} from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime, count } from "../../lib/format";
import { sound } from "../../lib/sound";
import { plural } from "../../lib/words";
import { BackLink, ReasonDialog } from "../protect/parts";
import { actorName, recoveryStatusWords } from "../protect/words";
import {
  actionOrder,
  actionWords,
  choiceKey,
  DecideFirst,
  GroupsSection,
  NotesSection,
  pkLabel,
  show,
  TablesSection,
  undecidedLeft,
  WholeChoice,
  type Choices,
  type Keep,
  type SetChoices,
} from "./RecoveryParts";

export function recoveryStatusPill(s: RecoveryStatus): PillStatus {
  switch (s) {
    case "building":
    case "applying":
    case "undoing":
      return "running";
    case "waiting_for_approval":
      return "waiting";
    case "applied":
    case "verified":
      return "done";
    case "failed":
      return "failed";
    default:
      return "idle";
  }
}

/** "312 to restore · 9 human edits kept · 2 conflicts". */
export function totalsLine(t: RecoveryTotals): string {
  const parts: string[] = [];
  if (t.tables) parts.push(`${plural(t.tables, "table")} to change back`);
  const restore = t.restore + t.reinsert + t.delete + t.void;
  if (restore) parts.push(`${count(restore)} to put back`);
  if (t.merge) parts.push(`${plural(t.merge, "row")} with human edits kept`);
  if (t.conflict) parts.push(plural(t.conflict, "conflict"));
  if (t.keep) parts.push(`${count(t.keep)} left as ${t.keep === 1 ? "it is" : "they are"}`);
  return parts.length ? parts.join(" · ") : "Nothing to change";
}

export function formatMoney(m: Money): string {
  try {
    return (m.amount_minor / 100).toLocaleString("en-US", { style: "currency", currency: m.currency });
  } catch {
    return `${(m.amount_minor / 100).toFixed(2)} ${m.currency}`;
  }
}

/* ------------------------------------------------------------ page */

export function RecoveryDetail() {
  const { id } = useParams();
  const q = useRecovery(id);
  usePageTitle("Recovery");
  return (
    <div className="flex flex-col gap-4">
      <BackLink to="/recovery">All of Recovery</BackLink>
      <QueryState query={q} loadingLabel="Loading the recovery" errorTitle="Could not load this recovery" what="this recovery">
        {(r) => <RecoveryView recovery={r} />}
      </QueryState>
    </div>
  );
}

function RecoveryView({ recovery: r }: { recovery: Recovery }) {
  const [choices, setChoices] = React.useState<Choices>({});
  const [check, setCheck] = React.useState<RecoveryCheckResult | null>(null);
  const hasPreview = r.status !== "building" && (r.status !== "failed" || !!r.plan_hash);

  return (
    <>
      <PageHeader
        title={`Recovery of ${plural(r.session_ids.length, "agent session")}`}
        description={`Started ${absoluteTime(r.created_at)}${r.approved_by ? ` · approved by ${actorName(r.approved_by)}` : ""}`}
        meta={<StatusPill status={recoveryStatusPill(r.status)}>{recoveryStatusWords[r.status]}</StatusPill>}
      />
      <p className="text-body-sm text-text-2">
        Sessions:{" "}
        {r.session_ids.map((s, i) => (
          <React.Fragment key={s}>
            {i > 0 ? ", " : ""}
            <Link to={`/agents/sessions/${encodeURIComponent(s)}`} className="text-link underline-offset-2 hover:underline">
              {s}
            </Link>
          </React.Fragment>
        ))}
        {r.incident_id ? (
          <>
            {" · "}
            <Link to={`/incidents/${encodeURIComponent(r.incident_id)}`} className="text-link underline-offset-2 hover:underline">
              the incident
            </Link>
          </>
        ) : null}
      </p>
      <StatusBanner recovery={r} />
      {r.notes && r.notes.length > 0 ? (
        <ul aria-label="About this recovery" className="list-disc pl-5 text-body-sm text-text-2">
          {r.notes.map((n, i) => (
            <li key={i}>{n}</li>
          ))}
        </ul>
      ) : null}
      {r.status === "building" ? <LoadingState loading delay={0} label="Building the preview. This reads the change history and changes nothing." variant="skeleton" rows={6} /> : null}
      {hasPreview ? <PreviewSection recovery={r} choices={choices} setChoices={setChoices} onChecked={setCheck} /> : null}
      {check ? <CheckResult result={check} /> : null}
    </>
  );
}

function StatusBanner({ recovery: r }: { recovery: Recovery }) {
  if ((r.status === "applied" || r.status === "verified") && r.failure_reasons?.length) {
    return <Banner tone="warn" title="Not undone">{r.failure_reasons.join(" ")}</Banner>;
  }
  switch (r.status) {
    case "draft":
      return r.failure_reasons?.length ? <Banner tone="warn" title="Not applied">{r.failure_reasons.join(" ")}</Banner> : null;
    case "failed":
      return (
        <Banner tone="danger" title={r.can_continue ? "This recovery stopped partway" : "This recovery failed"} action={r.can_continue ? <ContinueButton recovery={r} /> : undefined}>
          {r.failure_reasons?.length ? r.failure_reasons.join(" ") : "Nothing was changed. Build a new preview to try again."}
          {r.recovered_in?.length ? ` Finished in: ${r.recovered_in.join(", ")}.` : ""}
          {r.can_continue ? " Your approval still covers the rest of the plan." : ""}
        </Banner>
      );
    case "waiting_for_approval":
      return (
        <Banner
          tone="warn"
          title="Waiting for approval"
          action={
            r.approval_id ? (
              <Link to={`/approvals/${encodeURIComponent(r.approval_id)}`} className="text-label font-semibold text-link underline-offset-2 hover:underline">
                Open the approval
              </Link>
            ) : undefined
          }
        >
          The automation level here needs a person to approve before Kestiro changes data. Nothing has changed yet.
        </Banner>
      );
    case "applying":
      return <Banner title="Applying the recovery">Kestiro is putting the rows back exactly as the preview shows. This page updates by itself.</Banner>;
    case "applied":
      return (
        <Banner tone="success" title={`Applied ${r.applied_at ? absoluteTime(r.applied_at) : ""}`}>
          Check the result to confirm every row matches the preview. You can still undo this recovery.
        </Banner>
      );
    case "verified":
      return (
        <Banner tone="success" title="Applied and checked">
          {r.verified_at ? `Checked ${absoluteTime(r.verified_at)}. ` : ""}Every row matches the preview. You can still undo this recovery.
        </Banner>
      );
    case "undoing":
      return <Banner title="Undoing the recovery">The rows go back to how they were before the recovery. This page updates by itself.</Banner>;
    case "undone":
      return <Banner title={`Recovery undone ${r.undone_at ? absoluteTime(r.undone_at) : ""}`}>The data is back to how it was before this recovery was applied.</Banner>;
    default:
      return null;
  }
}

function ContinueButton({ recovery: r }: { recovery: Recovery }) {
  const go = useContinueRecovery();
  const toast = useToast();
  return (
    <Button
      size="sm"
      loading={go.isPending}
      loadingLabel="Continuing…"
      onClick={async () => {
        try {
          await go.mutateAsync(r.id);
          toast.show({ tone: "success", title: "Continuing the recovery", description: "This page updates when it is done." });
        } catch (e) {
          const d = describeError(e);
          toast.show({ tone: "error", title: "Could not continue", description: d.detail ?? d.title });
        }
      }}
    >
      Continue
    </Button>
  );
}

/* ------------------------------------------------------------ preview */

function PreviewSection({
  recovery: r,
  choices,
  setChoices,
  onChecked,
}: {
  recovery: Recovery;
  choices: Choices;
  setChoices: SetChoices;
  onChecked: (c: RecoveryCheckResult) => void;
}) {
  const [leaveBlocked, setLeaveBlocked] = React.useState(false);
  const [action, setAction] = React.useState<"all" | RecoveryAction>("all");
  const [cursors, setCursors] = React.useState<(string | undefined)[]>([undefined]);
  const cursor = cursors[cursors.length - 1];
  const preview = useRecoveryPreview(r.id, { action: action === "all" ? undefined : action, cursor, limit: 50 });

  React.useEffect(() => setCursors([undefined]), [action]);
  // Choices name rows by their number in one plan; a new plan starts afresh.
  const plan = preview.data?.plan_hash;
  React.useEffect(() => {
    setChoices({});
    setLeaveBlocked(false);
    setCursors([undefined]);
  }, [plan, setChoices]);
  const editable = r.status === "draft";

  return (
    <QueryState query={preview} loadingLabel="Loading the preview" errorTitle="Could not load the preview" what="this preview">
      {(p) => {
        const tabs = [
          { value: "all" as const, label: "Everything", count: actionOrder.reduce((n, a) => n + (p.totals[a] ?? 0), 0) },
          ...actionOrder.filter((a) => (p.totals[a] ?? 0) > 0).map((a) => ({ value: a, label: actionWords[a].tab, count: p.totals[a] ?? 0 })),
        ];
        const sources = new Set([...(p.tables ?? []), ...(p.groups ?? []), ...p.operations].map((x) => x.source)).size;
        const groups = p.groups ?? [];
        const rows = tabs[0]!.count;
        return (
          <>
            <ImpactSummary preview={p} />
            {editable ? <DecideFirst preview={p} choices={choices} leaveBlocked={leaveBlocked} setLeaveBlocked={setLeaveBlocked} /> : null}
            <Actions recovery={r} preview={p} choices={choices} leaveBlocked={leaveBlocked} onChecked={onChecked} />
            {p.notes && p.notes.length > 0 ? <NotesSection notes={p.notes} sources={sources} /> : null}
            {p.tables && p.tables.length > 0 ? <TablesSection tables={p.tables} sources={sources} choices={choices} setChoices={setChoices} editable={editable} /> : null}
            {rows === 0 && p.tables && p.tables.length > 0 ? null : (
              <Card as="section" aria-labelledby="preview-title" className="flex flex-col gap-3">
                <div>
                  <h2 id="preview-title" className="text-subheading text-text">
                    What changes, row by row
                  </h2>
                  <p className="text-label font-normal text-text-2">
                    The preview is exactly what will be applied (plan <span className="font-mono">{p.plan_hash.slice(0, 12)}</span>, built {absoluteTime(p.generated_at)}).
                  </p>
                </div>
                <Tabs aria-label="Filter the rows" variant="segmented" listClassName="max-w-full overflow-x-auto overflow-y-hidden" value={action} onValueChange={(v) => setAction(v)} items={tabs.map((t) => ({ value: t.value, label: t.label, count: t.count }))} />
                {action !== "all" ? <p className="text-body-sm text-text-2">{actionWords[action].description}</p> : null}
                {groups.length > 0 && cursors.length <= 1 ? <GroupsSection groups={groups} sources={sources} renderRow={(op) => <OperationRow key={op.seq} op={op} choices={choices} setChoices={setChoices} editable={false} />} /> : null}
                {p.operations.length === 0 && groups.length > 0 ? null : p.operations.length === 0 ? (
                  <EmptyState framed={false} level={3} icon={<FileSearch />} title="Nothing in this group" description="Choose another group above." />
                ) : (
                  <ol aria-label="Rows" className="flex flex-col gap-2">
                    {p.operations.map((op) => (
                      <OperationRow key={op.seq} op={op} choices={choices} setChoices={setChoices} editable={editable} />
                    ))}
                  </ol>
                )}
                {cursors.length > 1 || p.next_cursor ? (
                  <div className="flex gap-2">
                    <Button size="sm" disabled={cursors.length <= 1} onClick={() => setCursors((c) => c.slice(0, -1))}>
                      Previous rows
                    </Button>
                    <Button size="sm" disabled={!p.next_cursor} onClick={() => p.next_cursor && setCursors((c) => [...c, p.next_cursor!])}>
                      Next rows
                    </Button>
                  </div>
                ) : null}
              </Card>
            )}
          </>
        );
      }}
    </QueryState>
  );
}

function ImpactSummary({ preview: p }: { preview: RecoveryPreview }) {
  const refunds = p.impact.money.filter((m) => m.direction === "refund");
  const charges = p.impact.money.filter((m) => m.direction === "charge");
  const other = p.impact.money.filter((m) => !m.direction);
  const moneyText = p.impact.money.length === 0 ? "No money moves" : [...refunds.map((m) => `${formatMoney(m)} to refund`), ...charges.map((m) => `${formatMoney(m)} to charge`), ...other.map(formatMoney)].join(" · ");
  return (
    <section aria-labelledby="impact-title" className="flex flex-col gap-3">
      <h2 id="impact-title" className="text-subheading text-text">
        {totalsLine(p.totals)}
      </h2>
      <ul className="grid grid-cols-2 gap-3 lg:grid-cols-4" aria-label="Impact">
        <li>
          <Stat label="Rows" value={count(p.impact.rows)} />
        </li>
        <li>
          <Stat label="Customers" value={count(p.impact.customers)} />
        </li>
        <li>
          <Stat label="Orders" value={count(p.impact.orders)} />
        </li>
        <li>
          <Stat
            label="Money"
            value={
              // A tile is narrow on a phone and an amount can be long.
              <span className="wrap-anywhere max-sm:text-subheading">
                {p.impact.money.length === 0 ? "None" : p.impact.money.length === 1 ? formatMoney(p.impact.money[0]!) : plural(p.impact.money.length, "amount")}
              </span>
            }
            hint={p.impact.money.length === 1 ? (refunds.length ? "to refund" : charges.length ? "to charge" : "in amounts put back") : moneyText}
          />
        </li>
      </ul>
      {p.money_tasks && p.money_tasks.length > 0 ? (
        <Card attention className="flex flex-col gap-2">
          <h3 className="text-subheading text-text">Money Kestiro cannot move for you</h3>
          <p className="text-body-sm text-text-2">Rows can be put back, but payments already sent must be handled in your payment provider. Each one is listed here.</p>
          {(p.money_tasks_total ?? 0) > p.money_tasks.length ? (
            <p className="text-body-sm text-text-2">
              Showing the first {count(p.money_tasks.length)} of {count(p.money_tasks_total ?? 0)}. After the recovery, <span className="font-mono">kestiro recover tasks</span> lists them all.
            </p>
          ) : null}
          <ul className="flex flex-col gap-1.5" aria-label="Money to handle by hand">
            {p.money_tasks.map((t, i) => (
              <li key={i} className="text-body-sm text-text">
                <span className="font-semibold">{formatMoney(t.amount)}</span>
                {t.customer ? ` · customer ${t.customer}` : ""}
                {t.order && !t.reason.includes(t.order) ? ` · order ${t.order}` : ""} · {t.reason}
                {t.link ? (
                  <>
                    {" · "}
                    <a href={t.link} target="_blank" rel="noreferrer noopener" className="text-link underline-offset-2 hover:underline">
                      Open it
                    </a>
                  </>
                ) : null}
              </li>
            ))}
          </ul>
        </Card>
      ) : null}
    </section>
  );
}

/* ------------------------------------------------------------ one row */

function FieldChanges({ op }: { op: RecoveryOperation }) {
  const fields = op.fields_restored ?? Object.keys(op.target ?? {});
  if (fields.length === 0) return null;
  return (
    <table className="w-full text-left text-label">
      <caption className="sr-only">Field values for {pkLabel(op.pk)}</caption>
      <thead>
        <tr className="text-text-2">
          <th scope="col" className="py-1 pr-3 font-medium">
            Field
          </th>
          <th scope="col" className="py-1 pr-3 font-medium">
            Now
          </th>
          <th scope="col" className="py-1 font-medium">
            After the recovery
          </th>
        </tr>
      </thead>
      <tbody>
        {fields.map((f) => (
          <tr key={f} className="border-t border-border-1 align-top">
            <th scope="row" className="py-1 pr-3 font-mono font-normal text-text">
              {f}
            </th>
            <td className="py-1 pr-3 font-mono break-all text-text-2">{show(op.current?.[f])}</td>
            <td className="py-1 font-mono break-all text-text">{show(op.target?.[f] ?? op.before?.[f])}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function ConflictFields({ op, choices, setChoices, editable }: { op: RecoveryOperation; choices: Choices; setChoices: SetChoices; editable: boolean }) {
  return (
    <div className="flex flex-col gap-3">
      {(op.conflicts ?? []).map((c) => {
        const key = choiceKey(op.seq, c.field);
        const value: Keep = choices[key]?.keep ?? c.default_keep ?? "current";
        return (
          <div key={c.field} className="rounded-menu border border-medium-border p-3">
            <p className="mb-2 text-body-sm font-semibold text-text">
              Field <span className="font-mono">{c.field}</span>
            </p>
            <dl className="mb-2 grid grid-cols-1 gap-2 sm:grid-cols-3">
              <div>
                <dt className="text-label font-normal text-text-2">Before the agent</dt>
                <dd className="font-mono text-label break-all text-text">{show(c.original)}</dd>
              </div>
              <div>
                <dt className="text-label font-normal text-text-2">The agent changed it to</dt>
                <dd className="font-mono text-label break-all text-text">{show(c.agent_value)}</dd>
              </div>
              <div>
                <dt className="text-label font-normal text-text-2">Then {c.later_actor ? actorName(c.later_actor) : "someone"} changed it to</dt>
                <dd className="font-mono text-label break-all text-text">{show(c.later_value)}</dd>
              </div>
            </dl>
            <RadioGroup
              aria-label={`Value to keep for ${c.field}`}
              orientation="horizontal"
              disabled={!editable}
              value={value}
              onValueChange={(keep) => setChoices((prev) => ({ ...prev, [key]: { seq: op.seq, field: c.field, keep } }))}
              options={[
                { value: "current", label: `Keep the later change (${show(c.later_value)})` },
                { value: "original", label: `Go back to before the agent (${show(c.original)})` },
              ]}
            />
          </div>
        );
      })}
    </div>
  );
}

function OperationRow({ op, choices, setChoices, editable }: { op: RecoveryOperation; choices: Choices; setChoices: SetChoices; editable: boolean }) {
  const w = actionWords[op.action];
  return (
    <li className="flex flex-col gap-2 rounded-panel border border-border-1 bg-card px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={op.needs_choice || op.action === "conflict" ? "medium" : op.action === "merge" ? "verified" : "outline"}>{op.needs_choice ? "Decide" : w.label}</Badge>
        <span className="font-mono text-label text-text">
          {op.source} · {op.table}
        </span>
        <span className="font-mono text-label text-text-2">{pkLabel(op.pk)}</span>
      </div>
      {op.human_edits_kept && op.human_edits_kept.length > 0 ? (
        <p className="text-label font-normal text-text-2">
          Human edits kept: <span className="font-mono text-text">{op.human_edits_kept.join(", ")}</span>
        </p>
      ) : null}
      {op.note ? <p className="text-body-sm text-text-2">{op.note}</p> : null}
      {op.needs_choice || op.can_go_back ? (
        <WholeChoice
          seq={op.seq}
          what={`${op.table} ${pkLabel(op.pk)}`}
          needed={op.needs_choice}
          canGoBack={op.can_go_back}
          goBackLabel={op.before ? "set it back to before the agent" : "remove it anyway"}
          choices={choices}
          setChoices={setChoices}
          editable={editable}
        />
      ) : null}
      {op.action === "keep" ? null : op.action === "conflict" ? <ConflictFields op={op} choices={choices} setChoices={setChoices} editable={editable} /> : <FieldChanges op={op} />}
    </li>
  );
}

/* ------------------------------------------------------------ actions */

function Actions({ recovery: r, preview: p, choices, leaveBlocked, onChecked }: { recovery: Recovery; preview: RecoveryPreview; choices: Choices; leaveBlocked: boolean; onChecked: (c: RecoveryCheckResult) => void }) {
  const apply = useApplyRecovery();
  const verify = useVerifyRecovery();
  const undo = useUndoRecovery();
  const toast = useToast();
  const [applyOpen, setApplyOpen] = React.useState(false);
  const [undoOpen, setUndoOpen] = React.useState(false);
  const canApply = r.status === "draft";
  const canVerify = r.status === "applied" || r.status === "verified";
  const canUndo = canVerify || (r.status === "failed" && !!r.recovered_in?.length);
  const nothing = p.impact.rows === 0 && !p.totals.tables && !p.undecided;
  const undecided = leaveBlocked ? 0 : undecidedLeft(p, choices);
  if (!canApply && !canVerify && !canUndo) return null;

  const conflictChoices = Object.values(choices).map(({ seq, field, keep }) => ({ seq, field, keep }));

  return (
    <div className="flex flex-wrap items-center gap-2">
      {canApply ? (
        <Button variant="primary" icon={<RotateCcw aria-hidden />} disabled={undecided > 0 || nothing} aria-describedby={undecided > 0 ? "apply-why" : undefined} onClick={() => setApplyOpen(true)}>
          Approve and apply
        </Button>
      ) : null}
      {canApply && undecided > 0 ? (
        <p id="apply-why" className="text-label font-normal text-text-2">
          {undecided === 1 ? "One item needs" : `${count(undecided)} items need`} your decision first.
        </p>
      ) : null}
      {canVerify ? (
        <Button
          variant={r.status === "applied" ? "primary" : "secondary"}
          icon={<ShieldCheck aria-hidden />}
          loading={verify.isPending}
          loadingLabel="Checking…"
          onClick={async () => {
            try {
              const c = await verify.mutateAsync(r.id);
              onChecked(c);
              if (c.result === "passed") sound.play("mission-complete", `recovery-check-${r.id}-${c.checked_at}`);
              toast.show({ tone: c.result === "passed" ? "success" : "error", title: c.result === "passed" ? "Every row matches the preview" : "Some rows do not match the preview" });
            } catch (e) {
              const d = describeError(e);
              toast.show({ tone: "error", title: "Could not check the result", description: d.detail ?? d.title });
            }
          }}
        >
          Check the result
        </Button>
      ) : null}
      {canUndo ? (
        <Button variant="danger" onClick={() => setUndoOpen(true)}>
          Undo this recovery
        </Button>
      ) : null}
      <ConfirmDialog
        open={applyOpen}
        onOpenChange={setApplyOpen}
        tone="primary"
        title="Apply this recovery?"
        description={`${totalsLine(p.totals)}. The data changes exactly as the preview shows: ${plural(p.impact.rows, "row")}, ${plural(p.impact.customers, "customer")}, ${plural(p.impact.orders, "order")}.${
          p.totals.conflict ? ` Your choices for ${plural(p.totals.conflict, "conflict")} are used.` : ""
        }${leaveBlocked ? " Everything that cannot be put back stays as it is." : ""}`}
        undoNote="You can undo the recovery itself afterwards. Payments already sent are not moved; they are listed for you to handle."
        confirmLabel="Approve and apply"
        confirmingLabel="Applying…"
        onConfirm={async () => {
          try {
            const next = await apply.mutateAsync({ id: r.id, plan_hash: p.plan_hash, conflict_choices: conflictChoices.length ? conflictChoices : undefined, leave_blocked: leaveBlocked || undefined });
            sound.play("scan-start", `recovery-apply-${r.id}`);
            toast.show(
              next.status === "waiting_for_approval"
                ? { title: "Sent for approval", description: "A person has to approve before Kestiro changes data here." }
                : next.status === "building"
                  ? { title: "Reading the data once more", description: "Kestiro makes sure nothing changed since you reviewed the plan. Nothing is written yet." }
                  : { tone: "success", title: "Applying the recovery", description: "This page updates when it is done." },
            );
          } catch (e) {
            const d = describeError(e);
            toast.show({ tone: "error", title: d.title, description: d.detail ?? "Nothing was changed." });
          }
        }}
      />
      <ReasonDialog
        open={undoOpen}
        onOpenChange={setUndoOpen}
        tone="danger"
        title="Undo this recovery?"
        description="Every row this recovery changed goes back to how it was just before it was applied, including what the agent did."
        confirmLabel="Undo this recovery"
        confirmingLabel="Undoing…"
        onConfirm={async (reason) => {
          await undo.mutateAsync({ id: r.id, reason });
          toast.show({ title: "Undoing the recovery", description: "Your reason was written to the audit log." });
        }}
      />
    </div>
  );
}

function CheckResult({ result: c }: { result: RecoveryCheckResult }) {
  return (
    <Card as="section" aria-labelledby="check-title" className="flex flex-col gap-2">
      <h2 id="check-title" className="inline-flex items-center gap-2 text-subheading text-text">
        {c.result === "passed" ? <CircleCheck aria-hidden className="size-4 text-success" /> : <CircleX aria-hidden className="size-4 text-critical" />}
        {c.result === "passed" ? "The result matches the preview" : "The result does not match the preview"}
      </h2>
      <p className="text-label font-normal text-text-2">Checked {absoluteTime(c.checked_at)}</p>
      <ul className="flex flex-col gap-1" aria-label="Checks">
        {c.checks.map((x) => (
          <li key={x.name} className="flex items-start gap-2 text-body-sm text-text">
            {x.ok ? <CircleCheck aria-hidden className="mt-0.5 size-3.5 shrink-0 text-success" /> : <CircleX aria-hidden className="mt-0.5 size-3.5 shrink-0 text-critical" />}
            <span>
              <span className="sr-only">{x.ok ? "Passed:" : "Failed:"} </span>
              {x.name}
              {x.detail ? <span className="text-text-2"> · {x.detail}</span> : null}
            </span>
          </li>
        ))}
      </ul>
    </Card>
  );
}
