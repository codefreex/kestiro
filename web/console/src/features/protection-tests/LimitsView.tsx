import * as React from "react";
import { Badge, Banner, Button, Card, Dialog, EmptyState, Field, Input, Switch, Textarea, cn, useToast } from "@kestiro/ui";
import { BellOff, Flag, SlidersHorizontal, Undo2 } from "lucide-react";
import { describeError } from "../../api";
import { QueryState } from "../../components/States";
import { plural } from "../../lib/words";
import { REASON_MIN, When } from "../protect/parts";
import { isTighter, useMarkWrongAlarm, useSetLimit, useUnmarkWrongAlarm, useWrongAlarms, type WrongAlarm, type WrongAlarmLayer, type WrongAlarmLimit } from "./api";
import { AreaIcon, Section } from "./parts";

/** The "Wrong alarms" tab: when a layer stops ordinary use too often, it returns to record only by itself. */
export function LimitsView() {
  const q = useWrongAlarms();
  const [editing, setEditing] = React.useState<WrongAlarmLayer | null>(null);
  const [marking, setMarking] = React.useState(false);
  return (
    <div className="flex flex-col gap-8">
      <QueryState query={q} loadingLabel="Loading wrong alarms" errorTitle="Could not load the wrong alarms" what="the wrong alarms">
        {(o) => (
          <>
            <Section
              id="limits-title"
              title="Limits"
              about="A layer that reaches its limit only records from then on, and Kestiro tells you. Only records that a person marked and ordinary-use tests count. Blocks alone never do, so an attacker cannot switch protection off by causing them."
            >
              <Card padding="none">
                <ul aria-label="Limits of the protection layers">
                  {o.layers.map((l) => (
                    <LayerRow key={l.layer} layer={l} onEdit={() => setEditing(l)} />
                  ))}
                </ul>
              </Card>
            </Section>
            <Section
              id="alarms-title"
              title="Wrong alarms"
              about="Ordinary use that was stopped by mistake. Mark one here, or on the event itself under Runtime monitoring."
              action={
                <Button icon={<Flag aria-hidden />} onClick={() => setMarking(true)}>
                  Mark a record
                </Button>
              }
            >
              <Card padding="none">
                {o.alarms.length === 0 ? (
                  <EmptyState level={3} icon={<BellOff />} title="No wrong alarms" description="Nobody has marked a record, and no ordinary-use test was stopped." />
                ) : (
                  <ul aria-label="Wrong alarms">
                    {o.alarms.map((a) => (
                      <AlarmRow key={a.id} alarm={a} layer={o.layers.find((l) => l.layer === a.layer)?.name ?? a.layer} />
                    ))}
                  </ul>
                )}
              </Card>
            </Section>
          </>
        )}
      </QueryState>
      <LimitDialog layer={editing} onClose={() => setEditing(null)} />
      <MarkDialog open={marking} onOpenChange={setMarking} />
    </div>
  );
}

function limitWords(l: WrongAlarmLimit): string {
  if (!l.on) return "Never returns to record only by itself.";
  return `Returns to record only after ${plural(l.count, "wrong alarm")} in ${plural(l.hours, "hour")}, or when more than ${l.percent}% of at least ${l.at_least} stopped actions were wrong.`;
}

function LayerRow({ layer: l, onEdit }: { layer: WrongAlarmLayer; onEdit: () => void }) {
  const full = Math.min(l.wrong / Math.max(l.count, 1), 1);
  return (
    <li className="flex items-start gap-3 border-b border-border-1 px-4 py-3 last:border-b-0">
      <AreaIcon area={l.layer} />
      <div className="flex min-w-0 flex-1 flex-col gap-1.5">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-body-sm font-semibold text-text">{l.name}</h3>
          <Badge tone={l.mode === "block" ? "success" : "neutral"}>{l.mode_label}</Badge>
        </div>
        <p className="text-body-sm text-text-2">{limitWords(l)}</p>
        {l.on ? (
          <div className="flex items-center gap-3">
            <div
              role="meter"
              aria-label={`Wrong alarms of ${l.name}`}
              aria-valuemin={0}
              aria-valuemax={l.count}
              aria-valuenow={Math.min(l.wrong, l.count)}
              className="h-1.5 w-full max-w-[240px] overflow-hidden rounded-pill bg-hover"
            >
              <div
                className={cn("h-full origin-left rounded-pill transition-transform duration-500 motion-reduce:transition-none", full >= 0.8 ? "bg-critical" : full >= 0.5 ? "bg-medium" : "bg-verified")}
                style={{ transform: `scaleX(${full})` }}
              />
            </div>
            <span className="text-label font-normal whitespace-nowrap text-text-2">
              {l.wrong} of {l.count}
            </span>
          </div>
        ) : null}
        {l.last_revert ? (
          <p className="text-label font-normal break-words text-text-2">
            Returned to record only <When iso={l.last_revert.at} />: {l.last_revert.reason}.{l.last_revert.note ? ` ${l.last_revert.note}` : ""}
          </p>
        ) : null}
        {l.on && l.mode === "monitor" && l.wrong > 0 ? (
          <p className="text-label font-normal text-text-2">It stops nobody now. What you mark now does not count once it blocks.</p>
        ) : null}
      </div>
      <Button size="sm" icon={<SlidersHorizontal aria-hidden />} onClick={onEdit} aria-label={`Change the limit for "${l.name}"`}>
        Change
      </Button>
    </li>
  );
}

function AlarmRow({ alarm: a, layer }: { alarm: WrongAlarm; layer: string }) {
  const unmark = useUnmarkWrongAlarm();
  const toast = useToast();
  return (
    <li className="flex items-start gap-3 border-b border-border-1 px-4 py-3 last:border-b-0">
      <AreaIcon area={a.layer} />
      <div className="min-w-0 flex-1">
        <p className="text-body-sm break-words text-text">{a.note || (a.source === "test" ? "An ordinary-use test was stopped" : "Marked without a note")}</p>
        <p className="text-label font-normal break-words text-text-2">
          {layer} · {a.source === "test" ? "found by a protection test" : `marked by ${a.by || "a person"}`} · <When iso={a.at} />
          {a.source === "person" ? <span className="block font-mono break-all">{a.ref}</span> : null}
        </p>
      </div>
      {a.source === "person" ? (
        <Button
          size="sm"
          variant="ghost"
          icon={<Undo2 aria-hidden />}
          loading={unmark.isPending}
          loadingLabel="Taking back…"
          aria-label={`Take back the mark on ${a.ref}`}
          onClick={() =>
            unmark.mutate(a.ref, {
              onError: (e) => {
                const d = describeError(e);
                toast.show({ tone: "error", title: d.title, description: d.detail });
              },
            })
          }
        >
          Take back
        </Button>
      ) : null}
    </li>
  );
}

/* ------------------------------------------------------------------ dialogs */

type Draft = { on: boolean; count: string; percent: string; at_least: string; hours: string };

function LimitDialog({ layer, onClose }: { layer: WrongAlarmLayer | null; onClose: () => void }) {
  const set = useSetLimit();
  const toast = useToast();
  const [d, setD] = React.useState<Draft>({ on: true, count: "", percent: "", at_least: "", hours: "" });
  const [reason, setReason] = React.useState("");
  const reset = set.reset;
  React.useEffect(() => {
    if (!layer) return;
    setD({ on: layer.on, count: String(layer.count), percent: String(layer.percent), at_least: String(layer.at_least), hours: String(layer.hours) });
    setReason("");
    reset();
  }, [layer, reset]);
  const now: WrongAlarmLimit = { on: d.on, count: Number(d.count), percent: Number(d.percent), at_least: Number(d.at_least), hours: Number(d.hours) };
  const valid = [now.count, now.percent, now.at_least, now.hours].every((n) => Number.isFinite(n) && n > 0);
  const tighter = !!layer && valid && isTighter(layer, now);
  const problem = set.error ? describeError(set.error) : null;
  const number = (id: keyof Omit<Draft, "on">, label: string, description?: string) => (
    <Field label={label} description={description}>
      <Input type="number" min={1} inputMode="decimal" value={d[id]} onChange={(e) => setD({ ...d, [id]: e.target.value })} />
    </Field>
  );
  return (
    <Dialog
      open={!!layer}
      onOpenChange={(o) => !o && onClose()}
      title={layer ? `Limit for "${layer.name}"` : ""}
      description="When the limit is reached, the layer stops blocking and only records, until you let it block again."
      disablePointerDismissal
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="primary"
            loading={set.isPending}
            loadingLabel="Saving…"
            disabled={!valid || (tighter && reason.trim().length < REASON_MIN)}
            onClick={() =>
              layer &&
              set.mutate(
                { layer: layer.layer, ...now, reason: tighter ? reason.trim() : undefined },
                {
                  onSuccess: () => {
                    toast.show({ tone: "success", title: `Saved the limit for "${layer.name}"` });
                    onClose();
                  },
                },
              )
            }
          >
            Save limit
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <Switch checked={d.on} onCheckedChange={(on) => setD({ ...d, on })} label="Return to record only by itself" />
        {d.on ? (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            {number("count", "Wrong alarms")}
            {number("hours", "Within hours")}
            {number("percent", "Or a share, in percent", "Of everything the layer stopped.")}
            {number("at_least", "Share counts from", "Stopped actions, so a quiet day does not count.")}
          </div>
        ) : null}
        {tighter ? (
          <Field label="Reason" required description="The layer stops blocking sooner than now. You confirm it with your own device.">
            <Textarea rows={2} value={reason} onChange={(e) => setReason(e.target.value)} />
          </Field>
        ) : null}
        {problem ? (
          <Banner tone="danger" title={problem.title}>
            {problem.detail}
          </Banner>
        ) : null}
      </div>
    </Dialog>
  );
}

/** Asks for a note and marks a record. Without `record` the person types its id. */
export function MarkDialog({ open, onOpenChange, record }: { open: boolean; onOpenChange: (o: boolean) => void; record?: string }) {
  const mark = useMarkWrongAlarm();
  const toast = useToast();
  const [id, setId] = React.useState("");
  const [note, setNote] = React.useState("");
  const ref = record ?? id.trim();
  const reset = mark.reset;
  React.useEffect(() => {
    if (!open) {
      setId("");
      setNote("");
      reset();
    }
  }, [open, reset]);
  const problem = mark.error ? describeError(mark.error) : null;
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Mark as a wrong alarm"
      description="Kestiro counts it. At the limit the layer only records, and you confirm that mark with your own device."
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button
            variant="primary"
            loading={mark.isPending}
            loadingLabel="Marking…"
            disabled={!ref}
            onClick={() =>
              mark.mutate(
                { ref, note: note.trim() || undefined },
                {
                  onSuccess: (r) => {
                    onOpenChange(false);
                    toast.show(
                      r.revert
                        ? { title: `${r.revert.name} only records now`, description: ["The limit was reached. Attacks are still recorded.", r.revert.note].filter(Boolean).join(" ") }
                        : { tone: "success", title: "Counted as a wrong alarm" },
                    );
                  },
                },
              )
            }
          >
            Mark as wrong alarm
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {record === undefined ? (
          <Field label="Record" required description="A step of an agent session, such as ses_1a2b/12, or a refused package, such as npm:name@1.2.3.">
            <Input value={id} onChange={(e) => setId(e.target.value)} spellCheck={false} autoCapitalize="none" className="font-mono" />
          </Field>
        ) : null}
        <Field label="What was it really?" optional>
          <Input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Our own search page" />
        </Field>
        {problem ? (
          <Banner tone="danger" title={problem.title}>
            {problem.detail}
          </Banner>
        ) : null}
      </div>
    </Dialog>
  );
}
