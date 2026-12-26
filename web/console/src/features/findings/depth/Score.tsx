import * as React from "react";
import { Button, Dialog, Field, Input, LoadingState, cn, useToast } from "@kestiro/ui";
import { Calculator } from "lucide-react";
import { describeError, type FindingDetail } from "../../../api";
import { useImpact, useSaveImpact, type ImpactNumbers } from "./api";

const round = (n: number) => (Math.round(n * 10) / 10).toFixed(1);
const signed = (n: number) => (n > 0 ? `+${round(n)}` : round(n));

export function money(amount: number, currency: string): string {
  try {
    return new Intl.NumberFormat("en-US", { style: "currency", currency, maximumFractionDigits: 0 }).format(amount);
  } catch {
    return `${Math.round(amount).toLocaleString("en-US")} ${currency}`;
  }
}

/** The two scores of a finding and every step that led to the priority. */
export function ScoreBlock({ f }: { f: FindingDetail }) {
  const [editing, setEditing] = React.useState(false);
  const [grown, setGrown] = React.useState(false);
  React.useEffect(() => {
    const t = requestAnimationFrame(() => setGrown(true));
    return () => cancelAnimationFrame(t);
  }, []);
  const parts = f.score_parts ?? [];
  const c = f.cvss;
  return (
    <>
      <div className="grid grid-cols-2 gap-3">
        <Tile label="Priority" value={round(f.context_score)} hint="for this project, out of 10" strong />
        {c ? <Tile label="CVSS 4.0" value={round(c.score)} hint={c.estimated ? (c.published ? `from the published ${c.published.version} score ${round(c.published.score)}` : "estimated from the kind of flaw") : "the flaw by itself, out of 10"} /> : null}
      </div>
      {parts.length ? (
        <ol className="flex flex-col gap-1.5" aria-label="How the priority was worked out">
          {parts.map((p, i) => (
            <li key={`${p.name}-${i}`} className="grid grid-cols-[1fr_auto] gap-x-3 text-body-sm">
              <span className={cn("min-w-0 break-words", p.holds ? "text-text" : "text-text-2")}>{p.detail || p.name}</span>
              <span className={cn("font-mono text-[12px] tabular-nums", p.holds ? "text-text" : "text-text-2")}>{p.holds ? (i === 0 ? round(p.effect) : signed(p.effect)) : "0"}</span>
              <span aria-hidden className="col-span-2 h-1 overflow-hidden rounded-full bg-surface-2">
                <span className="block h-full rounded-full bg-accent motion-safe:transition-[width] motion-safe:duration-500" style={{ width: grown && p.holds ? `${Math.min(100, Math.max(0, p.effect * 10))}%` : 0, transitionDelay: `${i * 60}ms` }} />
              </span>
            </li>
          ))}
        </ol>
      ) : null}
      {f.money_at_risk ? (
        <p className="text-body-sm text-text">
          <strong className="font-semibold">{money(f.money_at_risk.amount, f.money_at_risk.currency)}</strong> could be lost, by the numbers you entered: {f.money_at_risk.how}.
        </p>
      ) : (
        <p className="text-label text-text-2">No amount of money is shown, because no numbers were entered for this project.</p>
      )}
      <div>
        <Button size="sm" variant="ghost" icon={<Calculator />} onClick={() => setEditing(true)}>
          {f.money_at_risk ? "Change the numbers" : "Enter what a loss would cost"}
        </Button>
      </div>
      {c?.vector ? <p className="font-mono text-[12px] break-all text-text-2">{c.vector}</p> : null}
      <NumbersDialog projectId={f.project_id} open={editing} onOpenChange={setEditing} />
    </>
  );
}

function Tile({ label, value, hint, strong }: { label: string; value: string; hint: string; strong?: boolean }) {
  return (
    <div className="flex min-w-0 flex-col rounded-md border border-border-1 px-3 py-2">
      <span className="text-label text-text-2">{label}</span>
      <span className={cn("text-heading font-semibold tabular-nums", strong ? "text-text" : "text-text-2")}>{value}</span>
      <span className="text-label text-text-2">{hint}</span>
    </div>
  );
}

const fields: { key: Exclude<keyof ImpactNumbers, "currency">; label: string; hint: string }[] = [
  { key: "records", label: "Personal records you keep", hint: "How many people's data the project holds." },
  { key: "cost_per_record", label: "Cost of one lost record", hint: "Fines, letters and support for one person." },
  { key: "outage_hours", label: "Hours to recover", hint: "How long you would be down." },
  { key: "outage_cost_per_hour", label: "Cost of one hour down", hint: "Lost sales and work." },
  { key: "payments_per_day", label: "Payments in one day", hint: "The amount that goes through the project." },
  { key: "serious_loss", label: "Serious from", hint: "A loss of this much raises the priority." },
];

/** The numbers behind "money at risk". Kestiro never fills in one of its own. */
export function NumbersDialog({ projectId, open, onOpenChange }: { projectId: string; open: boolean; onOpenChange: (o: boolean) => void }) {
  const saved = useImpact(projectId, open);
  const save = useSaveImpact(projectId);
  const toast = useToast();
  const [form, setForm] = React.useState<Record<string, string>>({});
  const [error, setError] = React.useState<string>();
  React.useEffect(() => {
    if (!open || !saved.data) return;
    const n = saved.data.numbers;
    setError(undefined);
    setForm({ currency: n?.currency ?? "", ...Object.fromEntries(fields.map((x) => [x.key, n?.[x.key] ? String(n[x.key]) : ""])) });
  }, [open, saved.data]);

  const send = async (numbers: ImpactNumbers | null) => {
    try {
      const r = await save.mutateAsync(numbers);
      toast.show({ tone: "success", title: numbers ? "Saved the numbers" : "Removed the numbers", description: r.findings_changed ? `${r.findings_changed} ${r.findings_changed === 1 ? "finding has" : "findings have"} a new priority or amount.` : "No finding changed." });
      onOpenChange(false);
    } catch (e) {
      const d = describeError(e);
      setError(d.detail ?? d.title);
    }
  };
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const currency = (form.currency ?? "").trim().toUpperCase();
    if (!/^[A-Z]{3}$/.test(currency)) return setError("Enter the currency as three letters, such as USD or EUR.");
    const out: ImpactNumbers = { currency };
    for (const x of fields) {
      const t = (form[x.key] ?? "").trim().replace(/[, ]/g, "");
      if (!t) continue;
      const n = Number(t);
      if (!Number.isFinite(n) || n < 0) return setError(`${x.label}: enter a number of 0 or more.`);
      out[x.key] = n;
    }
    void send(out);
  };

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="What a loss would cost"
      description="Kestiro uses only the numbers you enter here, for this project. Leave out what you do not know."
      footer={
        <>
          {saved.data?.numbers ? (
            <Button variant="ghost" disabled={save.isPending} onClick={() => void send(null)}>
              Remove the numbers
            </Button>
          ) : null}
          <Button variant="primary" type="submit" form="impact-numbers" loading={save.isPending} disabled={!saved.data}>
            Save
          </Button>
        </>
      }
    >
      {saved.isPending ? (
        <LoadingState loading label="Loading the numbers" />
      ) : (
          <form id="impact-numbers" className="grid grid-cols-1 gap-3 sm:grid-cols-2" onSubmit={submit}>
            <Field label="Currency" description="Three letters, such as USD.">
              <Input value={form.currency ?? ""} maxLength={3} spellCheck={false} onChange={(e) => setForm({ ...form, currency: e.target.value })} />
            </Field>
            {fields.map((x) => (
              <Field key={x.key} label={x.label} optional description={x.hint}>
                <Input inputMode="decimal" value={form[x.key] ?? ""} onChange={(e) => setForm({ ...form, [x.key]: e.target.value })} />
              </Field>
            ))}
            {error || saved.error ? (
              <p role="alert" className="text-body-sm text-critical sm:col-span-2">
                {error ?? describeError(saved.error).title}
              </p>
            ) : null}
          </form>
      )}
    </Dialog>
  );
}
