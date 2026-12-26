import * as React from "react";
import { useNavigate } from "react-router";
import { Banner, Button, Field, Input, RadioGroup, Select, Sheet, Textarea } from "@kestiro/ui";
import { Plus, Trash2 } from "lucide-react";
import { describeError, isApiError } from "../../api";
import { QueryState } from "../../components/States";
import { usePlaces, useSaveCheck } from "./api";
import { kindWords } from "./checkParts";
import type { BackupConfig, CheckKind, CompareConfig, HealthConfig, JobsConfig, JobStage, OrderColumns, OwnRule, RecoveryCheck, RecoveryPlace, RecoveryPlaces, WatchConfig } from "./types";

const noColumns: OrderColumns = { name: "", id: "", number: "", payment: "", amount: "", cents: null, currency: "", status: "", refunded: "", created: "" };

export const blank: { backup: BackupConfig; watch: WatchConfig; compare: CompareConfig; jobs: JobsConfig; health: HealthConfig } = {
  backup: { holds: "postgres", protects: "", folder: "", storage: "", prefix: "", account: "", resource: "", pattern: "", max_age_hours: 26, test_every_days: 7, goal_minutes: 0, image: "", rules: [] },
  watch: { folder: "", storage: "", prefix: "", action: "alert", min_files: 10, playbook: "", device: "" },
  compare: { stripe: "", store: "", database: "", table: noColumns, days: 30, wait_minutes: 30 },
  jobs: { agents: true, place: "", table: "", key: "", moved: "", only: "", stuck_minutes: 60, steps: [], back: {}, days: 30 },
  health: { place: "", rules: [], ignore: [] },
};

const intervals = [
  { value: "60", label: "Every hour" },
  { value: "360", label: "Every 6 hours" },
  { value: "1440", label: "Every day" },
  { value: "10080", label: "Every week" },
  { value: "0", label: "Only by hand" },
];

const usual: Record<CheckKind, number> = { backup: 1440, watch: 0, compare: 1440, jobs: 60, health: 1440 };

/** A panel that sets a check up, or changes its settings. */
export function CheckForm({ kind, check, open, onOpenChange }: { kind: CheckKind; check?: RecoveryCheck; open: boolean; onOpenChange: (open: boolean) => void }) {
  const w = kindWords[kind];
  const places = usePlaces(open);
  return (
    <Sheet open={open} onOpenChange={onOpenChange} width={520} title={check ? `Change ${check.name}` : w.add} description={check ? "The check runs again when you save." : undefined}>
      {open ? (
        <QueryState query={places} loadingLabel="Loading what can be checked" errorTitle="Could not load what can be checked" what="recovery checks">
          {(p) => <Form kind={kind} check={check} places={p} onDone={() => onOpenChange(false)} />}
        </QueryState>
      ) : null}
    </Sheet>
  );
}

interface PartProps<C> {
  c: C;
  set: (over: Partial<C>) => void;
  places: RecoveryPlaces;
}

function Form({ kind, check, places, onDone }: { kind: CheckKind; check?: RecoveryCheck; places: RecoveryPlaces; onDone: () => void }) {
  const navigate = useNavigate();
  const save = useSaveCheck();
  const [name, setName] = React.useState(check?.name ?? "");
  const [every, setEvery] = React.useState(String(check?.every_minutes ?? usual[kind]));
  const [c, setC] = React.useState<object>(() => ({ ...blank[kind], ...((check?.config as object) ?? {}) }));
  const [tried, setTried] = React.useState(false);
  const set = (over: object) => setC((was) => ({ ...was, ...over }));
  const server = isApiError(save.error) ? save.error.fieldErrors() : {};
  const d = save.isError && !Object.keys(server).length ? describeError(save.error) : null;
  const options = intervals.some((i) => i.value === every) ? intervals : [...intervals, { value: every, label: `Every ${every} minutes` }];
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (!name.trim()) return;
    try {
      const it = await save.mutateAsync({ id: check?.id, kind, name: name.trim(), every_minutes: kind === "watch" ? 0 : Number(every), config: c });
      onDone();
      if (!check) navigate(`/recovery/checks/${encodeURIComponent(it.id)}`);
    } catch {
      /* shown above the button */
    }
  };
  return (
    <form className="flex flex-col gap-4" onSubmit={submit} noValidate>
      {check ? null : (
        <Field label="Name" required error={(tried && !name.trim() ? "Enter a name." : undefined) ?? server.name}>
          <Input value={name} maxLength={80} autoComplete="off" onChange={(e) => setName(e.target.value)} placeholder={{ backup: "Shop database", watch: "Documents", compare: "Shop and Stripe", jobs: "Orders", health: "Shop data" }[kind]} />
        </Field>
      )}
      {kind === "backup" ? <BackupPart c={c as BackupConfig} set={set} places={places} /> : null}
      {kind === "watch" ? <WatchPart c={c as WatchConfig} set={set} places={places} /> : null}
      {kind === "compare" ? <ComparePart c={c as CompareConfig} set={set} places={places} /> : null}
      {kind === "jobs" ? <JobsPart c={c as JobsConfig} set={set} places={places} /> : null}
      {kind === "health" ? <HealthPart c={c as HealthConfig} set={set} places={places} /> : null}
      {kind === "watch" ? null : (
        <Field label="How often">
          <Select options={options} value={every} onValueChange={(v) => setEvery(v ?? "0")} />
        </Field>
      )}
      {d ? <Banner tone="danger" title={check ? "It was not saved" : "It was not set up"}>{d.detail ?? d.title}</Banner> : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" loading={save.isPending} loadingLabel="Saving…">
          {check ? "Save changes" : w(kind)}
        </Button>
        <Button type="button" variant="ghost" onClick={onDone}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

const w = (kind: CheckKind) => ({ backup: "Add and check", watch: "Start watching", compare: "Compare now", jobs: "Look now", health: "Check now" })[kind];

const list = (ps: RecoveryPlace[]) => ps.map((p) => ({ value: p.name, label: p.name, description: `${p.label}, ${p.where}` }));

/** Picks a recorded place, or says how to record one. */
function Pick({ label, description, places, value, onChange, command, optional }: { label: string; description?: string; places: RecoveryPlace[]; value: string; onChange: (v: string) => void; command: string; optional?: boolean }) {
  if (places.length === 0) {
    return (
      <Field label={label} optional={optional} description={<>None is recorded yet. Add one in your terminal: <code className="break-all font-mono text-[12px]">{command}</code></>}>
        <Input value="" readOnly disabled placeholder="None recorded" />
      </Field>
    );
  }
  return (
    <Field label={label} description={description} optional={optional}>
      <Select options={optional ? [{ value: "", label: "None" }, ...list(places)] : list(places)} value={value || (optional ? "" : null)} placeholder="Choose one" onValueChange={(v) => onChange(v ?? "")} />
    </Field>
  );
}

function NumberField({ label, description, value, min, max, onChange }: { label: string; description?: string; value: number; min: number; max: number; onChange: (n: number) => void }) {
  return (
    <Field label={label} description={description}>
      <Input type="number" inputMode="numeric" min={min} max={max} value={String(value)} onChange={(e) => onChange(Number(e.target.value) || 0)} />
    </Field>
  );
}

const addDatabase = "kestiro recover capture --help";
const addStore = "kestiro recover store add --help";

function BackupPart({ c, set, places }: PartProps<BackupConfig>) {
  const [inStorage, setInStorage] = React.useState(c.storage !== "" && c.holds !== "storage");
  const database = c.holds === "postgres" || c.holds === "mysql";
  const files = database || c.holds === "files";
  const mine = places.databases.filter((d) => (c.holds === "postgres" ? d.kind === "postgres" : d.kind === "mysql" || d.kind === "mariadb"));
  return (
    <>
      <Field label="What is backed up">
        <Select
          value={c.holds}
          onValueChange={(v) => set({ holds: (v ?? "postgres") as BackupConfig["holds"], protects: "", folder: "", storage: "", account: "", resource: "" })}
          options={[
            { value: "postgres", label: "PostgreSQL database", description: "Files made by pg_dump or pg_dumpall" },
            { value: "mysql", label: "MySQL or MariaDB database", description: "Files made by mysqldump or mariadb-dump" },
            { value: "files", label: "Files", description: "Archives (tar, zip) or copies of folders" },
            { value: "storage", label: "File storage", description: "Older versions that S3-compatible storage keeps" },
            { value: "cloud", label: "Cloud database or disk", description: "Backups that AWS, Google Cloud or Azure makes" },
          ]}
        />
      </Field>
      {files ? (
        <>
          <RadioGroup
            label="Where the backups are"
            orientation="horizontal"
            value={inStorage ? "storage" : "folder"}
            onValueChange={(v) => {
              setInStorage(v === "storage");
              set({ folder: "", storage: "" });
            }}
            options={[
              { value: "folder", label: "Folder on this computer" },
              { value: "storage", label: "File storage" },
            ]}
          />
          {inStorage ? (
            <Pick label="Storage" places={places.storage} value={c.storage} onChange={(v) => set({ storage: v })} command={addStore} />
          ) : (
            <Field label="Folder" required>
              <Input mono value={c.folder} autoComplete="off" spellCheck={false} placeholder="/var/backups/shop" onChange={(e) => set({ folder: e.target.value })} />
            </Field>
          )}
          <Field label="File names" optional description="Only files that match count as backups.">
            <Input mono value={c.pattern} autoComplete="off" spellCheck={false} placeholder="*.dump.gz" onChange={(e) => set({ pattern: e.target.value })} />
          </Field>
        </>
      ) : null}
      {c.holds === "storage" ? <Pick label="Storage" places={places.storage} value={c.storage} onChange={(v) => set({ storage: v })} command={addStore} /> : null}
      {c.holds === "cloud" ? (
        <>
          <Pick label="Cloud account" places={places.accounts} value={c.account} onChange={(v) => set({ account: v })} command="kestiro accounts setup aws" />
          <Field label="Name of the database or disk" required>
            <Input mono value={c.resource} autoComplete="off" spellCheck={false} onChange={(e) => set({ resource: e.target.value })} />
          </Field>
        </>
      ) : null}
      {(c.holds === "storage" || (files && inStorage)) && c.storage ? (
        <Field label="Only names that start with" optional>
          <Input mono value={c.prefix} autoComplete="off" spellCheck={false} placeholder="nightly/" onChange={(e) => set({ prefix: e.target.value })} />
        </Field>
      ) : null}
      {database && mine.length ? <Pick label="Database in use" optional description="Kestiro compares the restored tables with it." places={mine} value={c.protects} onChange={(v) => set({ protects: v })} command={addDatabase} /> : null}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <NumberField label="Newest backup, at most (hours)" value={c.max_age_hours} min={1} max={8784} onChange={(n) => set({ max_age_hours: n })} />
        {c.holds === "cloud" ? null : <NumberField label="Test a restore every (days)" description="0 is only by hand." value={c.test_every_days} min={0} max={366} onChange={(n) => set({ test_every_days: n })} />}
        <NumberField label="Recovery may take (minutes)" description="0 is no goal." value={c.goal_minutes} min={0} max={100000} onChange={(n) => set({ goal_minutes: n })} />
      </div>
      {database ? <Rules label="Checks after a restore" description="A statement that returns no rows when the restored data is right." rules={c.rules ?? []} onChange={(rules) => set({ rules })} /> : null}
      {database && !places.can_restore ? <Banner tone="warn" title="Databases cannot be restored on this computer yet">{places.restore_why} You can still write down a restore you did yourself.</Banner> : null}
    </>
  );
}

function WatchPart({ c, set, places }: PartProps<WatchConfig>) {
  const [inStorage, setInStorage] = React.useState(c.storage !== "");
  return (
    <>
      <RadioGroup
        label="What to watch"
        orientation="horizontal"
        value={inStorage ? "storage" : "folder"}
        onValueChange={(v) => {
          setInStorage(v === "storage");
          set({ folder: "", storage: "", prefix: "" });
        }}
        options={[
          { value: "folder", label: "Folder on this computer" },
          { value: "storage", label: "File storage" },
        ]}
      />
      {inStorage ? (
        <Pick label="Storage" places={places.storage} value={c.storage} onChange={(v) => set({ storage: v })} command={addStore} />
      ) : (
        <Field label="Folder" required description="Kestiro also keeps older versions of these files from now on, so that they can be put back.">
          <Input mono value={c.folder} autoComplete="off" spellCheck={false} placeholder="/srv/documents" onChange={(e) => set({ folder: e.target.value })} />
        </Field>
      )}
      <RadioGroup
        label="When it happens"
        value={c.action}
        onValueChange={(v) => set({ action: v as WatchConfig["action"] })}
        options={[
          { value: "alert", label: "Warn me", description: "Kestiro keeps the state from before and asks whether to cut the computer off." },
          { value: "hold", label: "Warn me and stop all agents", description: "Agents also stop at once, until you let them work again." },
        ]}
      />
      <NumberField label="Files at once" description="How many files must change this way before it counts." value={c.min_files} min={3} max={10000} onChange={(n) => set({ min_files: n })} />
      <Field label="Name of this computer in your protection tool" optional description="Kestiro needs it to cut the computer off after you agree.">
        <Input mono value={c.device} autoComplete="off" spellCheck={false} onChange={(e) => set({ device: e.target.value })} />
      </Field>
      {places.plans.length ? (
        <Field label="Response plan" optional description="A plan you approved can cut the computer off without asking again.">
          <Select value={c.playbook} options={[{ value: "", label: "Always ask me" }, ...places.plans.map((p) => ({ value: p, label: p }))]} onValueChange={(v) => set({ playbook: v ?? "" })} />
        </Field>
      ) : null}
    </>
  );
}

const columnFields: { key: keyof Omit<OrderColumns, "cents">; label: string }[] = [
  { key: "name", label: "Table" },
  { key: "number", label: "Order number" },
  { key: "payment", label: "Payment number" },
  { key: "amount", label: "Amount" },
  { key: "currency", label: "Currency" },
  { key: "status", label: "Status" },
  { key: "refunded", label: "Refunded amount" },
  { key: "created", label: "Date" },
];

function ComparePart({ c, set, places }: PartProps<CompareConfig>) {
  const table = { ...noColumns, ...c.table };
  return (
    <>
      <Pick label="Stripe account" optional places={places.stripe} value={c.stripe} onChange={(v) => set({ stripe: v })} command={addStore} />
      <Pick label="Shop" optional places={places.shops} value={c.store} onChange={(v) => set({ store: v })} command={addStore} />
      <Pick label="Database" optional places={places.databases} value={c.database} onChange={(v) => set({ database: v })} command={addDatabase} />
      <p className="text-body-sm text-text-2">Choose at least two.</p>
      {c.database ? (
        <details className="rounded-control border border-border-1 px-3 py-2">
          <summary className="cursor-pointer text-body-sm font-medium text-text">Columns of the order table</summary>
          <div className="grid grid-cols-1 gap-3 pb-1 pt-3 sm:grid-cols-2">
            <p className="text-body-sm text-text-2 sm:col-span-2">Leave these empty and Kestiro finds them by their names.</p>
            {columnFields.map((f) => (
              <Field key={f.key} label={f.label} optional>
                <Input mono value={table[f.key]} autoComplete="off" spellCheck={false} onChange={(e) => set({ table: { ...table, [f.key]: e.target.value } })} />
              </Field>
            ))}
          </div>
        </details>
      ) : null}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <NumberField label="Look back (days)" value={c.days} min={1} max={730} onChange={(n) => set({ days: n })} />
        <NumberField label="Wait before it counts (minutes)" description="New orders need a moment to arrive everywhere." value={c.wait_minutes} min={0} max={10080} onChange={(n) => set({ wait_minutes: n })} />
      </div>
    </>
  );
}

/** "status=cancelled, sent_at=now" as the values a step writes. */
export function readValues(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of text.split(/[\n,]/)) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

const showValues = (v?: Record<string, string>) => Object.entries(v ?? {}).map(([k, x]) => `${k}=${x}`).join(", ");

function JobsPart({ c, set, places }: PartProps<JobsConfig>) {
  const steps = c.steps ?? [];
  const two: JobStage[] = [
    { name: "", done: "", task: "" },
    { name: "", done: "", task: "" },
  ];
  const step = (i: number, over: Partial<JobStage>) => set({ steps: steps.map((s, n) => (n === i ? { ...s, ...over } : s)) });
  return (
    <>
      <RadioGroup
        label="What to look at"
        value={c.agents ? "agents" : "table"}
        onValueChange={(v) => set(v === "agents" ? { ...blank.jobs } : { agents: false, steps: steps.length ? steps : two })}
        options={[
          { value: "agents", label: "Agent sessions", description: "Sessions that stopped in the middle of changing things." },
          { value: "table", label: "A table in my database", description: "Rows that started a job and did not reach the last step." },
        ]}
      />
      {c.agents ? null : (
        <>
          <Pick label="Database" places={places.databases} value={c.place} onChange={(v) => set({ place: v })} command={addDatabase} />
          <Field label="Table" required>
            <Input mono value={c.table} autoComplete="off" spellCheck={false} placeholder="orders" onChange={(e) => set({ table: e.target.value })} />
          </Field>
          <Field label="Only these rows" optional description="A condition on the row, which is named t.">
            <Input mono value={c.only} autoComplete="off" spellCheck={false} placeholder="t.status <> 'cancelled'" onChange={(e) => set({ only: e.target.value })} />
          </Field>
          <fieldset className="flex flex-col gap-3">
            <legend className="mb-2 text-label text-text">Steps of the job, in order</legend>
            {steps.map((s, i) => (
              <div key={i} role="group" aria-label={`Step ${i + 1}`} className="flex flex-col gap-3 rounded-control border border-border-1 p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-label text-text-2">Step {i + 1}</span>
                  {steps.length > 2 ? (
                    <Button type="button" size="sm" variant="ghost" icon={<Trash2 />} aria-label={`Remove step ${i + 1}`} onClick={() => set({ steps: steps.filter((_, n) => n !== i) })}>
                      Remove
                    </Button>
                  ) : null}
                </div>
                <Field label="Name">
                  <Input value={s.name} autoComplete="off" placeholder="Ship" onChange={(e) => step(i, { name: e.target.value })} />
                </Field>
                <Field label="Done when" description="A condition that is true when the step is done.">
                  <Input mono value={s.done} autoComplete="off" spellCheck={false} placeholder="t.shipped_at IS NOT NULL" onChange={(e) => step(i, { done: e.target.value })} />
                </Field>
                <Field label="To finish it, a person must" optional>
                  <Input value={s.task ?? ""} autoComplete="off" placeholder="Pack and send the order" onChange={(e) => step(i, { task: e.target.value || undefined })} />
                </Field>
                <Field label="To finish it, Kestiro writes" optional description="Column=value. Only after you approve.">
                  <Input mono defaultValue={showValues(s.set)} autoComplete="off" spellCheck={false} placeholder="status=ready" onChange={(e) => step(i, { set: e.target.value.trim() ? readValues(e.target.value) : undefined })} />
                </Field>
              </div>
            ))}
            <Button type="button" size="sm" variant="secondary" className="self-start" icon={<Plus />} onClick={() => set({ steps: [...steps, { name: "", done: "", task: "" }] })}>
              Add a step
            </Button>
          </fieldset>
          <Field label="To take the job back, Kestiro writes" optional description="Column=value. Only after you approve.">
            <Input mono defaultValue={showValues(c.back?.set)} autoComplete="off" spellCheck={false} placeholder="status=cancelled" onChange={(e) => set({ back: { ...c.back, set: e.target.value.trim() ? readValues(e.target.value) : undefined } })} />
          </Field>
          <Field label="To take the job back, a person must" optional>
            <Input value={c.back?.task ?? ""} autoComplete="off" onChange={(e) => set({ back: { ...c.back, task: e.target.value || undefined } })} />
          </Field>
        </>
      )}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <NumberField label="Stopped after (minutes)" value={c.stuck_minutes} min={1} max={525600} onChange={(n) => set({ stuck_minutes: n })} />
        <NumberField label="Look back (days)" value={c.days} min={1} max={730} onChange={(n) => set({ days: n })} />
      </div>
    </>
  );
}

function HealthPart({ c, set, places }: PartProps<HealthConfig>) {
  return (
    <>
      <Pick label="Database" places={places.databases} value={c.place} onChange={(v) => set({ place: v })} command={addDatabase} />
      <Field label="Leave out" optional description="Tables, or table.column, one per line.">
        <Textarea mono rows={2} defaultValue={(c.ignore ?? []).join("\n")} spellCheck={false} onChange={(e) => set({ ignore: e.target.value.split(/[\n,]/).map((s) => s.trim()).filter(Boolean) })} />
      </Field>
      <Rules label="Your own rules" description="A statement that returns the rows that are wrong." rules={c.rules ?? []} onChange={(rules) => set({ rules })} />
    </>
  );
}

function Rules({ label, description, rules, onChange }: { label: string; description: string; rules: OwnRule[]; onChange: (r: OwnRule[]) => void }) {
  const change = (i: number, over: Partial<OwnRule>) => onChange(rules.map((r, n) => (n === i ? { ...r, ...over } : r)));
  return (
    <fieldset className="flex flex-col gap-3">
      <legend className="text-label text-text">{label}</legend>
      <p className="text-body-sm text-text-2">{description}</p>
      {rules.map((r, i) => (
        <div key={i} role="group" aria-label={`Rule ${i + 1}`} className="flex flex-col gap-3 rounded-control border border-border-1 p-3">
          <Field label="Name">
            <Input value={r.name} autoComplete="off" placeholder="Shipped without payment" onChange={(e) => change(i, { name: e.target.value })} />
          </Field>
          <Field label="Statement">
            <Textarea mono rows={2} value={r.sql} spellCheck={false} placeholder="SELECT id FROM orders WHERE shipped_at IS NOT NULL AND paid_at IS NULL" onChange={(e) => change(i, { sql: e.target.value })} />
          </Field>
          <Button type="button" size="sm" variant="ghost" className="self-start" icon={<Trash2 />} aria-label={`Remove rule ${i + 1}`} onClick={() => onChange(rules.filter((_, n) => n !== i))}>
            Remove
          </Button>
        </div>
      ))}
      <Button type="button" size="sm" variant="secondary" className="self-start" icon={<Plus />} onClick={() => onChange([...rules, { name: "", sql: "" }])}>
        Add a rule
      </Button>
    </fieldset>
  );
}
