import * as React from "react";
import { Badge, Card, Checkbox, CodeBlock, RadioGroup } from "@kestiro/ui";
import type { RecoveryAction, RecoveryOperation, RecoveryPreview, RecoveryRowGroup, RecoveryTable } from "../../api";
import { absoluteTime, count } from "../../lib/format";
import { plural } from "../../lib/words";

/** What a person decided. A choice for a whole row or table has an empty field. */
export type Keep = "current" | "original";
export interface Choice {
  seq: number;
  field: string;
  keep: Keep;
  /** The item blocked the recovery until somebody decided. */
  decides?: boolean;
}
export type Choices = Record<string, Choice>;
export type SetChoices = React.Dispatch<React.SetStateAction<Choices>>;

export const choiceKey = (seq: number, field: string) => `${seq}:${field}`;

export const actionWords: Record<RecoveryAction, { label: string; tab: string; description: string }> = {
  restore: { label: "Restore", tab: "To restore", description: "Fields the agent changed go back to their value before the agent ran." },
  reinsert: { label: "Put back", tab: "Deleted rows", description: "Rows the agent deleted are put back." },
  delete: { label: "Remove", tab: "Rows the agent added", description: "Rows the agent created are removed." },
  void: { label: "Void", tab: "To void", description: "Records that cannot be deleted (orders, invoices) are voided instead." },
  merge: { label: "Merge", tab: "Human edits kept", description: "The agent's changes are undone; edits people made since are kept." },
  conflict: { label: "Conflict", tab: "Conflicts", description: "A person changed the same field after the agent. You choose which value to keep." },
  keep: { label: "Left as it is", tab: "Left as they are", description: "Rows Kestiro does not touch, each with the reason. Look at them yourself." },
};

export const actionOrder: RecoveryAction[] = ["restore", "reinsert", "delete", "void", "merge", "conflict", "keep"];

export function show(v: unknown): string {
  if (v === undefined) return "—";
  if (v === null) return "empty";
  if (typeof v === "string") return showText(v);
  return JSON.stringify(v);
}

/** A change record has no type for bytes: they are text that starts with "kst:blob:". */
function showText(v: string): string {
  if (v.startsWith("kst:text:")) return v.slice(9);
  if (!v.startsWith("kst:blob:")) return v;
  const hex = v.slice(9);
  const bytes = plural(hex.length / 2, "byte");
  return hex.length > 64 ? `0x${hex.slice(0, 64)}… (${bytes})` : `0x${hex} (${bytes})`;
}

export function pkLabel(pk: Record<string, unknown>): string {
  return Object.entries(pk)
    .map(([k, v]) => `${k} ${show(v)}`)
    .join(", ");
}

/** Skip or Original for one row or table; nothing is chosen until the person does. */
export function WholeChoice({
  seq,
  what,
  needed,
  canGoBack,
  goBackLabel,
  choices,
  setChoices,
  editable,
}: {
  seq: number;
  what: string;
  needed?: boolean;
  canGoBack?: boolean;
  goBackLabel: string;
  choices: Choices;
  setChoices: SetChoices;
  editable: boolean;
}) {
  const key = choiceKey(seq, "");
  const value = choices[key]?.keep ?? (needed ? "" : "current");
  const options: { value: Keep; label: string }[] = [{ value: "current", label: "Skip: leave it as it is" }];
  if (canGoBack) options.push({ value: "original", label: `Original: ${goBackLabel}` });
  return (
    <RadioGroup
      aria-label={`What to do with ${what}`}
      orientation="horizontal"
      disabled={!editable}
      value={value as Keep}
      onValueChange={(keep) => setChoices((prev) => ({ ...prev, [key]: { seq, field: "", keep, decides: needed } }))}
      options={options}
    />
  );
}

/* ------------------------------------------------------------ to decide first */

export function undecidedLeft(p: RecoveryPreview, choices: Choices): number {
  const made = Object.values(choices).filter((c) => c.decides).length;
  return Math.max(0, (p.undecided ?? 0) - made);
}

export function DecideFirst({ preview: p, choices, leaveBlocked, setLeaveBlocked }: { preview: RecoveryPreview; choices: Choices; leaveBlocked: boolean; setLeaveBlocked: (v: boolean) => void }) {
  const total = p.undecided ?? 0;
  if (total === 0) return null;
  const left = undecidedLeft(p, choices);
  return (
    <Card attention as="section" aria-labelledby="decide-title" className="flex flex-col gap-2">
      <h2 id="decide-title" className="text-subheading text-text">
        {total === 1 ? "One item needs your decision first" : `${count(total)} items need your decision first`}
      </h2>
      <p className="text-body-sm text-text-2">
        Kestiro writes nothing until each of them is decided. They are marked “Decide” below, with the reason.{" "}
        {left === 0 || leaveBlocked ? "Everything is decided." : `${count(left)} left.`}
      </p>
      <Checkbox
        checked={leaveBlocked}
        onCheckedChange={setLeaveBlocked}
        label="Leave everything that cannot be put back as it is"
        description="The rest of the recovery still runs. Items you decided yourself keep your choice."
      />
    </Card>
  );
}

/* ------------------------------------------------------------ tables that come back */

export function TablesSection({ tables, sources, choices, setChoices, editable }: { tables: RecoveryTable[]; sources: number; choices: Choices; setChoices: SetChoices; editable: boolean }) {
  return (
    <Card as="section" aria-labelledby="tables-title" className="flex flex-col gap-3">
      <div>
        <h2 id="tables-title" className="text-subheading text-text">
          Tables that change
        </h2>
        <p className="text-label font-normal text-text-2">Kestiro saved these tables before the agent changed them. They are handled before the rows.</p>
      </div>
      <ol aria-label="Tables" className="flex flex-col gap-2">
        {tables.map((t) => (
          <li key={t.seq} className="flex flex-col gap-2 rounded-panel border border-border-1 bg-card px-3 py-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={t.needs_choice ? "medium" : "outline"}>{t.needs_choice ? "Decide" : t.title}</Badge>
              <span className="font-mono text-label break-all text-text">
                {sources > 1 ? `${t.source} · ` : ""}
                {t.table}
              </span>
              {t.rows_back > 0 ? <span className="text-label font-normal text-text-2">{plural(t.rows_back, "row")} come back</span> : null}
            </div>
            <p className="text-body-sm text-text">{t.note}</p>
            {t.steps.length > 0 ? (
              <ul aria-label={`What happens to ${t.table}`} className="list-disc pl-5 text-body-sm text-text-2">
                {t.steps.map((s, i) => (
                  <li key={i}>{s}</li>
                ))}
              </ul>
            ) : null}
            {t.kept && t.kept.length > 0 ? (
              <ul aria-label={`What stays in ${t.table}`} className="list-disc pl-5 text-body-sm text-text-2">
                {t.kept.map((s, i) => (
                  <li key={i}>{s}</li>
                ))}
              </ul>
            ) : null}
            {t.statement ? (
              <details>
                <summary className="cursor-pointer text-label font-medium text-link">What the agent ran, {absoluteTime(t.at)}</summary>
                <CodeBlock code={t.statement} language="sql" wrap maxHeight={200} className="mt-1.5" />
              </details>
            ) : null}
            {t.needs_choice ? (
              <WholeChoice seq={t.seq} what={t.table} needed canGoBack={t.can_go_back} goBackLabel="put the whole saved table back" choices={choices} setChoices={setChoices} editable={editable} />
            ) : null}
          </li>
        ))}
      </ol>
    </Card>
  );
}

/* ------------------------------------------------------------ many rows at once */

export function GroupsSection({ groups, sources, renderRow }: { groups: RecoveryRowGroup[]; sources: number; renderRow: (op: RecoveryOperation) => React.ReactNode }) {
  return (
    <ul aria-label="Rows handled together" className="flex flex-col gap-2">
      {groups.map((g) => (
        <li key={`${g.source}/${g.table}/${g.action}`} className="flex flex-col gap-2 rounded-panel border border-border-1 bg-card px-3 py-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="outline">{actionWords[g.action].label}</Badge>
            <span className="font-mono text-label break-all text-text">
              {sources > 1 ? `${g.source} · ` : ""}
              {g.table}
            </span>
            <span className="text-label font-semibold text-text">{plural(g.rows, "row")}</span>
          </div>
          <p className="text-body-sm text-text-2">{g.note}</p>
          {g.fields.length > 0 ? (
            <p className="text-label font-normal text-text-2">
              Fields:{" "}
              {g.fields.map((f, i) => (
                <React.Fragment key={f.field}>
                  {i > 0 ? ", " : ""}
                  <span className="font-mono text-text">{f.field}</span> ({count(f.rows)})
                </React.Fragment>
              ))}
            </p>
          ) : null}
          {g.sample.length > 0 ? (
            <details>
              <summary className="cursor-pointer text-label font-medium text-link">
                Show {g.sample.length} of these {count(g.rows)} rows
              </summary>
              <ol aria-label={`Some rows of ${g.table}`} className="mt-1.5 flex flex-col gap-2">
                {g.sample.map((op) => renderRow(op))}
              </ol>
            </details>
          ) : null}
        </li>
      ))}
    </ul>
  );
}

/* ------------------------------------------------------------ notes */

const SHOWN = 5;

export function NotesSection({ notes, sources }: { notes: { source: string; text: string }[]; sources: number }) {
  const line = (n: { source: string; text: string }, i: number) => (
    <li key={i}>
      {sources > 1 ? <span className="font-mono text-label text-text">{n.source}: </span> : null}
      {n.text}
    </li>
  );
  return (
    <Card as="section" aria-labelledby="notes-title" className="flex flex-col gap-2">
      <h2 id="notes-title" className="text-subheading text-text">
        Good to know before you apply
      </h2>
      <ul className="list-disc pl-5 text-body-sm text-text-2">{notes.slice(0, SHOWN).map(line)}</ul>
      {notes.length > SHOWN ? (
        <details>
          <summary className="cursor-pointer text-label font-medium text-link">Show {notes.length - SHOWN} more</summary>
          <ul className="mt-1.5 list-disc pl-5 text-body-sm text-text-2">{notes.slice(SHOWN).map(line)}</ul>
        </details>
      ) : null}
    </Card>
  );
}
