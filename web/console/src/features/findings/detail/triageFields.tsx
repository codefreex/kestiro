// The parts of a finding a person keeps up to date: who is looking after it, and what it would
// cost the business. Both are saved with PATCH /findings/{id} and kept in its history.
import * as React from "react";
import { Banner, Button, Field, Input, Textarea, useToast } from "@kestiro/ui";
import { Pencil, UserRound } from "lucide-react";
import { describeError, useUpdateFinding, type FindingDetail } from "../../../api";
import { absoluteTime } from "../../../lib/format";
import { actorName } from "./sections";

/** Server limits (findings.MaxAssigneeChars and findings.MaxImpactChars). */
export const MAX_ASSIGNEE_CHARS = 200;
export const MAX_IMPACT_CHARS = 4000;

/** What is wrong with a typed name or email, or undefined when it can be saved. */
export function assigneeProblem(v: string): string | undefined {
  if (/[\r\n]/.test(v)) return "Use one line.";
  if (v.trim().length > MAX_ASSIGNEE_CHARS) return `Use at most ${MAX_ASSIGNEE_CHARS} characters.`;
  return undefined;
}

/**
 * Who is looking after the finding. The local console has one person, so "Assign to me" is offered
 * first; any name or email can be typed too.
 */
export function AssigneeField({ f }: { f: Pick<FindingDetail, "uid" | "id" | "assignee"> }) {
  const update = useUpdateFinding();
  const toast = useToast();
  const [editing, setEditing] = React.useState(false);
  const [value, setValue] = React.useState("");
  const [error, setError] = React.useState<string | undefined>();
  const inputRef = React.useRef<HTMLInputElement>(null);
  const editRef = React.useRef<HTMLButtonElement>(null);

  const open = () => {
    setValue(f.assignee ?? "");
    setError(undefined);
    setEditing(true);
    requestAnimationFrame(() => inputRef.current?.focus());
  };
  const close = () => {
    setEditing(false);
    requestAnimationFrame(() => editRef.current?.focus());
  };
  const save = async (assignee: string) => {
    const problem = assigneeProblem(assignee);
    if (problem) {
      setError(problem);
      return;
    }
    try {
      const d = await update.mutateAsync({ id: f.uid, assignee: assignee.trim() });
      toast.show({ tone: "success", title: d.assignee ? `Assigned ${f.id} to ${d.assignee}` : `${f.id} is assigned to nobody` });
      close();
    } catch (e) {
      const d = describeError(e);
      setError(d.detail ?? d.title);
    }
  };

  if (!editing) {
    return (
      <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
        <span className="inline-flex min-w-0 items-center gap-1.5" data-testid="finding-assignee">
          <UserRound aria-hidden className="size-3.5 shrink-0 text-text-3" />
          <span className={f.assignee ? "truncate text-text" : "text-text-2"}>{f.assignee || "Nobody"}</span>
        </span>
        <Button ref={editRef} size="sm" variant="ghost" onClick={open} aria-label={f.assignee ? `Change who ${f.id} is assigned to` : `Assign ${f.id}`}>
          {f.assignee ? "Change" : "Assign"}
        </Button>
      </span>
    );
  }
  return (
    <form
      className="flex flex-col gap-2"
      aria-label={`Assign ${f.id}`}
      onSubmit={(e) => {
        e.preventDefault();
        void save(value);
      }}
    >
      <Field label="Name or email" error={error}>
        <Input
          ref={inputRef}
          size="sm"
          value={value}
          maxLength={MAX_ASSIGNEE_CHARS + 20}
          autoComplete="off"
          placeholder="For example Ana Ruiz or ana@example.com"
          onChange={(e) => {
            setValue(e.target.value);
            if (error) setError(undefined);
          }}
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              e.stopPropagation();
              close();
            }
          }}
        />
      </Field>
      <div className="flex flex-wrap gap-1.5">
        <Button size="sm" variant="primary" type="submit" loading={update.isPending} loadingLabel="Saving…">
          Save
        </Button>
        <Button size="sm" variant="secondary" disabled={update.isPending} onClick={() => void save("me")}>
          Assign to me
        </Button>
        {f.assignee ? (
          <Button size="sm" variant="ghost" disabled={update.isPending} onClick={() => void save("")}>
            Unassign
          </Button>
        ) : null}
        <Button size="sm" variant="ghost" disabled={update.isPending} onClick={close}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

/** Who wrote the note, in plain words: a person, or the tool that reported the finding. */
export function impactAuthor(f: Pick<FindingDetail, "business_impact_by" | "business_impact_at" | "source">): string | undefined {
  const by = f.business_impact_by;
  if (!by) return undefined;
  const when = f.business_impact_at ? `, ${absoluteTime(f.business_impact_at)}` : "";
  if (by === "kestiro" || by === f.source) return `Suggested by ${actorName(by)}${when}. Edit it to match your business.`;
  return `Written by ${by}${when}.`;
}

/**
 * What the flaw would cost the business. A note from the tool that found it is the starting text;
 * a person edits and saves it. Secrets are hidden by the server before it is stored.
 */
export function BusinessImpact({ f }: { f: Pick<FindingDetail, "uid" | "id" | "business_impact" | "business_impact_by" | "business_impact_at" | "source"> }) {
  const update = useUpdateFinding();
  const toast = useToast();
  const [editing, setEditing] = React.useState(false);
  const [text, setText] = React.useState("");
  const [error, setError] = React.useState<string | undefined>();
  const areaRef = React.useRef<HTMLTextAreaElement>(null);
  const editRef = React.useRef<HTMLButtonElement>(null);
  const id = React.useId();
  const current = f.business_impact ?? "";

  const open = () => {
    setText(current);
    setError(undefined);
    setEditing(true);
    requestAnimationFrame(() => areaRef.current?.focus());
  };
  const close = () => {
    setEditing(false);
    requestAnimationFrame(() => editRef.current?.focus());
  };
  const save = async () => {
    if (text.trim().length > MAX_IMPACT_CHARS) {
      setError(`Use at most ${MAX_IMPACT_CHARS.toLocaleString("en-US")} characters.`);
      return;
    }
    try {
      await update.mutateAsync({ id: f.uid, business_impact: text.trim() });
      toast.show({ tone: "success", title: text.trim() ? `Saved the business impact of ${f.id}` : `Cleared the business impact of ${f.id}` });
      close();
    } catch (e) {
      const d = describeError(e);
      setError(d.detail ?? d.title);
    }
  };

  if (editing) {
    const n = text.trim().length;
    return (
      <form
        className="flex flex-col gap-2"
        aria-label={`Business impact of ${f.id}`}
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <Field label="What would it cost if someone used this flaw?" description={`${n.toLocaleString("en-US")} of ${MAX_IMPACT_CHARS.toLocaleString("en-US")} characters. Leave it empty to clear it.`} error={error} id={`impact-${id}`}>
          <Textarea
            ref={areaRef}
            rows={4}
            value={text}
            placeholder="Data, money, customers or rules affected, for example: card numbers of every customer could be read."
            onChange={(e) => {
              setText(e.target.value);
              if (error) setError(undefined);
            }}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.preventDefault();
                e.stopPropagation();
                close();
              }
            }}
          />
        </Field>
        <div className="flex flex-wrap gap-1.5">
          <Button size="sm" variant="primary" type="submit" loading={update.isPending} loadingLabel="Saving…">
            Save
          </Button>
          <Button size="sm" variant="ghost" disabled={update.isPending} onClick={close}>
            Cancel
          </Button>
        </div>
      </form>
    );
  }
  const author = impactAuthor(f);
  return (
    <div className="flex flex-col items-start gap-2">
      {current ? (
        <>
          <p className="text-body-sm whitespace-pre-wrap break-words text-text" data-testid="business-impact">
            {current}
          </p>
          {author ? <p className="text-label text-text-3">{author}</p> : null}
        </>
      ) : (
        <p className="text-body-sm text-text-2">No business impact noted yet. Say what it would cost: data, money, customers or rules affected.</p>
      )}
      <Button ref={editRef} size="sm" variant="secondary" icon={<Pencil />} onClick={open}>
        Edit business impact
      </Button>
      {update.isError && !editing ? <Banner tone="danger" title="Could not save the business impact" /> : null}
    </div>
  );
}
