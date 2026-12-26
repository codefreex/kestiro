import * as React from "react";
import { Link } from "react-router";
import { Banner, Button, Checkbox, Dialog, Field, Input, Select, Switch, useToast } from "@kestiro/ui";
import { describeError, isApiError, type FixRuleValues, type FixRules, type MergeKind } from "../../api";
import { QueryState } from "../../components/States";
import { absoluteTime } from "../../lib/format";
import { useFixRules, useSetFixRules } from "./api";
import { mergeKindWords } from "./fixWords";

const kinds = Object.keys(mergeKindWords) as MergeKind[];

/** What Kestiro may do with the fixes of a project by itself. Allowing more asks a second time. */
export function FixRulesDialog({ projectId, projectName, open, onOpenChange }: { projectId: string; projectName?: string; open: boolean; onOpenChange: (o: boolean) => void }) {
  const q = useFixRules(open ? projectId : undefined);
  return (
    <Dialog open={open} onOpenChange={onOpenChange} size="lg" title="Rules for fixes" description={projectName ? `What Kestiro may do by itself with the fixes of ${projectName}.` : "What Kestiro may do by itself with fixes."}>
      <QueryState query={q} loadingLabel="Loading the rules" errorTitle="Could not load the rules" what="these rules">
        {(rules) => <RulesForm key={rules.updated_at ?? "new"} rules={rules} onClose={() => onOpenChange(false)} />}
      </QueryState>
    </Dialog>
  );
}

function RulesForm({ rules, onClose }: { rules: FixRules; onClose: () => void }) {
  const toast = useToast();
  const save = useSetFixRules();
  const [v, setV] = React.useState<FixRuleValues>(() => ({
    auto_merge: rules.auto_merge,
    environment: rules.environment,
    allow_production: rules.allow_production,
    kinds: rules.kinds,
    min_review: rules.min_review,
    two_person: rules.two_person,
    max_open_pull_requests: rules.max_open_pull_requests,
  }));
  const [score, setScore] = React.useState(String(Math.round(rules.min_review * 100)));
  const [most, setMost] = React.useState(String(rules.max_open_pull_requests));
  const [more, setMore] = React.useState<string[]>();
  const [error, setError] = React.useState<string>();
  const set = (p: Partial<FixRuleValues>) => {
    setMore(undefined);
    setV((x) => ({ ...x, ...p }));
  };
  const lowest = Math.round(rules.lowest_review * 100);
  const s = Number(score);
  const scoreError = !Number.isFinite(s) || s < lowest || s > 100 ? `Enter a number from ${lowest} to 100.` : undefined;
  const m = Number(most);
  const mostError = !Number.isInteger(m) || m < 1 || m > 50 ? "Enter a whole number from 1 to 50." : undefined;
  const lab = v.environment === "lab";

  const submit = async (confirmed: boolean) => {
    setError(undefined);
    if (scoreError || mostError) return;
    try {
      const now = await save.mutateAsync({ projectId: rules.project_id, ...v, min_review: s / 100, max_open_pull_requests: m, ...(confirmed ? { confirmed } : {}) });
      toast.show(now.pending ? { title: "Waiting for a second person", description: "The rules change when somebody else approves." } : { tone: "success", title: "Saved the rules" });
      onClose();
    } catch (e) {
      const asks = isApiError(e) && !confirmed ? e.problem.errors?.filter((x) => x.field === "confirmed").map((x) => x.message) : undefined;
      if (asks?.length) {
        setMore(asks);
        return;
      }
      const d = describeError(e);
      setError(d.detail ?? d.title);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      {rules.pending ? (
        <Banner
          tone="warn"
          title="A change waits for a second person"
          action={
            <Link to={`/approvals/${encodeURIComponent(rules.pending.approval_id)}`} className="text-label font-semibold text-link">
              Open the approval
            </Link>
          }
        >
          {rules.pending.text}
        </Banner>
      ) : null}
      <Switch checked={v.auto_merge} onCheckedChange={(auto_merge) => set({ auto_merge })} label="Merge fixes that meet every rule" description="Off for every new project. A fix that no failing test and no check has shown to work is never merged by Kestiro." />
      <Field label="Your main branch goes to" description="The automation level of this environment decides what Kestiro may do by itself, also with package upgrades.">
        <Select
          value={v.environment}
          onValueChange={(e) => e && set({ environment: e as FixRuleValues["environment"], ...(e === "production" ? {} : { allow_production: false }) })}
          options={[
            { value: "production", label: "Production" },
            { value: "staging", label: "Staging" },
            { value: "lab", label: "A lab" },
          ]}
        />
      </Field>
      {v.auto_merge ? (
        <>
          {v.environment === "production" ? <Checkbox checked={v.allow_production} onCheckedChange={(allow_production) => set({ allow_production })} label="Also merge into production" description="Without this, a person merges every fix that goes to production." /> : null}
          <fieldset className="flex flex-col gap-2">
            <legend className="mb-1 text-label text-text-2">What may be merged</legend>
            {kinds.map((k) => (
              <Checkbox
                key={k}
                checked={v.kinds.includes(k)}
                disabled={!lab && k !== "patch_upgrades" && !v.kinds.includes(k)}
                onCheckedChange={(on) => set({ kinds: on ? [...v.kinds, k] : v.kinds.filter((x) => x !== k) })}
                label={mergeKindWords[k].label}
                description={mergeKindWords[k].description}
              />
            ))}
          </fieldset>
          <Field label="Lowest review score" error={scoreError} description={`From ${lowest} to 100. The review is by a model of another maker.`}>
            <Input inputMode="numeric" value={score} onChange={(e) => (setMore(undefined), setScore(e.target.value))} />
          </Field>
        </>
      ) : null}
      <Field label="Most pull requests that Kestiro may have open by itself" error={mostError}>
        <Input inputMode="numeric" value={most} onChange={(e) => (setMore(undefined), setMost(e.target.value))} />
      </Field>
      <Checkbox checked={v.two_person} onCheckedChange={(two_person) => set({ two_person })} label="A second person approves changes that allow more" />

      {more ? (
        <Banner tone="warn" title="This lets Kestiro do more by itself">
          <ul className="list-disc pl-5">
            {more.map((x) => (
              <li key={x}>{x}</li>
            ))}
          </ul>
        </Banner>
      ) : null}
      {error ? (
        <Banner tone="danger" title="Could not save the rules">
          {error}
        </Banner>
      ) : null}
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={onClose} disabled={save.isPending}>
          Cancel
        </Button>
        <Button variant="primary" loading={save.isPending} loadingLabel="Saving…" disabled={!!scoreError || !!mostError || !!rules.pending} onClick={() => submit(!!more)}>
          {more ? "Yes, allow this" : "Save the rules"}
        </Button>
      </div>
      {rules.history.length ? (
        <details>
          <summary className="cursor-pointer text-body-sm text-link">Who changed the rules</summary>
          <ul className="mt-2 flex flex-col gap-1 text-label text-text-2">
            {[...rules.history].reverse().map((h, i) => (
              <li key={i} className="break-words">{`${absoluteTime(h.at)}, ${h.actor}: ${h.text}`}</li>
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  );
}
