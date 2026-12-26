import * as React from "react";
import { useNavigate } from "react-router";
import { Banner, Button, Field, Input, Select, Textarea } from "@kestiro/ui";
import { Crosshair } from "lucide-react";
import { useAllow, useCheckTarget, useRules, useStartTest, type DisclosureProgram, type DisclosureRule } from "./api";
import { FormDialog, useRun } from "./parts";
import { answerWords } from "./words";

/** Asks whether one address may be tested. Sends nothing to it. */
export function CheckForm({ id }: { id: string }) {
  const check = useCheckTarget();
  const [target, setTarget] = React.useState("");
  const run = useRun();
  return (
    <form
      className="flex flex-col gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        if (target.trim()) void run(() => check.mutateAsync({ id, target: target.trim() }));
      }}
    >
      <Field label="May this address be tested?" description="Looks at the rules and the scope. Nothing is sent to it.">
        <Input mono value={target} onChange={(e) => setTarget(e.target.value)} placeholder="https://shop.example.com" />
      </Field>
      <Button type="submit" size="sm" className="self-start" loading={check.isPending} disabled={!target.trim()}>
        Check
      </Button>
      {check.data ? (
        <Banner tone={check.data.allowed ? "success" : "warn"} title={check.data.allowed ? "Allowed" : "Not allowed"} role="status">
          {check.data.why}
        </Banner>
      ) : null}
    </form>
  );
}

export function TestForm({ programme: p }: { programme: DisclosureProgram }) {
  const start = useStartTest();
  const navigate = useNavigate();
  const run = useRun();
  const [target, setTarget] = React.useState("");
  return (
    <form
      className="flex flex-col gap-2 border-t border-border-1 pt-3"
      onSubmit={async (e) => {
        e.preventDefault();
        if (target.trim() && (await run(() => start.mutateAsync({ programme_id: p.id, target: target.trim() }), "Started the test"))) navigate("/disclosure/research");
      }}
    >
      <Field label="Test an address" description="Harmless checks only. The scope and rules are checked again right before the first request.">
        <Input mono value={target} onChange={(e) => setTarget(e.target.value)} placeholder="https://shop.example.com" />
      </Field>
      <Button type="submit" className="self-start" icon={<Crosshair />} loading={start.isPending} disabled={!target.trim()}>
        Start test
      </Button>
    </form>
  );
}

type Answer = DisclosureRule["answer"];
const answers = (["yes", "no", "unknown"] as const).map((v) => ({ value: v as Answer, label: answerWords[v] }));
const questions = [
  ["automation", "Is automated testing allowed?"],
  ["ai_reports", "Are reports written with AI allowed?"],
  ["publish", "May you publish after a fix?"],
] as const;
const harbours = [
  { value: "full", label: "Yes" },
  { value: "partial", label: "In part" },
  { value: "none", label: "No" },
  { value: "unknown", label: "Not known" },
];

export function RulesDialog({ programme: p, close }: { programme: DisclosureProgram; close: () => void }) {
  const save = useRules();
  const r = p.rules;
  const start = (x: DisclosureRule) => ({ answer: x.answer, quote: x.quote ?? "" });
  const [f, setF] = React.useState({
    automation: start(r.automation),
    ai_reports: start(r.ai_reports),
    publish: start(r.publish),
    harbour: r.safe_harbour as string,
    harbourQuote: r.safe_harbour_quote ?? "",
    rate: r.rate_per_second ? String(r.rate_per_second) : "",
    agent: r.user_agent ?? "",
  });
  const needsHarbour = f.harbour === "full" || f.harbour === "partial";
  const missing = questions.some(([k]) => f[k].answer !== "unknown" && !f[k].quote.trim()) || (needsHarbour && !f.harbourQuote.trim());
  const rate = Number(f.rate);
  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && close()}
      size="lg"
      title="Rules of the programme"
      description="Copy the programme's own sentence for every yes or no. If it says nothing, choose Not known."
      confirmLabel="Save rules"
      confirmingLabel="Saving…"
      disabled={missing || (!!f.rate && !(rate > 0))}
      onConfirm={() =>
        save.mutateAsync({
          id: p.id,
          rules: {
            automation: f.automation,
            ai_reports: f.ai_reports,
            publish: f.publish,
            safe_harbour: f.harbour,
            safe_harbour_quote: f.harbourQuote,
            rate_per_second: f.rate ? rate : undefined,
            user_agent: f.agent || undefined,
          },
        })
      }
    >
      {questions.map(([k, label]) => (
        <fieldset key={k} className="grid gap-2 sm:grid-cols-[250px_1fr]">
          <legend className="sr-only">{label}</legend>
          <Field label={label}>
            <Select options={answers} value={f[k].answer} onValueChange={(v) => v && setF({ ...f, [k]: { ...f[k], answer: v } })} />
          </Field>
          <Field label="Their words" optional={f[k].answer === "unknown"}>
            <Input value={f[k].quote} onChange={(e) => setF({ ...f, [k]: { ...f[k], quote: e.target.value } })} />
          </Field>
        </fieldset>
      ))}
      <fieldset className="grid gap-2 sm:grid-cols-[250px_1fr]">
        <legend className="sr-only">Safe harbour</legend>
        <Field label="Does it protect researchers?">
          <Select options={harbours} value={f.harbour} onValueChange={(v) => v && setF({ ...f, harbour: v })} />
        </Field>
        <Field label="Their words" optional={!needsHarbour}>
          <Input value={f.harbourQuote} onChange={(e) => setF({ ...f, harbourQuote: e.target.value })} />
        </Field>
      </fieldset>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Requests a second, at most" optional>
          <Input inputMode="decimal" value={f.rate} onChange={(e) => setF({ ...f, rate: e.target.value })} />
        </Field>
        <Field label="Name to use in requests" optional>
          <Input mono value={f.agent} onChange={(e) => setF({ ...f, agent: e.target.value })} />
        </Field>
      </div>
    </FormDialog>
  );
}

export function AllowDialog({ programme: p, close }: { programme: DisclosureProgram; close: () => void }) {
  const allow = useAllow();
  const [f, setF] = React.useState({ quote: p.rules.automation.quote ?? "", safe_harbour: p.rules.safe_harbour_quote ?? "", days: "30" });
  const days = Number(f.days);
  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && close()}
      title={`Allow tests for ${p.name}?`}
      description="You confirm that you read the rules and that they allow this. Your device confirms it. A changed scope ends the permission."
      confirmLabel="Allow testing"
      confirmingLabel="Waiting for your confirmation…"
      disabled={!f.quote.trim() || !f.safe_harbour.trim() || !(Number.isInteger(days) && days >= 1 && days <= 90)}
      onConfirm={() => allow.mutateAsync({ id: p.id, quote: f.quote.trim(), safe_harbour: f.safe_harbour.trim(), days })}
    >
      <Field label="The rule that allows it" description="The programme's own words.">
        <Textarea value={f.quote} onChange={(e) => setF({ ...f, quote: e.target.value })} autoGrow maxRows={6} />
      </Field>
      <Field label="Safe harbour" description="The sentence that protects researchers.">
        <Textarea value={f.safe_harbour} onChange={(e) => setF({ ...f, safe_harbour: e.target.value })} autoGrow maxRows={6} />
      </Field>
      <Field label="For how many days" description="At most 90.">
        <Input type="number" min={1} max={90} value={f.days} onChange={(e) => setF({ ...f, days: e.target.value })} />
      </Field>
    </FormDialog>
  );
}
