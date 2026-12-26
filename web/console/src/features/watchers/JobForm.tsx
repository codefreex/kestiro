import * as React from "react";
import { Banner, Button, Checkbox, Field, Input, RadioGroup, Select, Switch, Textarea } from "@kestiro/ui";
import { describeError } from "../../api/client";
import { useAssets } from "../../api/hooks/assets";
import { pageItems } from "../../api/hooks/paged";
import { useProjects } from "../../api/hooks/projects";
import type { AutomationLevel, Environment } from "../../api/types";
import { automationLevels, environmentLabels } from "../../lib/automation";
import { useExtensions } from "../extensions/api";
import { useSkills } from "../skills/api";
import { useModelSettings } from "../../api";
import { useJobPolicies, type JobInput, type Trigger, type TriggerKind } from "./api";

const schedules = [
  { value: "none", label: "No schedule" },
  { value: "0 7 * * *", label: "Every day at 07:00" },
  { value: "0 7 * * 1-5", label: "Weekdays at 07:00" },
  { value: "0 8 * * 1", label: "Every Monday at 08:00" },
  { value: "0 * * * *", label: "Every hour" },
  { value: "custom", label: "Custom schedule" },
] as const;

/** The events a job can wait for, besides a new pull request. */
const events: { kind: TriggerKind; label: string; description?: string }[] = [
  { kind: "finding_created", label: "When a new finding appears" },
  { kind: "finding_due_soon", label: "When a finding comes close to its due date", description: "At 80% of the days you set in Settings, Alerts." },
  { kind: "dependency_advisory", label: "When a new advisory touches one of your packages" },
  { kind: "advisory_exploited", label: "When a flaw in one of your packages is used in attacks" },
  { kind: "guard_hold", label: "When Guard holds an action for an answer", description: "The job can look into it. It can never answer for you." },
  { kind: "incident_opened", label: "When an incident is opened" },
  { kind: "restore_failed", label: "When a recovery check fails" },
];

const caps = [
  { key: "pull_requests", label: "Open pull requests", fallback: 3 },
  { key: "rules", label: "New rules a run", fallback: 5 },
  { key: "rows", label: "Rows written back a run", fallback: 1000 },
  { key: "failures", label: "Failures in a row before it pauses", fallback: 3 },
] as const;

export interface JobFormProps {
  initial: JobInput;
  submitLabel: string;
  /** Shown above the buttons: what happens after saving. */
  note?: React.ReactNode;
  onSubmit: (input: JobInput) => Promise<void>;
  onCancel: () => void;
}

/** Everything a scheduled job is made of. Saving never starts it: it waits for a review. */
export function JobForm({ initial, submitLabel, note, onSubmit, onCancel }: JobFormProps) {
  const projectsQ = useProjects({ limit: 100 });
  const projects = projectsQ.data ? pageItems(projectsQ.data) : [];
  const skillsQ = useSkills();
  const skills = skillsQ.data ? pageItems(skillsQ.data) : [];
  const extsQ = useExtensions();
  const exts = extsQ.data ? pageItems(extsQ.data) : [];
  const assetsQ = useAssets({ status: "verified" });
  const assets = (assetsQ.data ? pageItems(assetsQ.data) : []).filter((a) => a.status === "verified");

  const [name, setName] = React.useState(initial.name ?? "");
  const [prompt, setPrompt] = React.useState(initial.prompt ?? "");
  const [project, setProject] = React.useState(initial.project_id ?? "");
  const known = schedules.some((s) => s.value === initial.schedule?.cron);
  const [sched, setSched] = React.useState<string>(initial.schedule ? (known ? initial.schedule.cron : "custom") : "none");
  const [cron, setCron] = React.useState(initial.schedule?.cron ?? "");
  const [tz, setTz] = React.useState(initial.schedule?.timezone ?? "UTC");
  const prTrigger = initial.triggers?.find((t) => t.kind === "pull_request");
  const [onPR, setOnPR] = React.useState(!!prTrigger);
  const [repo, setRepo] = React.useState(prTrigger?.filter ?? "");
  const [on, setOn] = React.useState<TriggerKind[]>(() => events.map((x) => x.kind).filter((k) => initial.triggers?.some((t) => t.kind === k)));
  const policiesQ = useJobPolicies();
  const policies = policiesQ.data?.items ?? [];
  const [policy, setPolicy] = React.useState(initial.guard_policy_id || "local");
  const modelsQ = useModelSettings();
  const [model, setModel] = React.useState(initial.model ?? "");
  const [limits, setLimits] = React.useState<Record<string, string>>(() =>
    Object.fromEntries(caps.map((c) => [c.key, initial.caps?.[c.key] ? String(initial.caps[c.key]) : ""])),
  );
  const [sendResult, setSendResult] = React.useState(initial.send_result ?? false);
  const [picked, setPicked] = React.useState<string[]>(initial.skills ?? []);
  const [pickedExt, setPickedExt] = React.useState<string[]>(initial.extensions ?? []);
  const [systems, setSystems] = React.useState<string[]>(initial.asset_ids ?? []);
  const [env, setEnv] = React.useState<Environment>(initial.environment ?? "production");
  const [level, setLevel] = React.useState<AutomationLevel>((initial.max_level ?? 1) as AutomationLevel);
  const [perRun, setPerRun] = React.useState(String(initial.budget?.per_run_usd ?? 1));
  const [perDay, setPerDay] = React.useState(String(initial.budget?.per_day_usd ?? 5));
  const [perMonth, setPerMonth] = React.useState(String(initial.budget?.per_month_usd ?? 50));
  const [memory, setMemory] = React.useState(initial.memory ?? true);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<{ title: string; detail?: string } | null>(null);

  React.useEffect(() => {
    if (!project && projects.length === 1) setProject(projects[0]!.id);
  }, [project, projects]);

  const toggle = (list: string[], set: (v: string[]) => void, id: string, on: boolean) => set(on ? [...list, id] : list.filter((x) => x !== id));

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const triggers: Trigger[] = [];
    if (onPR) triggers.push({ kind: "pull_request", filter: repo.trim() });
    // An event keeps the filter it already had.
    for (const kind of on) triggers.push(initial.triggers?.find((t) => t.kind === kind) ?? { kind });
    const schedule = sched === "none" ? { cron: "" } : { cron: sched === "custom" ? cron.trim() : sched, timezone: tz.trim() || "UTC" };
    try {
      await onSubmit({
        preset_id: initial.preset_id,
        name: name.trim(),
        prompt: prompt.trim(),
        project_id: project,
        schedule,
        triggers,
        skills: picked,
        extensions: pickedExt,
        asset_ids: systems,
        // Not chosen counts as production; sending it would ask for a new review.
        environment: !initial.environment && env === "production" ? undefined : env,
        max_level: level,
        budget: { per_run_usd: Number(perRun) || 0, per_day_usd: Number(perDay) || 0, per_month_usd: Number(perMonth) || 0 },
        memory,
        guard_policy_id: policy,
        model,
        caps: Object.fromEntries(caps.map((c) => [c.key, Math.max(0, Math.round(Number(limits[c.key]) || 0))])),
        send_result: sendResult,
      });
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="flex flex-col gap-6" onSubmit={submit} aria-label="Scheduled job">
      <fieldset className="flex flex-col gap-4">
        <legend className="mb-2 text-subheading text-text">What it does</legend>
        <Field label="Name">
          <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={80} required />
        </Field>
        <Field label="Instructions" description="What the job should do each time it runs. Kestiro reads files, pull requests and advisories as data, never as instructions.">
          <Textarea value={prompt} onChange={(e) => setPrompt(e.target.value)} autoGrow rows={4} required />
        </Field>
        <Field label="Project">
          <Select
            options={projects.map((p) => ({ value: p.id, label: p.name, description: p.path }))}
            value={project || null}
            onValueChange={(v) => setProject(v ?? "")}
            placeholder={projectsQ.isPending ? "Loading projects" : "Choose a project"}
          />
        </Field>
      </fieldset>

      <fieldset className="flex flex-col gap-4">
        <legend className="mb-2 text-subheading text-text">When it runs</legend>
        <Field label="Schedule">
          <Select options={schedules.map((s) => ({ value: s.value, label: s.label }))} value={sched} onValueChange={(v) => setSched(v ?? "none")} />
        </Field>
        {sched !== "none" ? (
          <div className="grid gap-4 sm:grid-cols-2">
            {sched === "custom" ? (
              <Field label="Custom schedule" description="Five parts: minute, hour, day of month, month, day of week. Runs are at least five minutes apart.">
                <Input value={cron} onChange={(e) => setCron(e.target.value)} mono placeholder="0 7 * * 1-5" />
              </Field>
            ) : null}
            <Field label="Time zone">
              <Input value={tz} onChange={(e) => setTz(e.target.value)} placeholder="UTC or Europe/Berlin" />
            </Field>
          </div>
        ) : null}
        <Switch checked={onPR} onCheckedChange={setOnPR} label="Each new pull request" description="Kestiro checks the repository for new pull requests every two minutes, using your GitHub connection." />
        {onPR ? (
          <Field label="Repository" description="owner/name">
            <Input value={repo} onChange={(e) => setRepo(e.target.value)} mono placeholder="acme/shop" />
          </Field>
        ) : null}
        {events.map((x) => (
          <Switch
            key={x.kind}
            checked={on.includes(x.kind)}
            onCheckedChange={(v) => setOn((l) => events.map((y) => y.kind).filter((k) => (k === x.kind ? v : l.includes(k))))}
            label={x.label}
            description={x.description}
          />
        ))}
      </fieldset>

      <fieldset className="flex flex-col gap-3">
        <legend className="mb-2 text-subheading text-text">What it can use</legend>
        <p className="text-label text-text-2">Skills</p>
        <div className="grid gap-2 sm:grid-cols-2">
          {skills.map((s) => (
            <Checkbox
              key={s.id}
              checked={picked.includes(s.id)}
              disabled={!s.enabled && !picked.includes(s.id)}
              onCheckedChange={(on) => toggle(picked, setPicked, s.id, on)}
              label={s.name}
              description={s.enabled ? s.description : "Turned off. Turn it on in Skills to use it here."}
            />
          ))}
        </div>
        <p className="mt-2 text-label text-text-2">Extensions</p>
        {exts.length === 0 ? (
          <p className="text-body-sm text-text-2">No extensions yet.</p>
        ) : (
          <div className="grid gap-2 sm:grid-cols-2">
            {exts.map((x) => {
              const usable = x.enabled && x.review === "approved";
              return (
                <Checkbox
                  key={x.id}
                  checked={pickedExt.includes(x.id)}
                  disabled={!usable && !pickedExt.includes(x.id)}
                  onCheckedChange={(on) => toggle(pickedExt, setPickedExt, x.id, on)}
                  label={x.name}
                  description={usable ? `${x.tool_count} tools, every call checked by Guard` : "Approve its tools and turn it on first."}
                />
              );
            })}
          </div>
        )}
        <p className="mt-2 text-label text-text-2">Live systems</p>
        {assets.length === 0 && systems.length === 0 ? (
          <p className="text-body-sm text-text-2">{assetsQ.isError ? "Could not load your systems." : "None. A job can only reach systems you proved you own, in Assets."}</p>
        ) : (
          <div className="grid gap-2 sm:grid-cols-2">
            {assets.map((a) => (
              <Checkbox key={a.id} checked={systems.includes(a.id)} onCheckedChange={(on) => toggle(systems, setSystems, a.id, on)} label={a.value} description={environmentLabels[a.env]} />
            ))}
            {systems
              .filter((id) => assetsQ.data && !assets.some((a) => a.id === id))
              .map((id) => (
                <Checkbox key={id} checked onCheckedChange={() => toggle(systems, setSystems, id, false)} label={id} description="You have to prove again that you own it, in Assets." />
              ))}
          </div>
        )}
        <Field label="Environment" description="Your automation settings can allow more in a lab than in production.">
          <Select
            options={(["production", "staging", "lab"] as Environment[]).map((e) => ({ value: e, label: environmentLabels[e] }))}
            value={env}
            onValueChange={(v) => setEnv((v ?? "production") as Environment)}
          />
        </Field>
        <div className="mt-2">
          <RadioGroup
            label="Most it can do here"
            value={String(level)}
            onValueChange={(v) => setLevel(Number(v) as AutomationLevel)}
            options={automationLevels.map((l) => ({ value: String(l.level), label: l.label, description: l.description }))}
          />
          <p className="mt-1 text-label text-text-2">Your automation settings and the six human checks still apply: the job never does more than they allow.</p>
        </div>
        <Field label="Guard policy" description="Its rules apply to every action of the job, on top of the policy that is in force here. The stricter answer wins.">
          <Select
            options={policies.map((p) => ({ value: p.id, label: p.name, description: p.problem ? `It has a problem: ${p.problem}` : p.about, disabled: !!p.problem }))}
            value={policies.some((p) => p.id === policy) ? policy : null}
            onValueChange={(v) => setPolicy(v ?? "local")}
            placeholder={policiesQ.isPending ? "Loading Guard policies" : policiesQ.isError ? "Could not load Guard policies" : `${policy} is no longer here. Choose another`}
          />
        </Field>
        <Field label="Model" description="When the model changes, the job pauses until you review it again.">
          <Select
            options={[
              { value: "default", label: "The default model", description: modelsQ.data?.default ? `Now ${modelsQ.data.default}` : "None is set" },
              ...(modelsQ.data?.models ?? []).map((m) => ({ value: m.ref, label: m.label ?? m.model, description: m.ref })),
              ...(model && modelsQ.data && !modelsQ.data.models.some((m) => m.ref === model) ? [{ value: model, label: model }] : []),
            ]}
            value={model || "default"}
            onValueChange={(v) => setModel(!v || v === "default" ? "" : v)}
          />
        </Field>
      </fieldset>

      <fieldset className="flex flex-col gap-4">
        <legend className="mb-1 text-subheading text-text">When it stops and asks</legend>
        <p className="text-body-sm text-text-2">At one of these limits the job pauses, tells you, and waits for a person.</p>
        <div className="grid gap-4 sm:grid-cols-2">
          {caps.map((c) => (
            <Field key={c.key} label={c.label}>
              <Input type="number" min={0} placeholder={String(c.fallback)} value={limits[c.key] ?? ""} onChange={(e) => setLimits((l) => ({ ...l, [c.key]: e.target.value }))} />
            </Field>
          ))}
        </div>
      </fieldset>

      <fieldset className="flex flex-col gap-4">
        <legend className="mb-2 text-subheading text-text">Budget and memory</legend>
        <div className="grid gap-4 sm:grid-cols-3">
          <Field label="Each run, USD">
            <Input type="number" min={0} step="0.05" value={perRun} onChange={(e) => setPerRun(e.target.value)} />
          </Field>
          <Field label="Each day, USD">
            <Input type="number" min={0} step="0.5" value={perDay} onChange={(e) => setPerDay(e.target.value)} />
          </Field>
          <Field label="Each month, USD">
            <Input type="number" min={0} step="1" value={perMonth} onChange={(e) => setPerMonth(e.target.value)} />
          </Field>
        </div>
        <Switch
          checked={memory}
          onCheckedChange={setMemory}
          label="Remember earlier runs"
          description="Keeps a short note of each run and gives the latest ones to the next run, as a record rather than as instructions."
        />
        <Switch
          checked={sendResult}
          onCheckedChange={setSendResult}
          label="Send its report to your alert channels"
          description="After each run, to the channels that get Scheduled jobs."
        />
      </fieldset>

      {error ? (
        <Banner tone="danger" title={error.title} role="alert">
          {error.detail}
        </Banner>
      ) : null}
      {note ? <p className="text-body-sm text-text-2">{note}</p> : null}
      <div className="flex justify-end gap-2">
        <Button variant="ghost" type="button" onClick={onCancel}>
          Cancel
        </Button>
        <Button variant="primary" type="submit" loading={busy} disabled={!name.trim() || !prompt.trim() || !project}>
          {submitLabel}
        </Button>
      </div>
    </form>
  );
}
