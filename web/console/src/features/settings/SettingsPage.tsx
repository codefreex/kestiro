import * as React from "react";
import { Link, useSearchParams } from "react-router";
import {
  Badge,
  Banner,
  Button,
  Card,
  CardHeader,
  CodeBlock,
  Dialog,
  EmptyState,
  Field,
  Input,
  PageHeader,
  PermissionGate,
  RadioGroup,
  Select,
  Switch,
  Tabs,
  Textarea,
  UsageMeter,
  useTheme,
  useToast,
  type SelectOption,
  type ThemePreference,
} from "@kestiro/ui";
import { CheckCircle2, KeyRound, MinusCircle, Send, TriangleAlert } from "lucide-react";
import {
  describeError,
  isApiError,
  useAutomation,
  useBudget,
  useModelSettings,
  useNotifications,
  usePreferences,
  useSaveBudget,
  useSaveModels,
  useSaveNotifications,
  useSavePreferences,
  useSetAutomationLevel,
  useSetAutomationMaximum,
  useTestModel,
  useTestNotification,
  type AutomationLevel,
  type BudgetSettings,
  type EnvironmentAutomation,
  type ModelSettings,
  type ModelTestResult,
  type NotificationChannel,
  type NotificationEvents,
  type NotificationSettings,
} from "../../api";
import { AutomationLevelPicker } from "../../components/AutomationLevelPicker";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { settingsSections } from "../../app/useCommands";
import { routeById } from "../../app/routeMeta";
import { automationLevels, defaultMaxLevel, environmentLabels, environmentOrder, levelLabel, RAISE_REASON_MIN } from "../../lib/automation";
import { absoluteTime, count, usd } from "../../lib/format";
import { sound, useSoundEnabled } from "../../lib/sound";
import { AlertsSection } from "./AlertsSection";
import { ConfirmDevicesSection } from "./ConfirmDevices";
import { ToolsTab } from "./ToolsTab";
import { AICheckTab } from "./AICheckTab";

type SectionId = (typeof settingsSections)[number]["id"];

/* ------------------------------------------------------------ models */

const providerNames: Record<string, string> = {
  anthropic: "Anthropic",
  openai: "OpenAI",
  google: "Google",
  gemini: "Google",
  mistral: "Mistral",
  ollama: "Ollama",
  vllm: "vLLM",
  llamacpp: "llama.cpp",
  openrouter: "OpenRouter",
  kestiro: "Kestiro AI credits",
};

/** A provider's display name: the name the settings give it, a known brand name, or the id with a capital. Exported for tests. */
export function providerName(id: string, name?: string): string {
  if (name && name !== id) return name;
  return providerNames[id] ?? (id ? id[0]!.toUpperCase() + id.slice(1) : id);
}

function modelOptions(m: ModelSettings): SelectOption[] {
  return m.models.map((x) => ({
    value: x.ref,
    label: x.label ?? x.model,
    group: providerName(x.provider, m.providers.find((p) => p.id === x.provider)?.name),
    description: x.price_known && x.input_per_mtok !== undefined ? `${usd(x.input_per_mtok)} in, ${usd(x.output_per_mtok)} out per about 750,000 words` : x.local ? "Runs on this computer" : "Price not known",
  }));
}

function TestResult({ result }: { result: ModelTestResult }) {
  return result.ok ? (
    <p role="status" className="inline-flex items-center gap-1.5 text-label font-normal text-text">
      <CheckCircle2 aria-hidden className="size-3.5 text-success" />
      {result.model} answered{result.latency_ms !== undefined ? ` in ${count(result.latency_ms)} ms` : ""}.
    </p>
  ) : (
    <p role="alert" className="inline-flex items-center gap-1.5 text-label font-normal text-text">
      <TriangleAlert aria-hidden className="size-3.5 text-critical" />
      {result.model} did not answer. {result.message ?? ""}
    </p>
  );
}

function ModelsForm({ data }: { data: ModelSettings }) {
  const save = useSaveModels();
  const test = useTestModel();
  const toast = useToast();
  const [choice, setChoice] = React.useState({ default: data.default ?? "", verifier: data.verifier ?? "", local: data.local ?? "" });
  const options = modelOptions(data);
  const localOptions = options.filter((o) => data.models.find((m) => m.ref === o.value)?.local);
  const dirty = choice.default !== (data.default ?? "") || choice.verifier !== (data.verifier ?? "") || choice.local !== (data.local ?? "");

  return (
    <div className="flex flex-col gap-5">
      {data.routing ? (
        <p className="text-body-sm text-text">
          Routing: {data.routing === "kestiro" ? "Kestiro AI credits for tasks without a model of their own" : "the models set on this computer"}.
        </p>
      ) : null}
      <ul aria-label="Model providers" className="flex flex-col divide-y divide-border-1 rounded-menu border border-border-1">
        {data.providers.map((p) => (
          <li key={p.id} className="flex flex-wrap items-center gap-2 px-3 py-2">
            <span className="min-w-0 flex-1 text-body-sm text-text">{providerName(p.id, p.name)}</span>
            {p.local ? <Badge tone="outline">On this computer</Badge> : null}
            {p.key_configured ? (
              <Badge tone="success" icon={<CheckCircle2 aria-hidden className="size-3" />}>
                Key stored
              </Badge>
            ) : p.key_source === "not_needed" ? (
              // Kestiro does not check that a local model server is running, so it never says Ready.
              <Badge tone="neutral" icon={<MinusCircle aria-hidden className="size-3" />}>
                No key needed
              </Badge>
            ) : (
              <Badge tone="neutral" icon={<MinusCircle aria-hidden className="size-3" />}>
                No key
              </Badge>
            )}
          </li>
        ))}
      </ul>
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Main model" description="Reviews code and writes fixes.">
          <Select options={options} value={choice.default || null} onValueChange={(v) => setChoice((c) => ({ ...c, default: v ?? "" }))} placeholder="Choose a model" />
        </Field>
        <Field label="Checking model" description="A second model that checks fixes. Pick one from another provider when you can." optional>
          <Select options={options} value={choice.verifier || null} onValueChange={(v) => setChoice((c) => ({ ...c, verifier: v ?? "" }))} placeholder="Same as the main model" />
        </Field>
        {localOptions.length > 0 ? (
          <Field label="Local model" description="Used for code that must not leave this computer." optional>
            <Select options={localOptions} value={choice.local || null} onValueChange={(v) => setChoice((c) => ({ ...c, local: v ?? "" }))} placeholder="None" />
          </Field>
        ) : null}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="primary"
          disabled={!dirty}
          loading={save.isPending}
          loadingLabel="Saving…"
          onClick={() =>
            save.mutate(
              { default: choice.default || undefined, verifier: choice.verifier || undefined, local: choice.local || undefined, fallbacks: data.fallbacks },
              {
                onSuccess: () => toast.show({ tone: "success", title: "Saved the model choice" }),
                onError: (e) => toast.show({ tone: "error", title: "Could not save the model choice", description: describeError(e).detail }),
              },
            )
          }
        >
          Save models
        </Button>
        <Button
          variant="secondary"
          disabled={!choice.default}
          loading={test.isPending}
          loadingLabel="Testing…"
          onClick={() => test.mutate(choice.default)}
        >
          Test the main model
        </Button>
        <span className="text-label font-normal text-text-2">A test sends one short question and costs a fraction of a cent.</span>
      </div>
      {test.data ? <TestResult result={test.data} /> : null}
      {test.isError ? <p role="alert" className="text-label font-normal text-text">{describeError(test.error).title}</p> : null}
      <div>
        <p className="mb-1.5 text-label text-text-2">Add another provider from a terminal. Keys are stored on this computer, never in the console.</p>
        <CodeBlock code="kestiro models connect openai" language="shell" compact label="Connect a provider" />
      </div>
    </div>
  );
}

function ModelsSection() {
  const q = useModelSettings();
  return (
    <Card as="section">
      <CardHeader title={<span id="settings-models">Models</span>} level={2} description="Kestiro uses your own model keys. Pick which model does what." />
      <QueryState
        query={q}
        loadingLabel="Loading models"
        errorTitle="Could not load the models"
        what="model settings"
        isEmpty={(d) => !d.providers.some((p) => p.key_configured || p.key_source === "not_needed")}
        empty={
          <EmptyState
            icon={<KeyRound />}
            title="No model connected"
            description="Connect a provider with your own key. The key stays on this computer; Kestiro never sends it anywhere else."
            command="kestiro models connect anthropic"
          />
        }
      >
        {(d) => <ModelsForm data={d} />}
      </QueryState>
    </Card>
  );
}

/* ------------------------------------------------------------ budgets */

const windowLabels: Record<BudgetSettings["windows"][number]["window"], string> = {
  job: "This job",
  day: "Today",
  month: "This month",
  team: "Team, this month",
};

function parseMoney(v: string): number | null {
  if (v.trim() === "") return 0;
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 ? n : null;
}

function BudgetForm({ data }: { data: BudgetSettings }) {
  const save = useSaveBudget();
  const toast = useToast();
  const [form, setForm] = React.useState({
    per_command_usd: String(data.per_command_usd),
    per_day_usd: String(data.per_day_usd),
    per_month_usd: String(data.per_month_usd),
    alert_pct: String(Math.round(data.alert_at * 100)),
  });
  const values = {
    per_command_usd: parseMoney(form.per_command_usd),
    per_day_usd: parseMoney(form.per_day_usd),
    per_month_usd: parseMoney(form.per_month_usd),
  };
  const pct = Number(form.alert_pct);
  const pctOk = Number.isFinite(pct) && pct >= 10 && pct <= 100;
  const errors = {
    per_command_usd: values.per_command_usd === null ? "Enter an amount of 0 or more." : undefined,
    per_day_usd: values.per_day_usd === null ? "Enter an amount of 0 or more." : undefined,
    per_month_usd: values.per_month_usd === null ? "Enter an amount of 0 or more." : undefined,
    alert: pctOk ? undefined : "Enter a share between 10 and 100.",
  };
  const valid = !errors.per_command_usd && !errors.per_day_usd && !errors.per_month_usd && !errors.alert;
  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) => setForm((f) => ({ ...f, [k]: e.target.value }));
  const usdInput = (k: "per_command_usd" | "per_day_usd" | "per_month_usd") => (
    <Input inputMode="decimal" value={form[k]} onChange={set(k)} leading={<span aria-hidden>$</span>} />
  );

  return (
    <div className="flex flex-col gap-5">
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (!valid) return;
          save.mutate(
            { per_command_usd: values.per_command_usd!, per_day_usd: values.per_day_usd!, per_month_usd: values.per_month_usd!, alert_at: pct / 100 },
            {
              onSuccess: () => toast.show({ tone: "success", title: "Saved the budgets" }),
              onError: (err) => toast.show({ tone: "error", title: "Could not save the budgets", description: describeError(err).detail }),
            },
          );
        }}
      >
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          <Field label="Per command" description="0 means no cap." error={errors.per_command_usd}>
            {usdInput("per_command_usd")}
          </Field>
          <Field label="Per day" description="0 means no cap." error={errors.per_day_usd}>
            {usdInput("per_day_usd")}
          </Field>
          <Field label="Per month" description="0 means no cap." error={errors.per_month_usd}>
            {usdInput("per_month_usd")}
          </Field>
          <Field label="Warn me at" description="Share of a cap, in percent." error={errors.alert}>
            <Input inputMode="numeric" value={form.alert_pct} onChange={set("alert_pct")} trailing={<span aria-hidden>%</span>} />
          </Field>
        </div>
        <div>
          <Button type="submit" variant="primary" disabled={!valid} loading={save.isPending} loadingLabel="Saving…">
            Save budgets
          </Button>
        </div>
      </form>
      {data.windows.length > 0 ? (
        <div className="flex flex-col gap-3">
          <h3 className="text-subheading text-text">Spent so far</h3>
          {data.windows.map((w) => (
            <UsageMeter
              key={`${w.window}-${w.team ?? ""}`}
              label={w.team ? `${windowLabels[w.window]} (${w.team})` : windowLabels[w.window]}
              used={w.spent_usd}
              limit={w.limit_usd > 0 ? w.limit_usd : undefined}
              format={usd}
              warnAt={data.alert_at}
              hint={w.period}
            />
          ))}
        </div>
      ) : null}
      <div className="flex flex-col gap-2">
        <h3 className="text-subheading text-text">Usage this month</h3>
        {data.usage.length === 0 ? (
          <p className="text-body-sm text-text-2">No AI use this month.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[520px] text-left text-body-sm">
              <caption className="sr-only">AI use this month</caption>
              <thead className="text-label text-text-2">
                <tr className="border-b border-border-1">
                  <th scope="col" className="py-2 pr-3 font-medium">Model</th>
                  <th scope="col" className="py-2 pr-3 text-right font-medium">Requests</th>
                  <th scope="col" className="py-2 pr-3 text-right font-medium">Text in</th>
                  <th scope="col" className="py-2 pr-3 text-right font-medium">Text out</th>
                  <th scope="col" className="py-2 text-right font-medium">Cost</th>
                </tr>
              </thead>
              <tbody className="tabular-nums">
                {data.usage.map((u) => (
                  <tr key={`${u.provider}:${u.model}`} className="border-b border-border-1 last:border-b-0">
                    <td className="py-2 pr-3 text-text">{`${providerName(u.provider)} · ${u.model}`}</td>
                    <td className="py-2 pr-3 text-right text-text">{count(u.calls)}</td>
                    <td className="py-2 pr-3 text-right text-text">{count(u.input_tokens)}</td>
                    <td className="py-2 pr-3 text-right text-text">{count(u.output_tokens)}</td>
                    <td className="py-2 text-right text-text">{usd(u.cost_usd)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

function BudgetSection() {
  const q = useBudget();
  return (
    <Card as="section">
      <CardHeader title={<span id="settings-budget">Budgets</span>} level={2} description="Caps on what Kestiro may spend on AI use. Work stops at a cap and keeps what it found." />
      <QueryState query={q} loadingLabel="Loading budgets" errorTitle="Could not load the budgets" what="budgets">
        {(d) => <BudgetForm data={d} />}
      </QueryState>
    </Card>
  );
}

/* ------------------------------------------------------------ automation */

function MaximumDialog({ env, open, onOpenChange }: { env: EnvironmentAutomation; open: boolean; onOpenChange: (o: boolean) => void }) {
  const setMax = useSetAutomationMaximum();
  const toast = useToast();
  const [level, setLevel] = React.useState<AutomationLevel>(env.max_level);
  const [reason, setReason] = React.useState("");
  React.useEffect(() => {
    if (open) {
      setLevel(env.max_level);
      setReason("");
      setMax.reset();
    }
  }, [open, env.max_level]);
  const raising = level > env.max_level;
  const reasonNeeded = raising;
  const reasonOk = !reasonNeeded || reason.trim().length >= RAISE_REASON_MIN;
  const name = environmentLabels[env.environment];
  const serverError = setMax.error ? describeError(setMax.error) : null;
  const fieldErr = isApiError(setMax.error) ? setMax.error.fieldErrors().reason : undefined;

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={`Change the maximum for ${name.toLowerCase()}`}
      description="The most Kestiro may ever do here. The level in use can be anything up to it."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!reasonOk || level === env.max_level}
            loading={setMax.isPending}
            loadingLabel="Saving…"
            onClick={() =>
              setMax.mutate(
                { environment: env.environment, maxLevel: level, reason: reason.trim() || undefined },
                {
                  onSuccess: () => {
                    toast.show({ tone: "success", title: `Set the ${name.toLowerCase()} maximum to ${levelLabel(level)}` });
                    onOpenChange(false);
                  },
                },
              )
            }
          >
            {raising ? "Raise the maximum" : "Lower the maximum"}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <Field label="Maximum allowed">
          <Select
            options={automationLevels.map((l) => ({ value: String(l.level), label: l.label, description: l.description }))}
            value={String(level)}
            onValueChange={(v) => v !== null && setLevel(Number(v) as AutomationLevel)}
          />
        </Field>
        {env.environment === "production" && level > defaultMaxLevel.production ? (
          <Banner tone="warn" icon={<TriangleAlert />} title="Production above Ask first">
            Kestiro could then change production without waiting for a person. The human approvals Kestiro always requires still apply, and every action stays logged. Most changes can be undone; sent payments and messages cannot.
          </Banner>
        ) : null}
        {reasonNeeded ? (
          <Field label="Reason" description={`At least ${RAISE_REASON_MIN} characters. It is written to the audit log.`} error={fieldErr ?? (reason && !reasonOk ? `Write at least ${RAISE_REASON_MIN} characters.` : undefined)} required>
            <Textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={3} />
          </Field>
        ) : null}
        {serverError && !fieldErr ? (
          <p role="alert" className="text-label font-normal text-text">
            {serverError.title}
            {serverError.detail ? `. ${serverError.detail}` : ""}
          </p>
        ) : null}
      </div>
    </Dialog>
  );
}

function EnvironmentAutomationCard({ env, canRaise }: { env: EnvironmentAutomation; canRaise: boolean }) {
  const setLevel = useSetAutomationLevel();
  const toast = useToast();
  const [open, setOpen] = React.useState(false);
  const name = environmentLabels[env.environment];
  return (
    <div className="flex flex-col gap-3 rounded-menu border border-border-1 p-4">
      <AutomationLevelPicker
        environment={env.environment}
        value={env.level}
        maxLevel={env.max_level}
        disabled={setLevel.isPending}
        onChange={(level) =>
          setLevel.mutate(
            { environment: env.environment, level },
            {
              onSuccess: () => toast.show({ tone: "success", title: `Set ${name.toLowerCase()} to ${levelLabel(level)}` }),
              onError: (e) => toast.show({ tone: "error", title: `Could not change ${name.toLowerCase()}`, description: describeError(e).detail }),
            },
          )
        }
      />
      {env.raised ? (
        <p className="text-label font-normal text-text-2">
          Maximum raised by {env.raised.by.name} on {absoluteTime(env.raised.at)}: “{env.raised.reason}”
        </p>
      ) : null}
      <div>
        <PermissionGate allowed={canRaise} grantedBy="Owners" reason="Changing the maximum allowed is an Owner action.">
          <Button size="sm" variant="secondary" onClick={() => setOpen(true)}>
            Change the maximum
          </Button>
        </PermissionGate>
      </div>
      <MaximumDialog env={env} open={open} onOpenChange={setOpen} />
    </div>
  );
}

function AutomationSection() {
  const q = useAutomation();
  return (
    <Card as="section">
      <CardHeader
        title={<span id="settings-automation">Automation levels</span>}
        level={2}
        description="How much Kestiro may do on its own in each environment. Production stops at Ask first unless an Owner raises it with a reason."
      />
      <QueryState query={q} loadingLabel="Loading automation levels" errorTitle="Could not load the automation levels" what="automation levels">
        {(d) => (
          <div className="grid gap-4 xl:grid-cols-3">
            {environmentOrder
              .map((e) => d.environments.find((x) => x.environment === e))
              .filter((x): x is EnvironmentAutomation => !!x)
              .map((env) => (
                <EnvironmentAutomationCard key={env.environment} env={env} canRaise={d.can_raise} />
              ))}
          </div>
        )}
      </QueryState>
    </Card>
  );
}

/* ------------------------------------------------------------ notifications */

const eventLabels: { key: keyof Omit<NotificationEvents, "desktop">; label: string; description: string }[] = [
  { key: "critical_findings", label: "Confirmed critical findings", description: "A critical finding was reproduced with proof." },
  { key: "approvals", label: "Approvals waiting", description: "An action waits for a person. Undecided approvals are denied when they time out." },
  { key: "kill_switch", label: "Agents stopped or resumed", description: "Someone used the kill switch, or agents resumed." },
  { key: "budget", label: "Budget warnings", description: "Spending reached the warning share of a cap." },
  { key: "recovery", label: "Recovery results", description: "A recovery was applied, verified, undone or failed." },
];

const channelLabels: Record<NotificationChannel, string> = { slack: "Slack", email: "Email", webhook: "Webhook", desktop: "This browser" };

function NotificationsForm({ data }: { data: NotificationSettings }) {
  const save = useSaveNotifications();
  const test = useTestNotification();
  const toast = useToast();
  const events: NotificationEvents = {
    critical_findings: data.critical_findings,
    approvals: data.approvals,
    kill_switch: data.kill_switch,
    budget: data.budget,
    recovery: data.recovery,
    desktop: data.desktop,
  };
  const update = (patch: Partial<NotificationEvents>) =>
    save.mutate({ ...events, ...patch }, { onError: (e) => toast.show({ tone: "error", title: "Could not save notifications", description: describeError(e).detail }) });

  const external = data.channels.filter((c) => c.channel !== "desktop" && c.configured);
  return (
    <div className="flex flex-col gap-5">
      <fieldset className="flex flex-col gap-3">
        <legend className="mb-2 text-subheading text-text">Tell me about</legend>
        {eventLabels.map((e) => (
          <Switch key={e.key} label={e.label} description={e.description} checked={events[e.key]} onCheckedChange={(v) => update({ [e.key]: v })} disabled={save.isPending} />
        ))}
        <Switch
          label="Show notifications in this browser"
          description="Your browser asks for permission the first time."
          checked={events.desktop}
          disabled={save.isPending}
          onCheckedChange={async (v) => {
            if (v && typeof Notification !== "undefined" && Notification.permission !== "granted") {
              const p = await Notification.requestPermission();
              if (p !== "granted") {
                toast.show({ tone: "error", title: "Browser notifications are blocked", description: "Allow notifications for this site in your browser settings, then try again." });
                return;
              }
            }
            update({ desktop: v });
          }}
        />
      </fieldset>
      <div className="flex flex-col gap-2">
        <h3 className="text-subheading text-text">Where notifications go</h3>
        {external.length > 0 ? (
        <ul aria-label="Notification channels" className="flex flex-col divide-y divide-border-1 rounded-menu border border-border-1">
          {external.map((c) => (
            <li key={c.channel} className="flex flex-wrap items-center gap-2 px-3 py-2">
              <span className="min-w-0 flex-1 text-body-sm text-text">
                {channelLabels[c.channel]}
                {c.label ? <span className="text-text-2"> · {c.label}</span> : null}
              </span>
              {c.configured ? (
                <>
                  <Badge tone="success" icon={<CheckCircle2 aria-hidden className="size-3" />}>
                    Set up
                  </Badge>
                  <Button
                    size="sm"
                    variant="ghost"
                    icon={<Send aria-hidden />}
                    loading={test.isPending && test.variables === c.channel}
                    loadingLabel="Sending…"
                    onClick={() =>
                      test.mutate(c.channel, {
                        onSuccess: (r) =>
                          toast.show(
                            r.ok
                              ? { tone: "success", title: `Sent a test to ${channelLabels[c.channel]}` }
                              : { tone: "error", title: `The test to ${channelLabels[c.channel]} did not arrive`, description: r.message },
                          ),
                      })
                    }
                  >
                    Send a test
                  </Button>
                </>
              ) : (
                <Badge tone="neutral" icon={<MinusCircle aria-hidden className="size-3" />}>
                  Not set up
                </Badge>
              )}
            </li>
          ))}
        </ul>
        ) : null}
        <p className="text-body-sm text-text-2">
          Slack, Microsoft Teams, Discord, email, webhooks and PagerDuty are set up in{" "}
          <Link to="/settings?section=alerts" className="text-link underline underline-offset-2">
            Alerts
          </Link>
          , with their own choice of what each one gets.
        </p>
      </div>
    </div>
  );
}

function NotificationsSection() {
  const q = useNotifications();
  return (
    <Card as="section">
      <CardHeader title={<span id="settings-notifications">Notifications</span>} level={2} description="What Kestiro tells you about in this browser." />
      <QueryState query={q} loadingLabel="Loading notifications" errorTitle="Could not load notifications" what="notification settings">
        {(d) => <NotificationsForm data={d} />}
      </QueryState>
    </Card>
  );
}

/* ------------------------------------------------------------ sound and theme */

const themeOptions: { value: ThemePreference; label: string; description: string }[] = [
  { value: "system", label: "Same as this computer", description: "Follows your system's light or dark setting." },
  { value: "dark", label: "Dark", description: "Midnight slate. The default." },
  { value: "light", label: "Light", description: "Ink and paper." },
];

function AppearanceSection() {
  const theme = useTheme();
  const prefs = usePreferences();
  const savePrefs = useSavePreferences();
  const [soundOn, setSoundOn] = useSoundEnabled();
  const toast = useToast();

  const persist = (patch: { sound_enabled?: boolean; theme?: ThemePreference }) => {
    const base = prefs.data ?? { sound_enabled: soundOn, theme: theme.preference, quality_3d: "low" as const };
    savePrefs.mutate(
      { ...base, ...patch },
      { onError: () => toast.show({ tone: "error", title: "Saved on this browser only", description: "Kestiro did not save the preference, so other browsers keep their own." }) },
    );
  };

  return (
    <Card as="section">
      <CardHeader title={<span id="settings-appearance">Sound and theme</span>} level={2} description="How the console looks and sounds on this computer." />
      <div className="flex flex-col gap-6">
        <Switch
          label="Play sounds"
          description="Off by default. Sounds mark new critical findings, approvals and the kill switch; each one also shows on screen."
          checked={soundOn}
          onCheckedChange={(v) => {
            setSoundOn(v);
            if (v) {
              sound.unlock();
              sound.play("brand-sting");
            }
            persist({ sound_enabled: v });
          }}
        />
        <RadioGroup
          label="Theme"
          options={themeOptions}
          value={theme.preference}
          onValueChange={(v) => {
            theme.setPreference(v);
            persist({ theme: v });
          }}
        />
      </div>
    </Card>
  );
}

/* ------------------------------------------------------------ page */

const sectionContent: Record<SectionId, () => React.ReactElement> = {
  models: () => <ModelsSection />,
  budget: () => <BudgetSection />,
  automation: () => <AutomationSection />,
  confirming: () => <ConfirmDevicesSection />,
  aicheck: () => <AICheckTab />,
  alerts: () => <AlertsSection />,
  notifications: () => <NotificationsSection />,
  tools: () => <ToolsTab />,
  appearance: () => <AppearanceSection />,
};

function isSection(v: string | null): v is SectionId {
  return !!v && settingsSections.some((s) => s.id === v);
}

export default function SettingsPage() {
  usePageTitle("Settings");
  const meta = routeById("settings");
  const [params, setParams] = useSearchParams();
  const raw = params.get("section");
  const section: SectionId = isSection(raw) ? raw : "models";
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={meta.title} description={meta.description} />
      <Tabs
        aria-label="Settings sections"
        value={section}
        onValueChange={(v) => setParams((p) => {
          const next = new URLSearchParams(p);
          next.set("section", v);
          return next;
        }, { replace: true })}
        listClassName="overflow-x-auto overflow-y-hidden"
        items={settingsSections.map((s) => ({ value: s.id, label: s.label, content: s.id === section ? sectionContent[s.id]() : null }))}
      />
    </div>
  );
}
