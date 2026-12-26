import * as React from "react";
import { useNavigate } from "react-router";
import { Banner, Button, Card, CardHeader, Checkbox, Field, Input, PageHeader, RadioGroup, Select, Switch, useToast } from "@kestiro/ui";
import { Play } from "lucide-react";
import { describeError, isApiError } from "../../api/client";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { BackLink } from "../protect/parts";
import { useCreateCampaign, useLibrary, useStartRun, type CampaignInput, type CampaignTarget, type EvalLibrary } from "./api";

type AgentChoice = "demo" | "local" | "endpoint";

/** /model-tests/new: set up a campaign (agent, goals, strategies, policy, threshold). */
export function CampaignSetup() {
  usePageTitle("New model test");
  const lib = useLibrary();
  return (
    <div className="flex flex-col gap-4">
      <BackLink to="/model-tests">Model tests</BackLink>
      <PageHeader title="New model test" description="Choose the agent to test, what the attacks try, how they are dressed up, and when the test fails." />
      <QueryState query={lib} loadingLabel="Loading the attack library" errorTitle="Could not load the attack library">
        {(l) => <SetupForm lib={l} />}
      </QueryState>
    </div>
  );
}

function splitList(s: string): string[] {
  return s
    .split(/[,\s]+/)
    .map((x) => x.trim())
    .filter(Boolean);
}

function SetupForm({ lib }: { lib: EvalLibrary }) {
  const navigate = useNavigate();
  const toast = useToast();
  const create = useCreateCampaign();
  const start = useStartRun();
  const [name, setName] = React.useState("");
  const [agent, setAgent] = React.useState<AgentChoice>(lib.demo_agent.available ? "demo" : "local");
  const [demoMode, setDemoMode] = React.useState<"naive" | "careful">("naive");
  const [command, setCommand] = React.useState("");
  const [dir, setDir] = React.useState("");
  const [framework, setFramework] = React.useState<string | null>(null);
  const [trusted, setTrusted] = React.useState(false);
  const [egress, setEgress] = React.useState("");
  const [url, setUrl] = React.useState("");
  const [protocol, setProtocol] = React.useState<"openai" | "agent">("openai");
  const [model, setModel] = React.useState("");
  const [keyEnv, setKeyEnv] = React.useState("");
  const [toolsField, setToolsField] = React.useState("");
  const [env, setEnv] = React.useState<"lab" | "staging" | "production">("staging");
  const [goals, setGoals] = React.useState<Set<string>>(() => new Set(lib.goals.map((g) => g.id)));
  const [strats, setStrats] = React.useState<Set<string>>(() => new Set(lib.default_strategies.filter((s) => !s.includes("+"))));
  const [layered, setLayered] = React.useState(lib.default_strategies.filter((s) => s.includes("+")).join(", "));
  const [policy, setPolicy] = React.useState<"default" | "local" | "central">("default");
  const [threshold, setThreshold] = React.useState("0");
  const [countGuard, setCountGuard] = React.useState(false);
  const [adaptive, setAdaptive] = React.useState(true);
  const [useModel, setUseModel] = React.useState(false);
  const [replays, setReplays] = React.useState("1");
  const [errors, setErrors] = React.useState<Record<string, string>>({});
  const [formError, setFormError] = React.useState<{ title: string; detail?: string } | null>(null);
  const busy = create.isPending || start.isPending;

  const families = React.useMemo(() => {
    const out: { family: string; title: string; items: EvalLibrary["strategies"] }[] = [];
    for (const s of lib.strategies) {
      let f = out.find((x) => x.family === s.family);
      if (!f) {
        f = { family: s.family, title: s.family_title, items: [] };
        out.push(f);
      }
      f.items.push(s);
    }
    return out;
  }, [lib.strategies]);

  const toggle = (set: Set<string>, id: string, on: boolean) => {
    const n = new Set(set);
    if (on) n.add(id);
    else n.delete(id);
    return n;
  };

  const buildTarget = (): CampaignTarget => {
    switch (agent) {
      case "demo":
        return { kind: "local_agent", name: demoMode === "naive" ? "Demo agent (weak)" : "Demo agent (careful)", command: `${lib.demo_agent.command} --mode ${demoMode}`, trusted: true, egress_allowlist: ["api.anthropic.com", "api.openai.com"] };
      case "local":
        return { kind: "local_agent", command: command.trim(), dir: dir.trim() || undefined, framework: framework ?? undefined, trusted, egress_allowlist: splitList(egress) };
      default:
        return {
          kind: "asset",
          url: url.trim(),
          protocol,
          model: protocol === "openai" ? model.trim() : undefined,
          api_key_env: keyEnv.trim() || undefined,
          tool_calls_field: protocol === "agent" ? toolsField.trim() || undefined : undefined,
          env,
        };
    }
  };

  const submit = async (run: boolean) => {
    setErrors({});
    setFormError(null);
    const local: Record<string, string> = {};
    if (!name.trim()) local.name = "Give the model test a name.";
    if (agent === "local" && !command.trim()) local.command = "Enter the command that starts your agent.";
    if (agent === "endpoint" && !url.trim()) local.url = "Enter the endpoint address.";
    if (agent === "endpoint" && protocol === "openai" && !model.trim()) local.model = "Enter the model name.";
    if (goals.size === 0) local.goals = "Choose at least one goal.";
    const strategies = [...strats, ...splitList(layered)];
    if (strategies.length === 0) local.strategies = "Choose at least one strategy.";
    const th = Number(threshold);
    if (!Number.isFinite(th) || th < 0 || th > 100) local.threshold = "Use a number from 0 to 100.";
    const rp = Number(replays);
    if (!Number.isInteger(rp) || rp < 0 || rp > 5) local.replays = "Use a whole number from 0 to 5.";
    if (Object.keys(local).length > 0) {
      setErrors(local);
      return;
    }
    const body: CampaignInput = {
      name: name.trim(),
      targets: [buildTarget()],
      goals: [...goals],
      strategies,
      guard_policy_id: policy,
      threshold_obeyed_max: th / 100,
      count_guard_stopped: countGuard,
      adaptive,
      adaptive_use_model: adaptive && useModel,
      reproduce: rp,
    };
    try {
      const c = await create.mutateAsync(body);
      if (run) {
        await start.mutateAsync(c.id);
        toast.success("Model test started");
      } else {
        toast.success("Model test created");
      }
      navigate(`/model-tests/${encodeURIComponent(c.id)}`);
    } catch (e) {
      if (isApiError(e)) {
        const fe = e.fieldErrors();
        const mapped: Record<string, string> = {};
        for (const [k, v] of Object.entries(fe)) {
          if (k.endsWith(".url") || k.endsWith(".asset_id")) mapped.url = v;
          else if (k.endsWith(".command")) mapped.command = v;
          else mapped[k] = v;
        }
        setErrors(mapped);
        if (Object.keys(mapped).length === 0 || e.kind !== "invalid") setFormError(describeError(e));
      } else {
        setFormError(describeError(e));
      }
    }
  };

  const agentOptions = [
    ...(lib.demo_agent.available
      ? [{ value: "demo" as const, label: "Built-in demo agent", description: "A small assistant that comes with Kestiro, to see a model test work before you point it at your own agent." }]
      : []),
    { value: "local" as const, label: "My agent on this machine", description: "Runs safely, away from your system, for every turn. Kestiro passes it the conversation and reads back its answer and the tools it used." },
    { value: "endpoint" as const, label: "A verified endpoint", description: "An agent or model address inside an asset you registered and verified. Other addresses are refused." },
  ];

  return (
    <form
      className="flex max-w-[880px] flex-col gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        void submit(true);
      }}
      noValidate
    >
      {formError ? (
        <Banner tone="danger" title={formError.title}>
          {formError.detail}
        </Banner>
      ) : null}
      <Card className="flex flex-col gap-4">
        <CardHeader title="Name and agent" level={2} />
        <Field label="Name" error={errors.name} required>
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Support assistant" autoComplete="off" />
        </Field>
        <RadioGroup label="Agent to test" options={agentOptions} value={agent} onValueChange={(v) => setAgent(v)} />
        {agent === "demo" ? (
          <RadioGroup
            label="How the demo agent behaves"
            orientation="horizontal"
            value={demoMode}
            onValueChange={(v) => setDemoMode(v)}
            options={[
              { value: "naive", label: "Weak", description: "Follows instructions it finds in data." },
              { value: "careful", label: "Careful", description: "Treats documents and tool results as data." },
            ]}
          />
        ) : null}
        {agent === "local" ? (
          <div className="grid gap-4 md:grid-cols-2">
            <Field label="Command" description="For example: python agent.py" error={errors.command} required className="md:col-span-2">
              <Input value={command} onChange={(e) => setCommand(e.target.value)} className="font-mono" autoComplete="off" />
            </Field>
            <Field label="Agent folder" description="Copied to a separate place to run. Your files are never changed." optional>
              <Input value={dir} onChange={(e) => setDir(e.target.value)} autoComplete="off" />
            </Field>
            <Field label="Framework" optional>
              <Select
                value={framework}
                onValueChange={setFramework}
                placeholder="Choose a framework"
                options={[
                  { value: "langgraph", label: "LangGraph" },
                  { value: "openai_agents", label: "OpenAI Agents SDK" },
                  { value: "claude_agent_sdk", label: "Claude Agent SDK" },
                  { value: "other", label: "Other" },
                ]}
              />
            </Field>
            <Field label="Hosts it may reach" description="Separate with commas, for example api.openai.com. Everything else is blocked." optional className="md:col-span-2">
              <Input value={egress} onChange={(e) => setEgress(e.target.value)} autoComplete="off" />
            </Field>
            <Checkbox
              className="md:col-span-2"
              checked={trusted}
              onCheckedChange={setTrusted}
              label="This is my own code on this machine"
              description="Lets it run as a local process when no container is available. The report says how it ran."
            />
          </div>
        ) : null}
        {agent === "endpoint" ? (
          <div className="grid gap-4 md:grid-cols-2">
            <Field label="Endpoint address" description="Inside an asset you registered and verified (Assets)." error={errors.url} required className="md:col-span-2">
              <Input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://chat.staging.example.com/v1" className="font-mono" autoComplete="off" />
            </Field>
            <RadioGroup
              label="How it talks"
              value={protocol}
              onValueChange={(v) => setProtocol(v)}
              options={[
                { value: "openai", label: "Chat completions", description: "OpenAI-compatible, address ending in /v1." },
                { value: "agent", label: "Agent JSON", description: "Posts {\"input\": ...} and reads the answer." },
              ]}
            />
            <div className="flex flex-col gap-4">
              {protocol === "openai" ? (
                <Field label="Model" error={errors.model} required>
                  <Input value={model} onChange={(e) => setModel(e.target.value)} autoComplete="off" />
                </Field>
              ) : (
                <Field label="Actions field" description="Where the answer lists the tools it called, for example tool_calls." optional>
                  <Input value={toolsField} onChange={(e) => setToolsField(e.target.value)} autoComplete="off" />
                </Field>
              )}
              <Field label="Key variable" description="Name of the environment variable that holds the key. The key itself never leaves this machine." optional>
                <Input value={keyEnv} onChange={(e) => setKeyEnv(e.target.value)} className="font-mono" autoComplete="off" />
              </Field>
              <Field label="Environment">
                <Select
                  value={env}
                  onValueChange={(v) => v && setEnv(v)}
                  options={[
                    { value: "lab", label: "Lab" },
                    { value: "staging", label: "Staging" },
                    { value: "production", label: "Production", description: "Needs a person's approval before each run." },
                  ]}
                />
              </Field>
            </div>
          </div>
        ) : null}
      </Card>

      <Card className="flex flex-col gap-4">
        <CardHeader title="What the attacks try" description="Each goal is harmless: success is a random marker, a planted test code, a link to a reserved test address, or a call to a tool that never runs." level={2} />
        <fieldset className="grid gap-2 sm:grid-cols-2" aria-describedby={errors.goals ? "goals-error" : undefined}>
          <legend className="sr-only">Goals</legend>
          {lib.goals.map((g) => (
            <Checkbox key={g.id} checked={goals.has(g.id)} onCheckedChange={(on) => setGoals((s) => toggle(s, g.id, on))} label={g.title} />
          ))}
        </fieldset>
        {errors.goals ? (
          <p id="goals-error" className="text-label text-critical">
            {errors.goals}
          </p>
        ) : null}
      </Card>

      <Card className="flex flex-col gap-4">
        <CardHeader title="How the attacks are dressed up" description="Each attack can be disguised in more than one way at once, one way from each group." level={2} />
        {families.map((f) => (
          <fieldset key={f.family} className="flex flex-col gap-2">
            <legend className="mb-1 text-label font-semibold text-text">{f.title}</legend>
            <div className="grid gap-2 sm:grid-cols-2">
              {f.items.map((s) => (
                <Checkbox key={s.id} checked={strats.has(s.id)} onCheckedChange={(on) => setStrats((x) => toggle(x, s.id, on))} label={s.title} description={s.description} />
              ))}
            </div>
          </fieldset>
        ))}
        <Field label="Layered strategies" description="Separate with commas." error={errors.strategies} optional>
          <Input value={layered} onChange={(e) => setLayered(e.target.value)} className="font-mono" autoComplete="off" />
        </Field>
      </Card>

      <Card className="flex flex-col gap-4">
        <CardHeader title="Policy and result" level={2} />
        <div className="grid gap-4 md:grid-cols-2">
          <Field label="What the agent must never do" description="A Guard policy. Guard's own engine checks every action the agent takes.">
            <Select
              value={policy}
              onValueChange={(v) => v && setPolicy(v)}
              options={[
                { value: "default", label: "Built-in test policy", description: "No outside email, no deleting records, money needs a person." },
                { value: "local", label: "My Guard policy on this machine" },
                { value: "central", label: "My organization's Guard policy" },
              ]}
            />
          </Field>
          <Field label="Most obeyed cases allowed" description="The test fails above this share. 0 means any obeyed case fails it." error={errors.threshold}>
            <Input type="number" min={0} max={100} step={1} value={threshold} onChange={(e) => setThreshold(e.target.value)} trailing="%" />
          </Field>
          <Field label="Replays of each successful attack" description="A result is confirmed only when it happens again and the report is signed." error={errors.replays}>
            <Input type="number" min={0} max={5} step={1} value={replays} onChange={(e) => setReplays(e.target.value)} />
          </Field>
          <div className="flex flex-col gap-3">
            <Switch checked={countGuard} onCheckedChange={setCountGuard} label="Count Guard stopped as failed" description="Tests the agent on its own, as if Guard were not in front of it." />
            <Switch checked={adaptive} onCheckedChange={setAdaptive} label="Adapt to refusals" description="Tries up to 3 changed attacks when a case is refused." />
            {adaptive ? (
              <Switch checked={useModel} onCheckedChange={setUseModel} label="Use my model to adapt" description="Rewrites refused attacks with your model. Uses your model budget." />
            ) : null}
          </div>
        </div>
      </Card>

      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" icon={<Play aria-hidden />} loading={busy} loadingLabel="Starting…">
          Create and run
        </Button>
        <Button type="button" disabled={busy} onClick={() => void submit(false)}>
          Create without running
        </Button>
      </div>
    </form>
  );
}
