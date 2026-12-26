import * as React from "react";
import { Link } from "react-router";
import { KeyRound, Laptop, Sparkles } from "lucide-react";
import { Button, cn } from "@kestiro/ui";
import { describeError } from "../../../api/client";
import { useSaveModels, useStoreProviderKey, useTestModel } from "../../../api/hooks/settings";
import type { ModelSettings, ModelTestResult, ProviderInfo } from "../../../api/types";

const focusRing = "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus";

const names: Record<string, string> = {
  anthropic: "Anthropic",
  openai: "OpenAI",
  google: "Google Gemini",
  gemini: "Google Gemini",
  mistral: "Mistral",
  ollama: "Ollama",
  vllm: "vLLM",
  llamacpp: "llama.cpp",
};

/** How a service is named to people. Exported for tests. */
export function serviceName(p: Pick<ProviderInfo, "id" | "name">): string {
  if (names[p.id]) return names[p.id]!;
  const n = p.name && p.name !== p.id ? p.name : p.id;
  return n ? n[0]!.toUpperCase() + n.slice(1) : n;
}

/** Model names shown as a hint only where the name is certain; nothing is chosen for the person. */
const hints: Record<string, string> = { anthropic: "claude-opus-5-5", ollama: "llama3.1" };

/** It needs no key (it runs on this computer or a server that takes none). */
export const needsNoKey = (p: ProviderInfo) => p.key_source === "not_needed";
const usable = (p: ProviderInfo | undefined) => !!p && (p.key_configured || p.key_source === "not_needed");

/**
 * Whether threads have a model to use, from GET /settings/models: Kestiro AI credits are set up, or
 * the default (or local) model belongs to a service that has its key or needs none. Undefined while
 * the settings load. Exported for tests.
 */
export function modelReady(ms: ModelSettings | undefined): boolean | undefined {
  if (!ms) return undefined;
  if (ms.providers.some((p) => p.id === "kestiro" && p.key_configured)) return true;
  const ref = ms.default || ms.local;
  const i = ref ? ref.indexOf(":") : -1;
  if (!ref || i <= 0) return false;
  const id = ref.slice(0, i);
  const alias = id === "gemini" ? "google" : id === "google" ? "gemini" : id;
  return usable(ms.providers.find((p) => p.id === id)) || usable(ms.providers.find((p) => p.id === alias));
}

/**
 * The services to choose from: ones that need no key first (on this computer), then ones whose key
 * is already stored, then the rest. Kestiro AI credits are set up in Settings. Exported for tests.
 */
export function catalogue(ms: ModelSettings): ProviderInfo[] {
  const rank = (p: ProviderInfo) => (needsNoKey(p) ? 0 : p.key_configured ? 1 : 2);
  const seen = new Set<string>();
  const out: ProviderInfo[] = [];
  for (const p of ms.providers) {
    // google and gemini are one service: list it once.
    if (p.id === "kestiro" || seen.has(serviceName(p))) continue;
    seen.add(serviceName(p));
    out.push(p);
  }
  return out
    .map((p, i) => ({ p, i }))
    .sort((a, b) => rank(a.p) - rank(b.p) || a.i - b.i)
    .map((x) => x.p);
}

/** Plain words for a model check that failed. Exported for tests. */
export function testProblem(r: ModelTestResult, p: ProviderInfo): string {
  const name = serviceName(p);
  switch (r.error_kind) {
    case "auth":
      return `${name} did not accept the key. Check it and paste it again.`;
    case "not_found":
      return `${name} does not have a model with that name. Check the spelling.`;
    case "network":
      return p.local ? `Kestiro could not reach ${name} on this computer. Start it, then try again.` : `Kestiro could not reach ${name}. Check your connection, then try again.`;
    case "timeout":
      return `${name} took too long to answer. Try again.`;
    case "rate_limit":
      return `${name} is turning requests away for now. Wait a minute, then try again.`;
    case "server":
      return `${name} had a problem on its side. Try again in a minute.`;
    default:
      return r.message || `${name} did not answer.`;
  }
}

export interface ConnectModelProps {
  models: ModelSettings;
  /** Called once the model answered and is the default, with its display name. */
  onConnected?: (label: string) => void;
}

/**
 * "Connect a model", inline in the composer: pick a service, name the model, paste a key when one is
 * needed. Uses the same calls as Settings: the key is stored in this computer's keychain
 * (PUT /settings/models/providers/{id}/key), the model is checked (POST /settings/models/test), then
 * made the default (PUT /settings/models). The key field is never kept in the page's state.
 */
export function ConnectModel({ models, onConnected }: ConnectModelProps) {
  const list = React.useMemo(() => catalogue(models), [models]);
  const [chosen, setChosen] = React.useState<string>(() => list[0]?.id ?? "");
  const p = list.find((x) => x.id === chosen) ?? list[0];
  const known = p ? models.models.find((m) => m.provider === p.id)?.model : undefined;
  const [modelName, setModelName] = React.useState(known ?? "");
  const [problem, setProblem] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState<string | null>(null);
  const keyRef = React.useRef<HTMLInputElement>(null);
  const storeKey = useStoreProviderKey();
  const test = useTestModel();
  const save = useSaveModels();
  const id = React.useId();
  const needsKey = !!p && !usable(p);

  React.useEffect(() => {
    setModelName(p ? (models.models.find((m) => m.provider === p.id)?.model ?? "") : "");
    setProblem(null);
    if (keyRef.current) keyRef.current.value = "";
    // Only a new choice resets the fields.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [p?.id]);

  if (!p) {
    return (
      <section aria-labelledby={`${id}-t`} className="rounded-panel border border-border-2 bg-[var(--ws-surface)] p-4" data-testid="connect-model">
        <h2 id={`${id}-t`} className="text-body font-semibold text-text">
          Connect a model
        </h2>
        <p className="mt-1 text-body-sm text-text-2">
          Threads need an AI model.{" "}
          <Link to="/settings?section=models" className="font-semibold text-link underline-offset-2 hover:underline">
            Open Settings › Models
          </Link>
        </p>
      </section>
    );
  }

  const connect = async () => {
    setProblem(null);
    const name = modelName.trim();
    if (!name) {
      setProblem("Type the model's name, as the service lists it.");
      return;
    }
    if (/\s/.test(name) || name.includes(":")) {
      setProblem("Type only the model's name, with no spaces or colon.");
      return;
    }
    const ref = `${p.id}:${name}`;
    try {
      if (needsKey) {
        const key = keyRef.current?.value.trim() ?? "";
        if (!key) {
          setProblem(`Paste your ${serviceName(p)} key.`);
          keyRef.current?.focus();
          return;
        }
        setBusy("Saving your key…");
        await storeKey(p.id, key);
        if (keyRef.current) keyRef.current.value = "";
      }
      setBusy("Checking the model…");
      const r = await test.mutateAsync(ref);
      if (!r.ok) {
        setProblem(testProblem(r, p));
        return;
      }
      setBusy("Saving…");
      await save.mutateAsync({ default: ref });
      onConnected?.(`${name} (${serviceName(p)})`);
    } catch (e) {
      const d = describeError(e);
      setProblem(d.detail ?? d.title);
    } finally {
      setBusy(null);
    }
  };

  const local = list.filter(needsNoKey);
  const hosted = list.filter((x) => !needsNoKey(x));
  const option = (x: ProviderInfo) => (
    <label
      key={x.id}
      className={cn(
        "flex min-w-0 cursor-pointer items-center gap-2 rounded-control border px-2.5 py-1.5 text-body-sm transition-colors duration-120 has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-focus",
        x.id === p.id ? "border-[var(--k-focus)] bg-hover text-text" : "border-border-1 text-text-2 hover:border-border-3 hover:text-text",
      )}
    >
      <input type="radio" name={`${id}-svc`} value={x.id} checked={x.id === p.id} onChange={() => setChosen(x.id)} className="sr-only" />
      {needsNoKey(x) ? <Laptop aria-hidden className="size-3.5 shrink-0" /> : <KeyRound aria-hidden className="size-3.5 shrink-0" />}
      <span className="truncate">{serviceName(x)}</span>
      {!needsNoKey(x) && x.key_configured ? <span className="ml-auto shrink-0 text-label text-text-3">Key stored</span> : null}
    </label>
  );

  return (
    <section aria-labelledby={`${id}-t`} className="ws-fade rounded-panel border border-border-2 bg-[var(--ws-surface)] p-4 shadow-[0_8px_24px_-12px_rgba(0,0,0,0.5)]" data-testid="connect-model">
      <div className="flex items-start gap-2">
        <Sparkles aria-hidden className="mt-0.5 size-4 shrink-0 text-link" />
        <div className="min-w-0">
          <h2 id={`${id}-t`} className="text-body font-semibold text-text">
            Connect a model
          </h2>
          <p className="text-body-sm text-text-2">Threads need an AI model before they can start. Pick one here; a key you paste is kept in this computer's keychain, not in the console.</p>
        </div>
      </div>
      <form
        aria-label="Connect a model"
        className="mt-3 flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          if (!busy) void connect();
        }}
      >
        <fieldset className="flex flex-col gap-2">
          <legend className="sr-only">Where the model runs</legend>
          {local.length ? (
            <div className="flex flex-col gap-1">
              <span className="text-label text-text-3">On this computer, no key needed</span>
              <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">{local.map(option)}</div>
            </div>
          ) : null}
          {hosted.length ? (
            <div className="flex flex-col gap-1">
              <span className="text-label text-text-3">Online, with your own key</span>
              <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">{hosted.map(option)}</div>
            </div>
          ) : null}
        </fieldset>
        <div className={cn("grid gap-2", needsKey ? "sm:grid-cols-2" : "sm:grid-cols-1")}>
          <div className="flex min-w-0 flex-col gap-1">
            <label htmlFor={`${id}-model`} className="text-label text-text-2">
              {`${serviceName(p)} model name`}
            </label>
            <input
              id={`${id}-model`}
              value={modelName}
              onChange={(e) => setModelName(e.target.value)}
              placeholder={hints[p.id] ? `for example ${hints[p.id]}` : "as the service lists it"}
              autoComplete="off"
              spellCheck={false}
              className="h-control-md w-full rounded-control border border-border-2 bg-panel px-2.5 font-mono text-body-sm text-text placeholder:font-sans placeholder:text-text-3 focus:border-focus focus:shadow-[0_0_0_3px_var(--k-focus-ring)] focus:outline-none"
            />
          </div>
          {needsKey ? (
            <div className="flex min-w-0 flex-col gap-1">
              <label htmlFor={`${id}-key`} className="text-label text-text-2">
                {`Your ${serviceName(p)} key`}
              </label>
              <input
                id={`${id}-key`}
                ref={keyRef}
                type="password"
                name="model-key"
                autoComplete="off"
                spellCheck={false}
                className="h-control-md w-full rounded-control border border-border-2 bg-panel px-2.5 font-mono text-body-sm text-text focus:border-focus focus:shadow-[0_0_0_3px_var(--k-focus-ring)] focus:outline-none"
              />
            </div>
          ) : null}
        </div>
        {problem ? (
          <p role="alert" className="text-body-sm text-medium">
            {problem}
          </p>
        ) : null}
        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" variant="primary" size="sm" loading={!!busy} loadingLabel={busy ?? undefined}>
            Connect
          </Button>
          <span role="status" aria-live="polite" className="sr-only">
            {busy ?? ""}
          </span>
          <Link to="/settings?section=models" className={cn("text-label font-semibold text-link underline-offset-2 hover:underline", focusRing)}>
            More options in Settings › Models
          </Link>
        </div>
        <p className="text-label text-text-3">Connecting sends one short check to the model, which may cost a fraction of a cent.</p>
      </form>
    </section>
  );
}
