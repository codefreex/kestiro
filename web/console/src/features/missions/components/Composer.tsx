import * as React from "react";
import { ArrowUp } from "lucide-react";
import { Button, Kbd, Select, Textarea, cn, type SelectOption } from "@kestiro/ui";
import { useModelSettings } from "../../../api/hooks/settings";
import type { ModelSettings } from "../../../api/types";
import { automationLevels } from "../../../lib/automation";
import type { AutomationLevel } from "../api/types";

/** Kestiro AI credits route the task model through the person's Kestiro Cloud organization. */
export const CREDITS_MODEL = "kestiro:task:tasks";
/** The picker's value for "route the task model" (sent as no model). */
export const DEFAULT_MODEL = "default";

function price(n: number | undefined): string {
  if (n == null) return "";
  return n < 1 ? `$${n.toFixed(2)}` : `$${n.toFixed(n < 10 ? 2 : 0)}`;
}

/** A model's display name: its label from Settings › Models, otherwise its name without the provider. */
export function modelName(ref: string | undefined, ms: ModelSettings | undefined): string {
  if (!ref) return "";
  const m = ms?.models.find((x) => x.ref === ref);
  if (m) return m.label || m.model;
  const i = ref.indexOf(":");
  return i >= 0 ? ref.slice(i + 1) : ref;
}

/** Model choices from Settings › Models, with prices from the provider table. Exported for tests. */
export function modelOptions(ms: ModelSettings | undefined): SelectOption[] {
  const opts: SelectOption[] = [
    {
      value: DEFAULT_MODEL,
      label: "Model: default",
      description: ms?.default ? `Kestiro AI credits when set up, otherwise ${ms.default}` : "Kestiro AI credits when set up, otherwise your default model",
    },
  ];
  if (!ms) return opts;
  const cloud = ms.providers.find((p) => p.id === "kestiro");
  if (cloud?.key_configured) {
    opts.push({ value: CREDITS_MODEL, label: "Kestiro AI credits", description: "Billed to your Kestiro Cloud organization", group: "Kestiro Cloud" });
  }
  const seen = new Set<string>();
  for (const m of ms.models) {
    if (seen.has(m.ref) || m.provider === "kestiro") continue;
    seen.add(m.ref);
    const provider = ms.providers.find((p) => p.id === m.provider);
    const meta = m.price_known && m.input_per_mtok != null && m.output_per_mtok != null ? `${price(m.input_per_mtok)} / ${price(m.output_per_mtok)}` : undefined;
    opts.push({
      value: m.ref,
      label: m.label || m.model,
      description: [m.local ? "On this computer" : "", meta ? "Price in / out, per about 750,000 words" : "Price not known", provider && !provider.key_configured && provider.key_source !== "not_needed" ? "Key not set" : ""]
        .filter(Boolean)
        .join(" · "),
      meta,
      group: provider?.name || m.provider,
    });
  }
  return opts;
}

export interface ComposerValue {
  prompt: string;
  model: string;
  level: AutomationLevel;
}

export interface ComposerProps {
  mode: "new" | "follow-up" | "steer";
  onSubmit: (v: ComposerValue) => void | Promise<void>;
  busy?: boolean;
  disabled?: boolean;
  disabledReason?: string;
  /** Extra controls on the left of the toolbar (project, folders). */
  extra?: React.ReactNode;
  autoFocus?: boolean;
  inputRef?: React.Ref<HTMLTextAreaElement>;
}

const placeholders = {
  new: "Describe a security job, for example: find auth bugs in src/ and verify them",
  "follow-up": "Ask a follow-up question or give the next job",
  steer: "Steer the thread while it runs, for example: only look at the login code",
};

const labels = { new: "Start thread", "follow-up": "Send", steer: "Steer" };

/** The task composer: the job in plain words, the model, and the most it can do here. */
export function Composer({ mode, onSubmit, busy, disabled, disabledReason, extra, autoFocus, inputRef }: ComposerProps) {
  const models = useModelSettings();
  const [prompt, setPrompt] = React.useState("");
  const [model, setModel] = React.useState(DEFAULT_MODEL);
  const [level, setLevel] = React.useState<AutomationLevel>(1);
  const id = React.useId();
  const submit = async () => {
    const p = prompt.trim();
    if (!p || busy || disabled) return;
    await onSubmit({ prompt: p, model: model === DEFAULT_MODEL ? "" : model, level });
    setPrompt("");
  };
  const levelOptions: SelectOption[] = automationLevels.map((l) => ({ value: String(l.level), label: l.label, description: l.description }));
  return (
    <form
      className={cn("rounded-composer border border-border-2 bg-card shadow-glass focus-within:border-border-3", disabled && "opacity-80")}
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
      aria-label={mode === "new" ? "New thread" : mode === "steer" ? "Steer the thread" : "Follow-up"}
    >
      <label htmlFor={id} className="sr-only">
        {mode === "new" ? "What should Kestiro do?" : mode === "steer" ? "Guidance for the running thread" : "Follow-up message"}
      </label>
      <Textarea
        id={id}
        ref={inputRef}
        value={prompt}
        onChange={(e) => setPrompt(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
            e.preventDefault();
            void submit();
          }
        }}
        placeholder={placeholders[mode]}
        rows={mode === "new" ? 3 : 2}
        autoGrow
        maxRows={10}
        autoFocus={autoFocus}
        disabled={disabled}
        className="border-0 bg-transparent shadow-none focus-visible:ring-0"
      />
      <div className="flex flex-wrap items-center gap-2 border-t border-border-1 px-2 py-1.5">
        {extra}
        {mode === "new" && (
          <>
            <div className="w-[13.5rem] max-w-full">
              <Select
                aria-label="Model"
                size="sm"
                options={modelOptions(models.data)}
                value={model}
                onValueChange={(v) => setModel(v ?? DEFAULT_MODEL)}
                placeholder="Model"
              />
            </div>
            <div className="flex max-w-full items-center gap-1.5">
              <span aria-hidden className="text-label text-text-3">
                Most it can do here
              </span>
              <div className="w-[10.5rem] max-w-full">
              <Select
                aria-label="Most it can do here"
                size="sm"
                options={levelOptions}
                value={String(level)}
                onValueChange={(v) => setLevel(Number(v ?? 1) as AutomationLevel)}
              />
              </div>
            </div>
          </>
        )}
        <span className="ml-auto hidden items-center gap-1 text-label text-text-3 sm:inline-flex">
          <Kbd>Ctrl</Kbd>
          <Kbd>Enter</Kbd>
        </span>
        <Button
          type="submit"
          variant="primary"
          size="sm"
          loading={busy}
          loadingLabel={mode === "new" ? "Starting…" : "Sending…"}
          disabled={disabled || !prompt.trim()}
          title={disabled ? disabledReason : !prompt.trim() ? "Write a message first." : undefined}
        >
          <ArrowUp aria-hidden className="size-4" />
          {labels[mode]}
        </Button>
      </div>
      {disabled && disabledReason && <p className="border-t border-border-1 px-3 py-1.5 text-label text-text-2">{disabledReason}</p>}
    </form>
  );
}
