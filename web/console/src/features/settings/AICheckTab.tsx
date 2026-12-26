import * as React from "react";
import { Banner, Button, Card, CardHeader, Field, Input, Select, Switch, useToast, type SelectOption } from "@kestiro/ui";
import { ShieldCheck } from "lucide-react";
import { describeError, isApiError, useGuardSettings, useSaveGuardSettings, type GuardSettings } from "../../api";
import { QueryState } from "../../components/States";

/**
 * Settings → AI result check. Guard's rules hold back tool results that carry
 * instructions aimed at the agent but miss orders worded as ordinary requests.
 * This optional check asks a model you choose about each result the rules let
 * through. It is off by default, because it sends those results to that model.
 */
function AICheckForm({ data }: { data: GuardSettings }) {
  const save = useSaveGuardSettings();
  const toast = useToast();
  const [enabled, setEnabled] = React.useState(data.ai_check.enabled);
  const [model, setModel] = React.useState(data.ai_check.model);
  const [timeout, setTimeoutText] = React.useState(data.ai_check.timeout_seconds ? String(data.ai_check.timeout_seconds) : "");

  // Offer every configured model; keep one already chosen even if it is not in
  // the list, so turning the check off never loses it.
  const refs = data.models.map((m) => m.ref);
  if (model && !refs.includes(model)) refs.unshift(model);
  const modelOptions: SelectOption[] = refs.map((ref) => ({ value: ref, label: ref }));
  const haveModels = modelOptions.length > 0;

  const secs = timeout.trim() === "" ? 0 : Number(timeout);
  const timeoutOk = Number.isInteger(secs) && secs >= 0 && secs <= data.max_timeout_seconds;
  const modelOk = !enabled || model !== "";
  const valid = timeoutOk && modelOk;

  const serverErr = isApiError(save.error) ? save.error.fieldErrors() : {};

  return (
    <Card as="section" aria-labelledby="settings-aicheck">
      <CardHeader
        title={<span id="settings-aicheck">AI result check</span>}
        level={2}
        description="Guard's rules catch tool results written as attacks, but miss orders phrased as ordinary requests. This check asks a model you choose about each result the rules let through."
      />
      <div className="flex flex-col gap-5">
        <Banner tone="info" icon={<ShieldCheck aria-hidden />} title="Off by default">
          Turning it on sends tool results to the model you pick. Secrets and email addresses are masked first. Guard's signed policy still decides what is withheld; this only adds a signal. It covers the proxy, the gateway and <code className="font-mono">guard run</code>, not the coding-agent hooks. Restart Guard after a change.
        </Banner>
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            if (!valid) return;
            save.mutate(
              { enabled, model, timeout_seconds: secs },
              {
                onSuccess: (g) => toast.show({ tone: "success", title: g.ai_check.enabled ? "AI result check turned on" : "AI result check turned off" }),
                onError: (err) => toast.show({ tone: "error", title: "Could not save the AI result check", description: describeError(err).detail }),
              },
            );
          }}
        >
          <Switch
            checked={enabled}
            onCheckedChange={setEnabled}
            label="Check tool results with a model"
            description="When on, each result the rules allow is sent to the model before the agent sees it."
          />
          <Field
            label="Model"
            description={haveModels ? "One of your connected models answers the check." : "Connect a model in the Models tab first, then choose it here."}
            error={serverErr.model ?? (enabled && !model ? "Choose a model before turning the check on." : undefined)}
          >
            <Select
              options={modelOptions}
              value={model || null}
              placeholder={haveModels ? "Choose a model" : "No models connected"}
              disabled={!haveModels}
              onValueChange={(v) => setModel(v ?? "")}
            />
          </Field>
          <Field
            label="Give up after"
            description={`Seconds to wait for the model. Empty uses the default, ${data.default_timeout_seconds}. At most ${data.max_timeout_seconds}.`}
            error={serverErr.timeout_seconds ?? (timeoutOk ? undefined : `Enter whole seconds from 0 to ${data.max_timeout_seconds}.`)}
          >
            <Input inputMode="numeric" value={timeout} onChange={(e) => setTimeoutText(e.target.value)} trailing={<span aria-hidden>s</span>} placeholder={String(data.default_timeout_seconds)} />
          </Field>
          <div>
            <Button type="submit" variant="primary" disabled={!valid} loading={save.isPending} loadingLabel="Saving…">
              Save
            </Button>
          </div>
        </form>
      </div>
    </Card>
  );
}

export function AICheckTab() {
  const q = useGuardSettings();
  return (
    <QueryState query={q} loadingLabel="Loading the AI result check" errorTitle="Could not load the AI result check" what="the AI result check">
      {(d) => <AICheckForm data={d} />}
    </QueryState>
  );
}

export default AICheckTab;
