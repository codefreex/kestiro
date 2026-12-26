import * as React from "react";
import { Link, Navigate, useNavigate, useParams } from "react-router";
import { Banner, Button, Card, Checkbox, CodeBlock, Field, Input, PageHeader, Select, Textarea, useToast } from "@kestiro/ui";
import { ChevronRight, ShieldCheck } from "lucide-react";
import { describeError, isApiError } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { useCrumbs } from "../findings/parts";
import { useCheckAccount, useConnectAccount, useSetup } from "./api";
import { ProviderIcon, Section, providerWords, providers } from "./parts";
import type { PostureAccountInput, PostureConfig, PostureProvider, PostureSetup, PostureSetupField } from "./types";

/** /accounts/connect: what kind of account. */
export function ChooseAccount() {
  usePageTitle("Connect an account");
  const crumbs = useCrumbs([{ label: "Accounts", to: "/accounts" }, { label: "Connect" }]);
  return (
    <>
      <PageHeader breadcrumbs={crumbs} title="Connect an account" description="Kestiro only reads settings. It never changes anything in an account without your approval." />
      <ul aria-label="Kinds of account" className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {providers.map((p) => (
          <li key={p}>
            <Link
              to={`/accounts/connect/${p}`}
              className="flex h-full items-center gap-3 rounded-panel border border-border-1 bg-card p-4 text-text no-underline transition-colors hover:border-border-2 hover:bg-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus motion-reduce:transition-none"
            >
              <ProviderIcon provider={p} />
              <span className="min-w-0 flex-1">
                <span className="block text-body font-semibold">{providerWords[p].label}</span>
                <span className="block text-body-sm text-text-2">{providerWords[p].about}</span>
              </span>
              <ChevronRight aria-hidden className="size-4 shrink-0 text-text-2" />
            </Link>
          </li>
        ))}
      </ul>
    </>
  );
}

/** /accounts/connect/:provider: the copy-paste setup and the form. */
export function ConnectAccount() {
  const { provider = "" } = useParams();
  if (!providers.includes(provider as PostureProvider)) return <Navigate to="/accounts/connect" replace />;
  return <Connect key={provider} provider={provider as PostureProvider} />;
}

/** Waits until typing stops, so the setup text is not read again on every key. */
function useSettled<T>(value: T, ms = 400): T {
  const [v, setV] = React.useState(value);
  React.useEffect(() => {
    const t = window.setTimeout(() => setV(value), ms);
    return () => window.clearTimeout(t);
  }, [value, ms]);
  return v;
}

function Connect({ provider }: { provider: PostureProvider }) {
  const words = providerWords[provider];
  const title = `Connect ${provider === "database" ? "a database" : words.label}`;
  usePageTitle(title);
  const crumbs = useCrumbs([{ label: "Accounts", to: "/accounts" }, { label: "Connect", to: "/accounts/connect" }, { label: words.label }]);
  const [values, setValues] = React.useState<Record<string, string>>({});
  const [samples, setSamples] = React.useState(provider === "database");
  const ref = useSettled((values.account ?? "").trim());
  // The first answer makes an external ID for AWS; the next ones must keep it.
  const [external, setExternal] = React.useState("");
  const setup = useSetup(provider, { ref, samples, external_id: external || undefined });
  const made = setup.data?.external_id;
  React.useEffect(() => {
    if (made && !external) {
      setExternal(made);
      setValues((v) => ({ ...v, external_id: v.external_id ?? made }));
    }
  }, [made, external]);

  return (
    <>
      <PageHeader breadcrumbs={crumbs} title={title} description={setup.data?.summary} />
      <QueryState query={setup} loadingLabel="Loading the setup" errorTitle="Could not load the setup" what="the setup">
        {(s) => (
          <div className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,1fr)_minmax(340px,420px)]">
            <div className="flex min-w-0 flex-col gap-6">
              <SetupSteps setup={s} />
            </div>
            <div className="flex min-w-0 flex-col gap-4 xl:sticky xl:top-4 xl:self-start">
              <ConnectForm setup={s} values={values} setValues={setValues} samples={samples} setSamples={setSamples} />
              <WhatItReads setup={s} />
            </div>
          </div>
        )}
      </QueryState>
    </>
  );
}

function SetupSteps({ setup }: { setup: PostureSetup }) {
  return (
    <Section id="setup-steps" title="Give Kestiro read access" about="Copy each command. Everything is made with the smallest rights that the checks need.">
      <ol className="flex flex-col gap-4">
        {setup.steps.map((s, n) => (
          <li key={s.text} className="flex min-w-0 gap-3">
            <span aria-hidden className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full bg-hover text-label font-semibold tabular-nums text-text-2">
              {n + 1}
            </span>
            <div className="flex min-w-0 flex-1 flex-col gap-2">
              <p className="text-body-sm text-text">{s.text}</p>
              {s.copy.map((c) => (
                <CodeBlock key={c.label} label={c.label} code={c.text} wrap maxHeight={260} />
              ))}
              {s.where ? <p className="text-body-sm text-text-2">{s.where}</p> : null}
            </div>
          </li>
        ))}
      </ol>
      {setup.prove ? (
        <Banner tone="info" icon={<ShieldCheck />} title="Prove that the account is yours">
          {setup.prove}
        </Banner>
      ) : null}
    </Section>
  );
}

function WhatItReads({ setup }: { setup: PostureSetup }) {
  return (
    <Card padding="md" className="flex flex-col gap-3">
      <h2 className="text-body font-semibold text-text">What Kestiro reads</h2>
      <ul className="flex list-disc flex-col gap-1 pl-5 text-body-sm text-text">
        {setup.reads.map((r) => (
          <li key={r}>{r}</li>
        ))}
      </ul>
      {setup.limits.length ? (
        <>
          <h3 className="text-label text-text-2">Limits</h3>
          <ul className="flex list-disc flex-col gap-1 pl-5 text-body-sm text-text-2">
            {setup.limits.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </>
      ) : null}
      {setup.permissions.length ? (
        <details className="text-body-sm">
          <summary className="cursor-pointer rounded-control text-link focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus">
            Every right it asks for ({setup.permissions.length})
          </summary>
          <ul className="mt-2 flex flex-col gap-0.5 font-mono text-[12px] text-text-2">
            {setup.permissions.map((p) => (
              <li key={p} className="break-all">
                {p}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </Card>
  );
}

export const everyOptions = [
  { value: "1", label: "Every hour" },
  { value: "6", label: "Every 6 hours" },
  { value: "24", label: "Every day" },
  { value: "168", label: "Every week" },
  { value: "0", label: "Only when I ask" },
];

/** Turns the form's texts into the account's settings. */
export function configFrom(fields: PostureSetupField[], values: Record<string, string>, samples: boolean): PostureConfig {
  const c: PostureConfig = {};
  for (const f of fields) {
    const v = (values[f.name] ?? "").trim();
    if (f.name === "account" || !v) continue;
    if (f.name === "use_cli") c.use_cli = v === "true";
    else if (f.name === "regions") c.regions = v.split(/[\s,]+/).filter(Boolean);
    else Object.assign(c, { [f.name]: v });
  }
  if (samples) c.sample_data = true;
  return c;
}

const plain = (e: unknown) => {
  const d = describeError(e);
  return d.detail ?? d.title;
};

function ConnectForm({
  setup,
  values,
  setValues,
  samples,
  setSamples,
}: {
  setup: PostureSetup;
  values: Record<string, string>;
  setValues: React.Dispatch<React.SetStateAction<Record<string, string>>>;
  samples: boolean;
  setSamples: (v: boolean) => void;
}) {
  const connect = useConnectAccount();
  const check = useCheckAccount();
  const navigate = useNavigate();
  const toast = useToast();
  const [secret, setSecret] = React.useState("");
  const [name, setName] = React.useState("");
  const [owner, setOwner] = React.useState("");
  const [code, setCode] = React.useState("");
  const [every, setEvery] = React.useState("24");
  const [tried, setTried] = React.useState(false);
  const set = (k: string, v: string) => setValues((was) => ({ ...was, [k]: v }));
  const missing = (f: PostureSetupField, v: string) => (tried && f.required && !v.trim() ? `Enter this: ${f.label.toLowerCase()}.` : undefined);
  const server = isApiError(connect.error) ? connect.error.fieldErrors() : {};
  const general = connect.isError && Object.keys(server).length === 0 ? plain(connect.error) : null;
  const wide = setup.secret?.label === "Key file";

  const submit = async () => {
    setTried(true);
    if (setup.fields.some((f) => f.required && !(values[f.name] ?? "").trim()) || (setup.secret?.required && !secret.trim())) return;
    const body: PostureAccountInput = {
      provider: setup.provider,
      ref: (values.account ?? "").trim(),
      name: name.trim(),
      owner: owner.trim(),
      code: code.trim(),
      every_hours: Number(every),
      config: configFrom(setup.fields, values, samples),
      secret: secret.trim(),
    };
    try {
      const a = await connect.mutateAsync(body);
      setSecret("");
      toast.show({ tone: "success", title: `Connected ${a.name}`, description: "The first check runs now." });
      navigate(`/accounts/${encodeURIComponent(a.id)}`);
      check.mutate(a.id, { onError: (e) => toast.show({ tone: "error", title: "The first check could not start", description: plain(e) }) });
    } catch {
      // Shown in the form.
    }
  };

  return (
    <Card as="section" padding="md" aria-labelledby="connect-form">
      <form
        noValidate
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <h2 id="connect-form" className="text-body font-semibold text-text">
          Connect it here
        </h2>
        {setup.fields.map((f) =>
          f.name === "use_cli" ? (
            <Checkbox key={f.name} label={f.label} description={f.help} checked={values.use_cli === "true"} onCheckedChange={(v) => set("use_cli", v ? "true" : "")} />
          ) : (
            <Field key={f.name} label={f.label} description={f.help || undefined} optional={!f.required} error={missing(f, values[f.name] ?? "") ?? server[f.name === "account" ? "ref" : f.name]}>
              <Input mono value={values[f.name] ?? ""} placeholder={f.example || undefined} autoComplete="off" spellCheck={false} onChange={(e) => set(f.name, e.target.value)} />
            </Field>
          ),
        )}
        {setup.secret ? (
          <Field
            label={setup.secret.label}
            optional={!setup.secret.required}
            description={`${setup.secret.help} Kestiro keeps it in the key store of this computer and never shows it again.`}
            error={missing(setup.secret, secret) ?? server.secret}
          >
            {wide ? (
              <Textarea mono rows={4} value={secret} placeholder="Paste what is in the key file" autoComplete="off" spellCheck={false} onChange={(e) => setSecret(e.target.value)} />
            ) : (
              <Input mono type="password" value={secret} placeholder={setup.secret.example || undefined} autoComplete="new-password" spellCheck={false} onChange={(e) => setSecret(e.target.value)} />
            )}
          </Field>
        ) : null}
        {["aws", "gcp", "azure", "database"].includes(setup.provider) ? (
          <Checkbox
            label="Look for personal data"
            description="Kestiro looks at samples of files and tables to find personal data and secrets. It keeps no copy, and examples are masked. This needs the extra read rights shown in the setup."
            checked={samples}
            onCheckedChange={setSamples}
          />
        ) : null}
        <Field label="Check by itself">
          <Select value={every} onValueChange={(v) => setEvery(v ?? "24")} options={everyOptions} />
        </Field>
        <details className="text-body-sm">
          <summary className="cursor-pointer rounded-control text-link focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus">Name, owner and code</summary>
          <div className="mt-3 flex flex-col gap-4">
            <Field label="Name" optional description="How you want to see it in lists.">
              <Input value={name} autoComplete="off" onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field label="Owner" optional description="Gets the findings that name no other owner." error={server.owner}>
              <Input value={owner} autoComplete="off" onChange={(e) => setOwner(e.target.value)} />
            </Field>
            <Field label="Folder with the Terraform code" optional description="Kestiro can then propose fixes as a change to this code." error={server.code}>
              <Input mono value={code} autoComplete="off" spellCheck={false} onChange={(e) => setCode(e.target.value)} />
            </Field>
          </div>
        </details>
        {general ? (
          <Banner tone="danger" title="Could not connect">
            {general}
          </Banner>
        ) : null}
        <Button type="submit" variant="primary" loading={connect.isPending} loadingLabel="Connecting…">
          Connect
        </Button>
      </form>
    </Card>
  );
}
