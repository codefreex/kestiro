import * as React from "react";
import { useNavigate, useParams } from "react-router";
import { Badge, Banner, Button, Checkbox, ConfirmDialog, DataTable, Dialog, EmptyState, Field, GlyphAllClear, Input, PageHeader, Select, Textarea, useToast, type DataTableColumn } from "@kestiro/ui";
import { Radar, RefreshCw, SearchX, Settings, Unplug } from "lucide-react";
import { describeError, isApiError } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { plural } from "../../lib/words";
import { Facts, Section as FactsCard, useCrumbs } from "../findings/parts";
import { When } from "../protect/parts";
import { useAccount, useChangeAccount, useCheckAccount, useDisconnectAccount, useTryFromOutside } from "./api";
import { everyOptions } from "./ConnectPage";
import { AccountStatus, IssueList, Section, TextLink, providerWords } from "./parts";
import type { OutsideTest, PostureAccount, PostureAccountDetail, PostureCheck, PostureIssue } from "./types";

const plain = (e: unknown) => {
  const d = describeError(e);
  return d.detail ?? d.title;
};

/** /accounts/:id: what the last check of one account saw, and its settings. */
export function AccountPage() {
  const { id = "" } = useParams();
  const q = useAccount(id);
  const crumbs = useCrumbs([{ label: "Accounts", to: "/accounts" }, { label: q.data?.account.name ?? "Account" }]);
  usePageTitle(q.data?.account.name ?? "Account");
  if (q.isError && isApiError(q.error) && q.error.kind === "not_found") {
    return (
      <>
        <PageHeader title="Account not found" breadcrumbs={crumbs} />
        <EmptyState icon={<SearchX />} title="There is no account with this id" description="It may have been disconnected." action={<TextLink to="/accounts">Go to Accounts</TextLink>} command="kestiro accounts list" />
      </>
    );
  }
  return (
    <QueryState query={q} loadingLabel="Loading the account" errorTitle="Could not load this account" what="this account">
      {(d) => <View d={d} crumbs={crumbs} />}
    </QueryState>
  );
}

function View({ d, crumbs }: { d: PostureAccountDetail; crumbs: ReturnType<typeof useCrumbs> }) {
  const a = d.account;
  const navigate = useNavigate();
  const toast = useToast();
  const check = useCheckAccount();
  const disconnect = useDisconnectAccount();
  const [settings, setSettings] = React.useState(false);
  const [leaving, setLeaving] = React.useState(false);
  const [trying, setTrying] = React.useState<PostureIssue | null>(null);
  const canTry = React.useMemo(() => new Set(d.can_try), [d.can_try]);

  const run = async () => {
    try {
      await check.mutateAsync(a.id);
    } catch (e) {
      toast.show({ tone: "error", title: "The check could not start", description: plain(e) });
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        breadcrumbs={crumbs}
        title={a.name}
        meta={<AccountStatus account={a} />}
        description={`${providerWords[a.provider].label} ${a.ref}`}
        actions={
          <>
            <Button variant="primary" icon={<RefreshCw />} loading={check.isPending || a.checking} loadingLabel="Checking…" onClick={() => void run()}>
              Check now
            </Button>
            <Button icon={<Settings />} onClick={() => setSettings(true)}>
              Settings
            </Button>
            <Button variant="danger" icon={<Unplug />} onClick={() => setLeaving(true)}>
              Disconnect
            </Button>
          </>
        }
      />
      {a.last_error && !a.checking ? (
        <Banner tone={a.status === "failed" ? "danger" : "warn"} title={a.status === "failed" ? "The last check failed" : "The last check was not complete"}>
          {a.last_error}
        </Banner>
      ) : null}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="flex min-w-0 flex-col gap-6">
          <Issues d={d} canTry={canTry} onTry={setTrying} />
          {d.not_read.length ? (
            <Section id="not-read" title="What Kestiro could not read" about="Findings in these areas stay open until they can be read again.">
              <ul className="flex flex-col divide-y divide-border-1 overflow-hidden rounded-panel border border-border-1 bg-card">
                {d.not_read.map((g) => (
                  <li key={`${g.what} ${g.why}`} className="px-4 py-3 text-body-sm">
                    <span className="block font-medium text-text">{g.what}</span>
                    <span className="block break-words text-text-2">{g.why}</span>
                  </li>
                ))}
              </ul>
            </Section>
          ) : null}
          <History checks={d.checks} />
        </div>
        <div className="flex min-w-0 flex-col gap-4">
          <FactsCard title="Last check" id="account-facts">
            <Facts
              items={[
                ["Checked", d.taken_at ? <When key="t" iso={d.taken_at} /> : "Never"],
                ["Systems seen", d.taken_at ? d.resources : null],
                ["People and programs", d.taken_at ? <TextLink key="p" to="/accounts?tab=people">{d.identities}</TextLink> : null],
                ["Rights of others", d.taken_at ? <TextLink key="s" to="/accounts?tab=companies">{d.supplier_rights}</TextLink> : null],
                ["Read requests", d.taken_at ? d.reads : null],
                ["Checked by itself", everyOptions.find((o) => o.value === String(a.every_hours))?.label ?? `Every ${plural(a.every_hours, "hour")}`],
                a.owner ? ["Owner", a.owner] : null,
                a.code ? ["Code", <span key="c" className="break-all font-mono text-[12px]">{a.code}</span>] : null,
              ]}
            />
          </FactsCard>
          {a.target ? <Ownership a={a} /> : null}
        </div>
      </div>

      <SettingsDialog a={a} open={settings} onOpenChange={setSettings} />
      <TryDialog issue={trying} account={a} onClose={() => setTrying(null)} />
      <ConfirmDialog
        open={leaving}
        onOpenChange={setLeaving}
        title={`Disconnect ${a.name}?`}
        description="Kestiro forgets the sign-in, stops checking the account and removes what it read. Findings stay in the list."
        undoNote="To check it again, connect it again. The role or token you made for Kestiro stays in the account until you delete it there."
        confirmLabel="Disconnect the account"
        confirmingLabel="Disconnecting…"
        onConfirm={async () => {
          try {
            await disconnect.mutateAsync(a.id);
            toast.show({ title: `Disconnected ${a.name}` });
            navigate("/accounts");
          } catch (e) {
            toast.show({ tone: "error", title: "Could not disconnect", description: plain(e) });
          }
        }}
      />
    </div>
  );
}

function Issues({ d, canTry, onTry }: { d: PostureAccountDetail; canTry: Set<string>; onTry: (i: PostureIssue) => void }) {
  if (!d.taken_at) {
    return <EmptyState icon={<Radar />} title={d.account.checking ? "The first check runs" : "Not checked yet"} description={d.account.checking ? "This page shows the result by itself." : "Start a check to see what is open in this account."} />;
  }
  return (
    <Section id="account-issues" title={d.issues.length ? `Findings (${d.issues.length})` : "Findings"} about="Open one to see what Kestiro saw and how to repair it. A finding closes by itself when a later check no longer sees the problem.">
      {d.issues.length ? (
        <IssueList
          label="Findings of the last check"
          issues={d.issues}
          actions={(i) =>
            i.finding_uid && canTry.has(i.finding_uid) ? (
              <Button size="sm" onClick={() => onTry(i)}>
                Try from outside…
              </Button>
            ) : null
          }
        />
      ) : (
        <EmptyState
          glyph={d.not_read.length ? undefined : <GlyphAllClear />}
          icon={d.not_read.length ? <Radar /> : undefined}
          title={d.not_read.length ? "Nothing found in what could be read" : "Nothing found"}
          description={d.not_read.length ? "Some parts of this account could not be read. See below." : "The last check found no weakness in this account."}
        />
      )}
    </Section>
  );
}

function Ownership({ a }: { a: PostureAccount }) {
  return (
    <FactsCard title="Ownership" id="account-ownership">
      <div className="flex flex-col gap-2 text-body-sm">
        <div>{a.owned ? <Badge tone="success">Proven</Badge> : <Badge tone="outline">Not proven</Badge>}</div>
        <p className="text-text">
          {a.owned
            ? "Kestiro may try findings of this account from outside. It checks the proof again before every test."
            : "Read access is enough to check settings. Before Kestiro tries anything from outside, prove that the account is yours."}
        </p>
        <TextLink to="/assets">{a.owned ? "See it under Assets" : "Prove it under Assets"}</TextLink>
        {a.owned ? null : (
          <p className="text-text-2">
            Add the cloud account <span className="break-all font-mono text-[12px]">{a.target}</span> there. The steps show the mark to set.
          </p>
        )}
      </div>
    </FactsCard>
  );
}

function History({ checks }: { checks: PostureCheck[] }) {
  if (checks.length === 0) return null;
  const columns: DataTableColumn<PostureCheck>[] = [
    { id: "at", header: "Started", cell: (c) => <When iso={c.started_at} /> },
    { id: "status", header: "Result", width: 160, cell: (c) => <AccountStatus account={{ status: c.status, checking: false }} /> },
    { id: "found", header: "Found", width: 90, align: "right", cell: (c) => <span className="tabular-nums">{c.found}</span> },
    { id: "created", header: "New", width: 90, align: "right", hideBelow: "sm", cell: (c) => <span className="tabular-nums">{c.created}</span> },
    { id: "fixed", header: "Closed", width: 90, align: "right", hideBelow: "sm", cell: (c) => <span className="tabular-nums">{c.fixed}</span> },
  ];
  return (
    <Section id="account-history" title="Earlier checks">
      <DataTable aria-label="Earlier checks" rows={checks} columns={columns} getRowId={(c) => c.id} density="compact" />
    </Section>
  );
}

const list = (s: string) =>
  s
    .split(/[\n,]+/)
    .map((x) => x.trim())
    .filter(Boolean);

function SettingsDialog({ a, open, onOpenChange }: { a: PostureAccount; open: boolean; onOpenChange: (o: boolean) => void }) {
  const change = useChangeAccount();
  const toast = useToast();
  const [v, setV] = React.useState(() => fromAccount(a));
  React.useEffect(() => {
    if (open) {
      setV(fromAccount(a));
      change.reset();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
  const set = (p: Partial<typeof v>) => setV((was) => ({ ...was, ...p }));
  const errors = isApiError(change.error) ? change.error.fieldErrors() : {};
  const save = async () => {
    try {
      await change.mutateAsync({
        id: a.id,
        provider: a.provider,
        ref: a.ref,
        name: v.name.trim(),
        owner: v.owner.trim(),
        code: v.code.trim(),
        every_hours: Number(v.every),
        config: { ...a.config, critical: list(v.critical), agents: list(v.agents), change_window: v.window.trim(), sample_data: v.samples },
        secret: v.secret.trim(),
      });
      onOpenChange(false);
      toast.show({ tone: "success", title: `Saved the settings of ${v.name.trim() || a.name}` });
    } catch {
      // Shown in the dialog.
    }
  };
  const hours = everyOptions.some((o) => o.value === v.every) ? everyOptions : [...everyOptions, { value: v.every, label: `Every ${plural(Number(v.every), "hour")}` }];
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={`Settings of ${a.name}`}
      description="Kestiro signs in once to test them before it saves."
      size="lg"
      disablePointerDismissal
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" loading={change.isPending} loadingLabel="Saving…" onClick={() => void save()}>
            Save
          </Button>
        </>
      }
    >
      <form
        className="grid grid-cols-1 gap-4 sm:grid-cols-2"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <Field label="Name">
          <Input value={v.name} onChange={(e) => set({ name: e.target.value })} />
        </Field>
        <Field label="Check by itself">
          <Select value={v.every} onValueChange={(x) => set({ every: x ?? "24" })} options={hours} />
        </Field>
        <Field label="Owner" optional description="Gets the findings that name no other owner.">
          <Input value={v.owner} onChange={(e) => set({ owner: e.target.value })} />
        </Field>
        <Field label="Folder with the Terraform code" optional error={errors.code} description="Lets Kestiro propose a fix in the code.">
          <Input mono value={v.code} spellCheck={false} onChange={(e) => set({ code: e.target.value })} />
        </Field>
        <Field label="Systems that matter most" optional description="Names, with commas between them. Attack paths end at these.">
          <Textarea rows={2} value={v.critical} spellCheck={false} onChange={(e) => set({ critical: e.target.value })} />
        </Field>
        <Field label="Identities that AI agents use" optional description="Names, with commas between them.">
          <Textarea rows={2} value={v.agents} spellCheck={false} onChange={(e) => set({ agents: e.target.value })} />
        </Field>
        <Field label="When new administrators are expected" optional error={errors.change_window ?? errors["config.change_window"]} description="A new administrator at another time becomes a finding.">
          <Input value={v.window} placeholder="Mon-Fri 09:00-17:00 Europe/Berlin" onChange={(e) => set({ window: e.target.value })} />
        </Field>
        <Field label="New sign-in secret" optional description="Leave it empty to keep the one that is stored.">
          <Input mono type="password" autoComplete="new-password" value={v.secret} onChange={(e) => set({ secret: e.target.value })} />
        </Field>
        {["aws", "gcp", "azure", "database"].includes(a.provider) ? (
          <div className="sm:col-span-2">
            <Checkbox label="Look for personal data" description="Looks at samples of files and tables, keeps no copy and masks examples." checked={v.samples} onCheckedChange={(x) => set({ samples: x })} />
          </div>
        ) : null}
        {change.isError ? (
          <div className="sm:col-span-2">
            <Banner tone="danger" title="Could not save">
              {plain(change.error)}
            </Banner>
          </div>
        ) : null}
        <button type="submit" hidden aria-hidden tabIndex={-1} />
      </form>
    </Dialog>
  );
}

function fromAccount(a: PostureAccount) {
  return {
    name: a.name,
    owner: a.owner,
    code: a.code,
    every: String(a.every_hours),
    critical: (a.config.critical ?? []).join(", "),
    agents: (a.config.agents ?? []).join(", "),
    window: a.config.change_window ?? "",
    samples: !!a.config.sample_data,
    secret: "",
  };
}

/** Tries one finding from outside, once, without signing in and without changing anything. */
export function TryDialog({ issue, account, onClose }: { issue: Pick<PostureIssue, "finding" | "finding_uid" | "title" | "name"> | null; account: Pick<PostureAccount, "target" | "owned">; onClose: () => void }) {
  const run = useTryFromOutside();
  const [mine, setMine] = React.useState(false);
  const [result, setResult] = React.useState<OutsideTest | null>(null);
  const open = !!issue;
  React.useEffect(() => {
    if (open) {
      setMine(false);
      setResult(null);
      run.reset();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
  const start = async () => {
    if (!issue?.finding_uid) return;
    try {
      setResult(await run.mutateAsync({ finding: issue.finding_uid, production: mine }));
    } catch {
      // Shown in the dialog.
    }
  };
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => !o && onClose()}
      title={`Try ${issue?.finding ?? "the finding"} from outside`}
      description="Kestiro asks for the address once, like a stranger would: without signing in and without changing anything. If it works, the answer is signed and the finding is confirmed."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
          {result ? null : (
            <Button variant="primary" loading={run.isPending} loadingLabel="Trying…" disabled={!account.owned} onClick={() => void start()}>
              Try it
            </Button>
          )}
        </>
      }
    >
      <div className="flex flex-col gap-4 text-body-sm">
        <p className="text-text">
          {issue?.title}: <span className="break-all text-text-2">{issue?.name}</span>
        </p>
        {!account.owned ? (
          <Banner tone="warn" title="Prove first that the account is yours">
            Kestiro tests only what you registered and proved. Add <span className="break-all font-mono text-[12px]">{account.target}</span> under <TextLink to="/assets">Assets</TextLink>.
          </Banner>
        ) : result ? null : (
          <Checkbox label="This is a production system and I own it" description="Needed when the account is registered as production." checked={mine} onCheckedChange={setMine} />
        )}
        {run.isError ? (
          <Banner tone="danger" title="It was not tried">
            {plain(run.error)}
          </Banner>
        ) : null}
        {result ? (
          <div className="flex flex-col gap-2" aria-live="polite">
            <Banner tone={result.confirmed ? "danger" : "info"} title={result.confirmed ? "Confirmed" : "Not reproduced"}>
              {result.message}
            </Banner>
            <ul aria-label="What was tried" className="flex flex-col gap-1">
              {result.tried.map((t) => (
                <li key={t.address} className="break-all text-text-2">
                  <span className="font-mono text-[12px] text-text">{t.address}</span>: {t.result}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </div>
    </Dialog>
  );
}
