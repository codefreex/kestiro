import * as React from "react";
import { Badge, Banner, Button, Card, ConfirmDialog, Dialog, EmptyState, Field, Input, Textarea, useToast } from "@kestiro/ui";
import { Building2, Newspaper, Plus, Siren } from "lucide-react";
import { describeError, isApiError } from "../../api";
import { QueryState } from "../../components/States";
import { plural } from "../../lib/words";
import { When } from "../protect/parts";
import { useAddBreach, useCloseBreach, useNameSupplier, useReadNews, useSuppliers } from "./api";
import { Level, Section, TextLink, joinShort, providerWords, sentence } from "./parts";
import type { PostureSuppliers, Supplier, SupplierBreach, SupplierGrant } from "./types";

const plain = (e: unknown) => {
  const d = describeError(e);
  return d.detail ?? d.title;
};

/** Other companies whose apps, tokens and links reach into the connected accounts. */
export function CompaniesTab() {
  const q = useSuppliers();
  return (
    <QueryState query={q} loadingLabel="Loading other companies" errorTitle="Could not load other companies" what="other companies">
      {(d) => <View d={d} />}
    </QueryState>
  );
}

function View({ d }: { d: PostureSuppliers }) {
  const [adding, setAdding] = React.useState(false);
  const hit = d.suppliers.filter((s) => s.breaches.length > 0);
  return (
    <div className="flex flex-col gap-8">
      {hit.length ? (
        <Section id="breached" title="Broken into: take their access away" about="These companies reported a break-in and have access to your accounts. Take away every right below, then close the entry.">
          <div className="flex flex-col gap-4">
            {hit.map((s) => (
              <Breached key={s.name} s={s} />
            ))}
          </div>
        </Section>
      ) : null}
      <News d={d} onAdd={() => setAdding(true)} />
      <Section id="companies" title={d.suppliers.length ? `Companies with access (${d.suppliers.length})` : "Companies with access"} about="Every app, token and link that lets another company into your accounts, with what it may do and when it ends.">
        {d.suppliers.length ? (
          <ul aria-label="Companies with access" className="overflow-hidden rounded-panel border border-border-1 bg-card">
            {d.suppliers.map((s) => (
              <Company key={s.name} s={s} />
            ))}
          </ul>
        ) : (
          <EmptyState icon={<Building2 />} title="No other company has access" description="Kestiro found no app, token or link of another company in the connected accounts." />
        )}
      </Section>
      {d.changes.length ? (
        <Section id="company-changes" title="What changed">
          <ul aria-label="Changes" className="flex flex-col divide-y divide-border-1 overflow-hidden rounded-panel border border-border-1 bg-card">
            {d.changes.slice(0, 20).map((c) => (
              <li key={`${c.at} ${c.supplier} ${c.app} ${c.kind}`} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-4 py-2.5 text-body-sm">
                <When iso={c.at} className="w-32 shrink-0 text-text-2" />
                <span className="min-w-0 flex-1 basis-60 break-words text-text">
                  {c.app}
                  {c.supplier && c.supplier !== c.app ? ` (${c.supplier})` : ""}: {changeWords[c.kind] ?? c.kind}
                  <span className="text-text-2">, {c.detail}</span>
                </span>
              </li>
            ))}
          </ul>
        </Section>
      ) : null}
      <AddBreachDialog open={adding} onOpenChange={setAdding} names={d.suppliers.map((s) => s.name)} />
    </div>
  );
}

const changeWords: Record<string, string> = { added: "got access", removed: "access ended", changed: "rights changed" };

function News({ d, onAdd }: { d: PostureSuppliers; onAdd: () => void }) {
  const read = useReadNews();
  const toast = useToast();
  const now = async () => {
    try {
      const r = await read.mutateAsync();
      toast.show({ tone: r.items.length ? "error" : "success", title: r.items.length ? `${plural(r.items.length, "new break-in", "new break-ins")} at your suppliers` : "No new break-in at your suppliers" });
    } catch (e) {
      toast.show({ tone: "error", title: "Could not read the list", description: plain(e) });
    }
  };
  return (
    <Card padding="md" className="flex flex-wrap items-center gap-3">
      <span aria-hidden className="flex size-8 shrink-0 items-center justify-center rounded-menu bg-hover text-text-2 [&_svg]:size-4">
        <Newspaper />
      </span>
      <div className="min-w-0 flex-1 basis-64">
        <h2 className="text-body font-semibold text-text">Break-in news</h2>
        <p className="text-body-sm text-text-2">
          {d.news_on
            ? `Every day Kestiro reads the whole public list and compares it on this computer. It sends no names. Source: ${d.news_source}.`
            : "The public list is switched off. You can still add a break-in that you heard about."}
        </p>
      </div>
      <div className="flex flex-wrap gap-2">
        {d.news_on ? (
          <Button loading={read.isPending} loadingLabel="Reading…" onClick={() => void now()}>
            Read it now
          </Button>
        ) : null}
        <Button icon={<Plus />} onClick={onAdd}>
          Add a break-in
        </Button>
      </div>
    </Card>
  );
}

function Breached({ s }: { s: Supplier }) {
  const [closing, setClosing] = React.useState<SupplierBreach | null>(null);
  const close = useCloseBreach();
  const toast = useToast();
  return (
    <Card padding="md" className="flex flex-col gap-4 border-critical">
      {s.breaches.map((b) => (
        <div key={b.id} className="flex flex-wrap items-start gap-3">
          <span aria-hidden className="mt-0.5 text-critical [&_svg]:size-5">
            <Siren />
          </span>
          <div className="min-w-0 flex-1 basis-64">
            <h3 className="text-body font-semibold text-text">{b.title}</h3>
            <p className="break-words text-body-sm text-text-2">
              {b.happened ? <>Happened <When iso={b.happened} />. </> : null}
              {b.detail ? `${b.detail} ` : null}
              {b.url ? (
                <a href={b.url} target="_blank" rel="noreferrer" className="rounded-control text-link underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus">
                  Read more
                </a>
              ) : null}
            </p>
          </div>
          <Button size="sm" onClick={() => setClosing(b)}>
            Close
          </Button>
        </div>
      ))}
      <div className="flex flex-col gap-2">
        <h4 className="text-body-sm font-semibold text-text">Take away {plural(s.grants.length, "right")} of {s.name}</h4>
        <Grants grants={s.grants} label={`Rights of ${s.name} to take away`} />
      </div>
      <ConfirmDialog
        open={!!closing}
        onOpenChange={(o) => !o && setClosing(null)}
        tone="primary"
        title={closing ? `Close "${closing.title}"?` : ""}
        description="Close it when every right is taken away or replaced. The next check closes the findings about it."
        confirmLabel="Close the entry"
        confirmingLabel="Closing…"
        onConfirm={async () => {
          if (!closing) return;
          try {
            await close.mutateAsync(closing.id);
            toast.show({ tone: "success", title: "Closed the entry" });
          } catch (e) {
            toast.show({ tone: "error", title: "Could not close it", description: plain(e) });
          }
        }}
      />
    </Card>
  );
}

function Grants({ grants, label }: { grants: SupplierGrant[]; label: string }) {
  return (
    <ul aria-label={label} className="flex flex-col divide-y divide-border-1 rounded-menu border border-border-1">
      {grants.map((g) => (
        <li key={`${g.account_id} ${g.key}`} className="flex flex-col gap-1.5 px-3 py-2.5 text-body-sm">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="font-medium text-text">{g.app}</span>
            <Level level={g.level} />
            {g.broad ? <Badge tone="high">Broad</Badge> : null}
            {g.verified === false ? <Badge tone="outline">Publisher not verified</Badge> : null}
            {g.expires ? (
              <span className="text-text-2">
                ends <When iso={g.expires} />
              </span>
            ) : g.can_expire ? (
              <Badge tone="medium">Never ends</Badge>
            ) : null}
          </div>
          <p className="break-words text-text-2">
            {sentence(g.kind)} in <TextLink to={`/accounts/${encodeURIComponent(g.account_id)}`}>{`${providerWords[g.provider].label} ${g.account_name}`}</TextLink>
            {g.scopes?.length ? <>. May use {joinShort(g.scopes, 6)}</> : null}
            {g.who?.length ? `. Allowed by ${joinShort(g.who)}` : null}
            {g.last_used ? (
              <>
                . Last used <When iso={g.last_used} />
              </>
            ) : null}
            .
          </p>
          {g.broad.includes(" ") ? <p className="break-words text-text">{sentence(g.broad)}</p> : null}
          <p className="break-words text-text">
            <span className="font-medium">To take it away:</span> {g.revoke}
          </p>
        </li>
      ))}
    </ul>
  );
}

function Company({ s }: { s: Supplier }) {
  const [naming, setNaming] = React.useState(false);
  return (
    <li className="border-b border-border-1 last:border-b-0">
      <details>
        <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 hover:bg-hover focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus [&::-webkit-details-marker]:hidden">
          <span className="min-w-0 flex-1 basis-48 break-words text-body-sm font-medium text-text">{s.name}</span>
          {s.breaches.length ? (
            <Badge tone="critical" icon={<Siren />}>
              Broken into
            </Badge>
          ) : null}
          <Level level={s.level} />
          <span className="text-body-sm text-text-2">
            {plural(s.grants.length, "right")} in {plural(s.accounts, "account")}
          </span>
          {s.next_end ? (
            <span className="text-body-sm text-text-2">
              next ends <When iso={s.next_end} />
            </span>
          ) : null}
        </summary>
        <div className="flex flex-col gap-3 px-4 pb-4 pt-1">
          <Grants grants={s.grants} label={`Rights of ${s.name}`} />
          <div>
            <Button size="sm" variant="ghost" onClick={() => setNaming(true)}>
              This is another company…
            </Button>
          </div>
        </div>
      </details>
      <NameDialog was={s.name} open={naming} onOpenChange={setNaming} />
    </li>
  );
}

function NameDialog({ was, open, onOpenChange }: { was: string; open: boolean; onOpenChange: (o: boolean) => void }) {
  const name = useNameSupplier();
  const toast = useToast();
  const [v, setV] = React.useState(was);
  React.useEffect(() => {
    if (open) {
      setV(was);
      name.reset();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
  const save = async () => {
    try {
      await name.mutateAsync({ was, name: v.trim() });
      onOpenChange(false);
      toast.show({ tone: "success", title: `Kestiro now shows ${was} as ${v.trim()}` });
    } catch {
      // Shown in the dialog.
    }
  };
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      size="sm"
      title={`Who is ${was}?`}
      description="Give the company behind these rights its real name. Rights with the same name are shown together, and break-in news is matched to it."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" loading={name.isPending} disabled={!v.trim() || v.trim() === was} onClick={() => void save()}>
            Save the name
          </Button>
        </>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (v.trim() && v.trim() !== was) void save();
        }}
      >
        <Field label="Company" error={name.isError ? plain(name.error) : undefined}>
          <Input value={v} autoComplete="off" onChange={(e) => setV(e.target.value)} />
        </Field>
      </form>
    </Dialog>
  );
}

function AddBreachDialog({ open, onOpenChange, names }: { open: boolean; onOpenChange: (o: boolean) => void; names: string[] }) {
  const add = useAddBreach();
  const toast = useToast();
  const empty = { supplier: "", domain: "", happened: "", url: "", detail: "" };
  const [v, setV] = React.useState(empty);
  const [tried, setTried] = React.useState(false);
  const id = React.useId();
  React.useEffect(() => {
    if (open) {
      setV(empty);
      setTried(false);
      add.reset();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
  const set = (p: Partial<typeof empty>) => setV((was) => ({ ...was, ...p }));
  const errors = isApiError(add.error) ? add.error.fieldErrors() : {};
  const save = async () => {
    setTried(true);
    if (!v.supplier.trim()) return;
    try {
      const b = await add.mutateAsync({ supplier: v.supplier.trim(), domain: v.domain.trim() || undefined, happened: v.happened || undefined, url: v.url.trim() || undefined, detail: v.detail.trim() || undefined });
      onOpenChange(false);
      toast.show({ title: `Added: ${b.title}`, description: "If this company has access, every right to take away is listed here and in the findings." });
    } catch {
      // Shown in the dialog.
    }
  };
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Add a break-in"
      description="Tell Kestiro which company was broken into. It lists every right that this company has in your accounts."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" loading={add.isPending} loadingLabel="Adding…" onClick={() => void save()}>
            Add it
          </Button>
        </>
      }
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <Field label="Company" error={tried && !v.supplier.trim() ? "Enter the name of the company." : errors.supplier}>
          <Input value={v.supplier} list={`${id}-names`} autoComplete="off" onChange={(e) => set({ supplier: e.target.value })} />
        </Field>
        <datalist id={`${id}-names`}>
          {names.map((n) => (
            <option key={n} value={n} />
          ))}
        </datalist>
        <Field label="Its website" optional description="Helps to match apps that use another name." error={errors.domain}>
          <Input value={v.domain} placeholder="vendor.example" spellCheck={false} onChange={(e) => set({ domain: e.target.value })} />
        </Field>
        <Field label="When it happened" optional error={errors.happened}>
          <Input type="date" value={v.happened} onChange={(e) => set({ happened: e.target.value })} />
        </Field>
        <Field label="Link to the notice" optional error={errors.url}>
          <Input value={v.url} placeholder="https://" spellCheck={false} onChange={(e) => set({ url: e.target.value })} />
        </Field>
        <Field label="Note" optional>
          <Textarea rows={2} value={v.detail} onChange={(e) => set({ detail: e.target.value })} />
        </Field>
        {add.isError && Object.keys(errors).length === 0 ? (
          <Banner tone="danger" title="Could not add it">
            {plain(add.error)}
          </Banner>
        ) : null}
        <button type="submit" hidden aria-hidden tabIndex={-1} />
      </form>
    </Dialog>
  );
}
