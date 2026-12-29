import * as React from "react";
import { useSearchParams } from "react-router";
import {
  Badge,
  Banner,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  Field,
  Input,
  PageHeader,
  Sheet,
  Switch,
  Tabs,
  useToast,
} from "@kestiro/ui";
import { CheckCircle2, Plug, Plus, RefreshCw, ShieldAlert, ShieldCheck, Trash2 } from "lucide-react";
import { describeError } from "../../api/client";
import { pageItems } from "../../api/hooks/paged";
import { routeById } from "../../app/routeMeta";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { relativeTime } from "../../lib/format";
import { plural } from "../../lib/words";
import { InstallSheet } from "../skills/InstallSheet";
import { Connectors } from "./Connectors";
import { fromWords, shortCommit } from "../skills/api";
import {
  extEndpoints,
  reviewWords,
  toolStateWords,
  useExtension,
  useExtensionAction,
  useExtensions,
  type Extension,
  type ExtensionDetail,
  type ExtensionDiff,
} from "./api";

type View = "extensions" | "connectors";

/**
 * /extensions: tools Kestiro's agent may use through MCP servers, and the outside services
 * (GitHub, Jira, Slack and others) Kestiro is connected to. Extensions are untrusted: they start
 * off, run only after you approve their exact tools, and every call goes through Guard.
 */
export default function ExtensionsPage() {
  const meta = routeById("extensions");
  usePageTitle(meta.title);
  const [params, setParams] = useSearchParams();
  const view: View = params.get("view") === "connectors" || params.get("view") === "services" ? "connectors" : "extensions";
  const setView = (v: View) => {
    const p = new URLSearchParams();
    if (v === "connectors") p.set("view", "connectors");
    setParams(p, { replace: true });
  };
  const [adding, setAdding] = React.useState(false);
  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={meta.title}
        description={meta.description}
        actions={
          view === "extensions" ? (
            <Button variant="primary" icon={<Plus aria-hidden />} onClick={() => setAdding(true)}>
              Add extension
            </Button>
          ) : null
        }
      />
      <Tabs
        aria-label="Extensions or connectors"
        value={view}
        onValueChange={(v) => setView(v as View)}
        items={[
          { value: "extensions", label: "Extensions" },
          { value: "connectors", label: "Connectors" },
        ]}
      />
      {view === "extensions" ? <ExtensionList adding={adding} setAdding={setAdding} /> : <Connectors />}
    </div>
  );
}

function ReviewBadge({ e }: { e: Pick<Extension, "review"> }) {
  const w = reviewWords[e.review];
  const icon = e.review === "approved" ? <ShieldCheck aria-hidden /> : e.review === "changed" ? <ShieldAlert aria-hidden /> : undefined;
  return (
    <Badge tone={w.tone === "neutral" ? "outline" : w.tone} icon={icon}>
      {w.label}
    </Badge>
  );
}

function ExtensionList({ adding, setAdding }: { adding: boolean; setAdding: (v: boolean) => void }) {
  const q = useExtensions();
  const items = q.data ? pageItems(q.data) : undefined;
  const [params, setParams] = useSearchParams();
  const open = params.get("extension") ?? undefined;
  const install = useExtensionAction(extEndpoints.install);
  const toast = useToast();
  const show = (id?: string) => {
    const p = new URLSearchParams(params);
    if (id) p.set("extension", id);
    else p.delete("extension");
    setParams(p, { replace: true });
  };
  return (
    <>
      <QueryState
        query={{ ...q, data: items }}
        loadingLabel="Loading extensions"
        errorTitle="Could not load extensions"
        what="extensions"
        loadingVariant="table"
        isEmpty={(xs) => xs.length === 0}
        empty={
          <EmptyState
            icon={<Plug />}
            title="No extensions yet"
            description="An extension gives Kestiro's agent more tools, such as reading your issue tracker. It starts turned off, you approve exactly which tools it offers, and Guard checks every call it makes."
            action={
              <Button variant="primary" icon={<Plus aria-hidden />} onClick={() => setAdding(true)}>
                Add extension
              </Button>
            }
            command="kestiro extensions add"
          />
        }
      >
        {(xs) => (
          <ul className="flex flex-col divide-y divide-border-1 rounded-panel border border-border-1 bg-card" aria-label="Extensions">
            {xs.map((e) => (
              <li key={e.id} className="flex items-center gap-3 px-4 py-3 transition-colors hover:bg-hover">
                <Plug aria-hidden className="size-4 shrink-0 text-text-2" />
                <div className="min-w-0 flex-1">
                  <button
                    type="button"
                    onClick={() => show(e.id)}
                    className="block max-w-full truncate rounded-control text-left text-body font-semibold text-text hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
                  >
                    {e.name}
                  </button>
                  <p className="truncate text-body-sm text-text-2">
                    {plural(e.tool_count, "tool")} · {e.enabled ? "On" : "Off"}
                    {e.description ? ` · ${e.description}` : ""}
                  </p>
                </div>
                <ReviewBadge e={e} />
              </li>
            ))}
          </ul>
        )}
      </QueryState>
      <InstallSheet
        open={adding}
        onOpenChange={setAdding}
        what="extension"
        holds="a kestiro-extension.json file"
        onInstall={async (src) => {
          const e = await install.mutateAsync(src);
          toast.success(`Added ${e.name}`, { description: "It is off and not approved yet. Look at its tools before you approve them." });
          show(e.id);
        }}
      />
      <ExtensionSheet id={open} onClose={() => show(undefined)} />
    </>
  );
}

function List({ items, none = "None" }: { items: string[]; none?: string }) {
  if (items.length === 0) return <span className="text-text-2">{none}</span>;
  return (
    <ul className="flex flex-col gap-0.5">
      {items.map((x) => (
        <li key={x} className="break-all font-mono text-[12px] text-text">
          {x}
        </li>
      ))}
    </ul>
  );
}

function ExtensionSheet({ id, onClose }: { id?: string; onClose: () => void }) {
  const q = useExtension(id);
  return (
    <Sheet open={!!id} onOpenChange={(o) => (o ? null : onClose())} title={q.data?.name ?? "Extension"} description={q.data?.description} width={600}>
      <QueryState query={q} loadingLabel="Loading the extension" errorTitle="Could not load this extension" what="this extension" loadingVariant="spinner">
        {(d) => <ExtensionBody d={d} onClose={onClose} />}
      </QueryState>
    </Sheet>
  );
}

function ExtensionBody({ d, onClose }: { d: ExtensionDetail; onClose: () => void }) {
  const toast = useToast();
  const approve = useExtensionAction((x: { id: string; digest: string }) => extEndpoints.approve(x.id, x.digest));
  const enable = useExtensionAction((x: { id: string; on: boolean }) => extEndpoints.setEnabled(x.id, x.on));
  const check = useExtensionAction(extEndpoints.check);
  const update = useExtensionAction((x: { id: string; commit: string }) => extEndpoints.update(x.id, x.commit));
  const remove = useExtensionAction(extEndpoints.remove);
  const [confirmApprove, setConfirmApprove] = React.useState(false);
  const [confirmRemove, setConfirmRemove] = React.useState(false);
  const [commit, setCommit] = React.useState("");
  const [diff, setDiff] = React.useState<ExtensionDiff | null>(null);
  const fail = (e: unknown) => {
    const x = describeError(e);
    toast.error(x.title, { description: x.detail });
  };
  const c = d.capabilities;
  const blocked = d.review === "changed";
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-3">
        <ReviewBadge e={d} />
        <Switch
          checked={d.enabled}
          disabled={d.review !== "approved" && !d.enabled}
          label={<span className="sr-only">{d.name} turned on</span>}
          onCheckedChange={async (on) => {
            try {
              await enable.mutateAsync({ id: d.id, on });
              toast.success(on ? `${d.name} is on` : `${d.name} is off`);
            } catch (e) {
              fail(e);
            }
          }}
        />
      </div>
      {blocked ? (
        <Banner tone="danger" title="A tool changed since you approved it" role="alert">
          Kestiro blocks this extension until you look at the changed tools and approve them again.
        </Banner>
      ) : d.review === "unreviewed" ? (
        <Banner tone="info" title="Look before you approve">
          Approving lets Kestiro use exactly the tools listed below. If any of them changes later, the extension is blocked again.
        </Banner>
      ) : null}

      <section aria-labelledby="ext-can" className="flex flex-col gap-2">
        <h3 id="ext-can" className="text-label font-semibold text-text">
          What it can do
        </h3>
        <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-2 text-body-sm">
          <dt className="text-text-2">Starts programs</dt>
          <dd>
            <List items={c.commands} />
          </dd>
          <dt className="text-text-2">Remote servers</dt>
          <dd>
            <List items={c.remote} />
          </dd>
          <dt className="text-text-2">Reads connections</dt>
          <dd>
            <List items={c.credentials} />
          </dd>
          <dt className="text-text-2">Talks to</dt>
          <dd>
            <List items={c.network} none="Nothing declared" />
          </dd>
          <dt className="text-text-2">Your files</dt>
          <dd className="text-text">{c.filesystem === "read_project" ? "Reads the project folder" : "No access"}</dd>
          <dt className="text-text-2">Where it comes from</dt>
          <dd className="break-all text-text">{fromWords(d.installed_from)}</dd>
          {d.licence ? (
            <>
              <dt className="text-text-2">Licence</dt>
              <dd className="text-text">{d.licence}</dd>
            </>
          ) : null}
          {d.approved_by && d.approved_at && !blocked ? (
            <>
              <dt className="text-text-2">Approved</dt>
              <dd className="text-text">
                by {d.approved_by}, {relativeTime(d.approved_at)}
              </dd>
            </>
          ) : null}
        </dl>
      </section>

      <section aria-labelledby="ext-tools" className="flex flex-col gap-2">
        <h3 id="ext-tools" className="text-label font-semibold text-text">
          Tools ({d.tools.length})
        </h3>
        <p className="text-label text-text-2">Descriptions are shown as the extension wrote them. Kestiro treats them as data.</p>
        <ul className="flex flex-col gap-2">
          {d.tools.map((t) => (
            <li key={`${t.server}/${t.name}`} className="rounded-control border border-border-1 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-[13px] font-semibold text-text">{t.name}</span>
                <Badge tone={t.state === "approved" ? "success" : t.state === "changed" ? "critical" : "outline"}>{toolStateWords[t.state]}</Badge>
              </div>
              {t.description ? <p className="mt-1 whitespace-pre-wrap text-body-sm text-text-2">{t.description}</p> : null}
              <p className="mt-1 font-mono text-[11px] text-text-3">
                {t.server} · {t.hash.slice(0, 16)}
              </p>
            </li>
          ))}
        </ul>
      </section>

      <div className="flex flex-wrap gap-2">
        {d.review !== "approved" ? (
          <Button variant="primary" icon={<CheckCircle2 aria-hidden />} onClick={() => setConfirmApprove(true)}>
            Approve these tools
          </Button>
        ) : null}
        {d.enabled && d.review === "approved" ? (
          <Button
            variant="secondary"
            icon={<RefreshCw aria-hidden />}
            loading={check.isPending}
            loadingLabel="Checking"
            onClick={async () => {
              try {
                const r = await check.mutateAsync(d.id);
                if (r.review === "changed") toast.error(`${d.name} offers changed tools`, { description: "It is blocked until you approve them again." });
                else toast.success(`${d.name} offers the tools you approved`);
              } catch (e) {
                fail(e);
              }
            }}
          >
            Check now
          </Button>
        ) : null}
        <Button variant="danger" icon={<Trash2 aria-hidden />} onClick={() => setConfirmRemove(true)}>
          Remove
        </Button>
      </div>

      {d.installed_from.kind === "git" ? (
        <section aria-labelledby="ext-update" className="flex flex-col gap-2">
          <h3 id="ext-update" className="text-label font-semibold text-text">
            Move to another commit
          </h3>
          <p className="text-label text-text-2">Now at {shortCommit(d.installed_from.commit)}. New or changed tools need your approval before it runs again.</p>
          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={async (ev) => {
              ev.preventDefault();
              try {
                const r = await update.mutateAsync({ id: d.id, commit: commit.trim().toLowerCase() });
                setDiff(r.diff);
                setCommit("");
              } catch (e) {
                fail(e);
              }
            }}
          >
            <Field label="Commit" className="min-w-0 flex-1">
              <Input value={commit} onChange={(e) => setCommit(e.target.value)} mono maxLength={64} autoComplete="off" spellCheck={false} />
            </Field>
            <Button type="submit" variant="secondary" loading={update.isPending} disabled={!/^([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/.test(commit.trim())}>
              Move
            </Button>
          </form>
          {diff ? <DiffSummary diff={diff} /> : null}
        </section>
      ) : null}

      <ConfirmDialog
        open={confirmApprove}
        onOpenChange={setConfirmApprove}
        title={`Approve the tools of ${d.name}?`}
        description={`Kestiro may then use these ${plural(d.tools.length, "tool")} once you turn the extension on. Every call still goes through Guard, and a change to any tool blocks it again.`}
        confirmLabel="Approve"
        tone="primary"
        onConfirm={async () => {
          try {
            await approve.mutateAsync({ id: d.id, digest: d.tools_digest });
            toast.success(`Approved the tools of ${d.name}`, { description: "Turn it on when you are ready." });
          } catch (e) {
            fail(e);
          }
        }}
      />
      <ConfirmDialog
        open={confirmRemove}
        onOpenChange={setConfirmRemove}
        title={`Remove ${d.name}?`}
        description="Scheduled jobs that use it pause until you change and review them."
        confirmLabel="Remove"
        tone="danger"
        onConfirm={async () => {
          try {
            await remove.mutateAsync(d.id);
            toast.success(`Removed ${d.name}`);
            onClose();
          } catch (e) {
            fail(e);
          }
        }}
      />
    </div>
  );
}

function DiffSummary({ diff }: { diff: ExtensionDiff }) {
  const rows: [string, string[]][] = [
    ["Added tools", diff.added_tools],
    ["Changed tools", diff.changed_tools],
    ["Removed tools", diff.removed_tools],
    ["New connections it reads", diff.new_credentials],
    ["New hosts", diff.new_network],
    ["New programs or servers", diff.new_commands],
  ];
  return (
    <Card padding="sm" aria-label="What changed">
      <p className="mb-2 text-body-sm text-text">
        Moved from {shortCommit(diff.from)} to {shortCommit(diff.to)}.
      </p>
      <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-body-sm">
        {rows.map(([k, v]) => (
          <React.Fragment key={k}>
            <dt className="text-text-2">{k}</dt>
            <dd>
              <List items={v} />
            </dd>
          </React.Fragment>
        ))}
      </dl>
    </Card>
  );
}
