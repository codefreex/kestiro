import * as React from "react";
import { useSearchParams } from "react-router";
import {
  Badge,
  Banner,
  Button,
  Card,
  ConfirmDialog,
  Dialog,
  EmptyState,
  Field,
  Input,
  Tabs,
  useToast,
} from "@kestiro/ui";
import {
  Cable,
  CircleAlert,
  Link2,
  Monitor,
  Plug,
  Search,
  Unplug,
} from "lucide-react";
import { describeError } from "../../api/client";
import { QueryState } from "../../components/States";
import { relativeTime } from "../../lib/format";
import { plural } from "../../lib/words";
import { serviceLogos } from "./logos";
import {
  extEndpoints,
  useConnectors,
  useExtensionAction,
  type Connector,
  type ConnectorCategory,
} from "./api";

type StateFilter = "all" | "connected" | "available" | "needs_approval";
type Where = "this_computer" | "cloud";

const stateWords: Record<Connector["state"], string> = {
  connected: "Connected",
  available: "Not connected",
  needs_approval: "Needs your OK",
};

/** A service's logo (Simple Icons, CC0), or a plain glyph when the set has none. */
export function ConnectorLogo({
  c,
  size = 32,
}: {
  c: Pick<Connector, "icon" | "name">;
  size?: number;
}) {
  const logo = c.icon ? serviceLogos[c.icon] : undefined;
  return (
    <span
      aria-hidden
      className="inline-flex shrink-0 items-center justify-center rounded-control border border-border-1 bg-bg"
      style={{ width: size, height: size }}
    >
      {logo ? (
        <svg
          viewBox="0 0 24 24"
          width={size * 0.56}
          height={size * 0.56}
          className="fill-current text-text"
        >
          <path d={logo.path} />
        </svg>
      ) : (
        <Cable
          className="text-text-2"
          style={{ width: size * 0.5, height: size * 0.5 }}
        />
      )}
    </span>
  );
}

/**
 * The connector catalogue: every service Kestiro can connect to, by category, with search and
 * filters. A connection set up here is available to every thread on this computer; a person
 * attaches it to a thread. Its key never leaves this computer.
 */
export function Connectors() {
  const q = useConnectors();
  const [params, setParams] = useSearchParams();
  const category = params.get("category") ?? "all";
  const state = (params.get("state") as StateFilter | null) ?? "all";
  const where = (params.get("where") as Where | null) ?? "this_computer";
  const [text, setText] = React.useState("");
  const [connecting, setConnecting] = React.useState<Connector | null>(null);
  const set = (k: string, v: string, dflt: string) => {
    const p = new URLSearchParams(params);
    if (v === dflt) p.delete(k);
    else p.set(k, v);
    setParams(p, { replace: true });
  };
  return (
    <>
      <Banner
        tone="info"
        icon={<Monitor aria-hidden />}
        title="Set up once, used by every thread on this computer"
      >
        Attach a connection to a thread with @ in the composer. Keys you add
        here stay in this computer's key store and never leave it: threads that
        run in Kestiro Cloud use connections set up in Kestiro Cloud, never a
        key from here.
      </Banner>
      <QueryState
        query={{ ...q, data: q.data }}
        loadingLabel="Loading connectors"
        errorTitle="Could not load connectors"
        what="connectors"
      >
        {(d) => (
          <Catalogue
            items={d.items}
            categories={d.categories}
            category={category}
            state={state}
            where={where}
            text={text}
            setText={setText}
            setCategory={(v) => set("category", v, "all")}
            setState={(v) => set("state", v, "all")}
            setWhere={(v) => set("where", v, "this_computer")}
            onConnect={setConnecting}
          />
        )}
      </QueryState>
      {connecting ? (
        <ConnectDialog c={connecting} onClose={() => setConnecting(null)} />
      ) : null}
    </>
  );
}

interface CatalogueProps {
  items: Connector[];
  categories: ConnectorCategory[];
  category: string;
  state: StateFilter;
  where: Where;
  text: string;
  setText: (v: string) => void;
  setCategory: (v: string) => void;
  setState: (v: StateFilter) => void;
  setWhere: (v: Where) => void;
  onConnect: (c: Connector) => void;
}

function Catalogue({
  items,
  categories,
  category,
  state,
  where,
  text,
  setText,
  setCategory,
  setState,
  setWhere,
  onConnect,
}: CatalogueProps) {
  const needle = text.trim().toLowerCase();
  const matchesText = (c: Connector) =>
    !needle ||
    [
      c.name,
      c.category_name,
      c.account ?? "",
      ...c.tools.map((t) => t.description),
    ].some((s) => s.toLowerCase().includes(needle));
  const matchesState = (c: Connector) => state === "all" || c.state === state;
  // Counts per category follow the search and state filters, so they say what clicking shows.
  const base = items.filter((c) => matchesText(c) && matchesState(c));
  const count = (id: string) =>
    id === "all" ? base.length : base.filter((c) => c.category === id).length;
  const shown = base.filter(
    (c) => category === "all" || c.category === category,
  );
  const stateCount = (s: StateFilter) =>
    items.filter((c) => matchesText(c) && (s === "all" || c.state === s))
      .length;
  const cats: { id: string; name: string }[] = [
    { id: "all", name: "All" },
    ...categories,
  ];

  return (
    <div className="flex flex-col gap-4 lg:flex-row lg:items-start">
      <nav
        aria-label="Connector categories"
        className="lg:sticky lg:top-4 lg:w-56 lg:shrink-0"
      >
        <ul className="flex gap-2 overflow-x-auto pb-1 lg:flex-col lg:gap-0.5 lg:overflow-visible lg:pb-0">
          {cats.map((c) => {
            const active = category === c.id;
            return (
              <li key={c.id} className="shrink-0">
                <button
                  type="button"
                  aria-current={active ? "true" : undefined}
                  onClick={() => setCategory(c.id)}
                  className={`flex w-full items-center justify-between gap-3 whitespace-nowrap rounded-control border px-3 py-1.5 text-left text-body-sm transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus lg:border-transparent ${
                    active
                      ? "border-border-3 bg-selected font-semibold text-text"
                      : "border-border-1 text-text-2 hover:bg-hover hover:text-text"
                  }`}
                >
                  <span>{c.name}</span>
                  <span className="font-mono text-[11px] text-text-3">
                    {count(c.id)}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      </nav>

      <div className="flex min-w-0 flex-1 flex-col gap-3">
        <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
          <div className="sm:w-72">
            <Input
              aria-label="Search connectors"
              placeholder="Search connectors"
              value={text}
              onChange={(e) => setText(e.target.value)}
              leading={<Search aria-hidden className="size-4" />}
            />
          </div>
          <div className="-mx-1 max-w-full overflow-x-auto px-1 pb-1">
            <Tabs
              variant="segmented"
              aria-label="Show"
              value={state}
              onValueChange={(v) => setState(v as StateFilter)}
              items={[
                { value: "all", label: "All", count: stateCount("all") },
                {
                  value: "connected",
                  label: "Connected",
                  count: stateCount("connected"),
                },
                {
                  value: "available",
                  label: "Not connected",
                  count: stateCount("available"),
                },
                {
                  value: "needs_approval",
                  label: "Needs your OK",
                  count: stateCount("needs_approval"),
                },
              ]}
            />
          </div>
          <Tabs
            variant="segmented"
            aria-label="Where it runs"
            value={where}
            onValueChange={(v) => setWhere(v as Where)}
            items={[
              { value: "this_computer", label: "This computer" },
              { value: "cloud", label: "Kestiro Cloud" },
            ]}
          />
        </div>

        {where === "cloud" ? (
          <EmptyState
            icon={<Monitor />}
            title="Connections here stay on this computer"
            description="Threads that run in Kestiro Cloud never receive a key stored on this computer. Set up the connections those threads need in Kestiro Cloud, under Connectors."
          />
        ) : shown.length === 0 ? (
          <EmptyState
            icon={<Search />}
            title="No connector matches"
            description={
              needle
                ? `Nothing in this view matches "${text.trim()}". Try another word, or show all categories.`
                : "Nothing in this category matches the filter."
            }
            action={
              <Button
                variant="secondary"
                onClick={() => {
                  setText("");
                  setState("all");
                  setCategory("all");
                }}
              >
                Clear filters
              </Button>
            }
          />
        ) : (
          <ul
            className="grid gap-3 sm:grid-cols-2 2xl:grid-cols-3"
            aria-label="Connectors"
          >
            {shown.map((c) => (
              <ConnectorCard key={c.id} c={c} onConnect={() => onConnect(c)} />
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

function StateBadge({ c }: { c: Connector }) {
  if (c.state === "connected")
    return (
      <Badge tone="success" icon={<Link2 aria-hidden />}>
        {stateWords.connected}
      </Badge>
    );
  if (c.state === "needs_approval")
    return (
      <Badge tone="medium" icon={<CircleAlert aria-hidden />}>
        {stateWords.needs_approval}
      </Badge>
    );
  return <Badge tone="outline">{stateWords.available}</Badge>;
}

function ConnectorCard({
  c,
  onConnect,
}: {
  c: Connector;
  onConnect: () => void;
}) {
  const toast = useToast();
  const disconnect = useExtensionAction(extEndpoints.disconnect);
  const [confirm, setConfirm] = React.useState(false);
  const reads = c.tools.filter((t) => !t.write).length;
  const writes = c.tools.length - reads;
  return (
    <Card as="li" className="flex flex-col gap-3" aria-label={c.name}>
      <div className="flex items-start gap-3">
        <ConnectorLogo c={c} />
        <div className="min-w-0 flex-1">
          <h2 className="truncate text-body font-semibold text-text">
            {c.name}
          </h2>
          <p className="text-label text-text-2">{c.category_name}</p>
        </div>
        <StateBadge c={c} />
      </div>
      <p className="text-body-sm text-text-2">
        {c.callable
          ? `Threads can use ${plural(reads, "read")}${writes ? ` and ${plural(writes, "change")}, which ask you first unless the thread's level allows them` : ""}.`
          : c.shares_model_key
            ? "Kestiro's agent uses this key for its own reasoning. It is the same key as Settings, Models."
            : "Extensions and scheduled jobs can use this connection."}
      </p>
      {c.connected ? (
        <p className="text-label text-text-2">
          {c.account ? `As ${c.account}` : "Connected"}
          {c.base_url ? ` · ${c.base_url}` : ""}
          {c.checked_at ? ` · checked ${relativeTime(c.checked_at)}` : ""}
        </p>
      ) : null}
      {c.requested_by.length ? (
        <p className="text-label text-text-2">
          Asked for by {c.requested_by.join(", ")}.
        </p>
      ) : null}
      <div className="mt-auto flex flex-wrap items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1 text-label text-text-3">
          <Monitor aria-hidden className="size-3.5" />
          This computer only
        </span>
        <div className="flex gap-2">
          {c.connected ? (
            <Button
              variant="ghost"
              size="sm"
              icon={<Unplug aria-hidden />}
              onClick={() => setConfirm(true)}
              aria-label={`Disconnect ${c.name}`}
            >
              Disconnect
            </Button>
          ) : null}
          {/* One accent per page: card buttons stay secondary, so a grid of connectors is not a wall of purple. */}
          <Button
            variant="secondary"
            size="sm"
            icon={<Plug aria-hidden />}
            onClick={onConnect}
            aria-label={`${c.connected ? "Replace the key for" : "Connect"} ${c.name}`}
          >
            {c.connected ? "Replace" : "Connect"}
          </Button>
        </div>
      </div>
      <ConfirmDialog
        open={confirm}
        onOpenChange={setConfirm}
        title={`Disconnect ${c.name}?`}
        description={`Kestiro deletes the key it stored for ${c.name}. Threads, scheduled jobs and extensions that use it stop reaching it.${c.shares_model_key ? " Settings, Models loses this key too." : ""}`}
        confirmLabel="Disconnect"
        tone="danger"
        onConfirm={async () => {
          try {
            await disconnect.mutateAsync(c.id);
            toast.success(`Disconnected ${c.name}`);
          } catch (e) {
            const x = describeError(e);
            toast.error(x.title, { description: x.detail });
          }
        }}
      />
    </Card>
  );
}

function ConnectDialog({ c, onClose }: { c: Connector; onClose: () => void }) {
  const toast = useToast();
  const connect = useExtensionAction((x: { secret: string; url?: string }) =>
    extEndpoints.connect(c.id, x.secret, x.url),
  );
  const [secret, setSecret] = React.useState("");
  const [url, setUrl] = React.useState(c.base_url ?? "");
  const [error, setError] = React.useState<{
    title: string;
    detail?: string;
  } | null>(null);
  return (
    <Dialog
      open
      onOpenChange={(o) => (o ? null : onClose())}
      title={`Connect ${c.name}`}
      description={c.token_help}
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setError(null);
          try {
            const r = await connect.mutateAsync({
              secret,
              url: url.trim() || undefined,
            });
            setSecret("");
            toast.success(`Connected ${c.name}`, {
              description: r.account ? `As ${r.account}.` : undefined,
            });
            onClose();
          } catch (err) {
            setError(describeError(err));
          }
        }}
      >
        <Field
          label="Access key"
          description="Kestiro checks it with the service, then keeps it in this computer's key store. It never leaves this computer."
        >
          <Input
            type="password"
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
            autoComplete="off"
            spellCheck={false}
          />
        </Field>
        <Field
          label={c.needs_url ? "Site address" : "Self-hosted address"}
          optional={!c.needs_url}
        >
          <Input
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://"
            autoComplete="off"
            spellCheck={false}
          />
        </Field>
        {error ? (
          <Banner tone="danger" title={error.title} role="alert">
            {error.detail}
          </Banner>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" type="button" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            type="submit"
            loading={connect.isPending}
            disabled={
              secret.trim() === "" || (c.needs_url && url.trim() === "")
            }
          >
            Connect
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
