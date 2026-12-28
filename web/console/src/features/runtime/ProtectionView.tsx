import * as React from "react";
import { Badge, Button, Card, CodeBlock, Dialog, EmptyState, Field, IconButton, Input, Select, cn, useToast } from "@kestiro/ui";
import { AppWindow, Bot, Globe, Package, Plug, Plus, Route as RouteIcon, ScrollText, Server, Trash2, type LucideIcon } from "lucide-react";
import { describeError } from "../../api";
import { QueryState } from "../../components/States";
import { count, relativeTime } from "../../lib/format";
import { plural } from "../../lib/words";
import { ReasonDialog } from "../protect/parts";
import {
  isWeaker,
  isWeakerAway,
  useAddApp,
  useProtectedApps,
  useProtectionLayers,
  useProtectionModes,
  useRemoveApp,
  useSetAppMode,
  useSetLayer,
  useSetMode,
  type AddedProtectedApp,
  type CallKind,
  type LayerId,
  type ProtectedApp,
  type ProtectionLayer,
  type ProtectionMode,
  type ProtectionModes,
  type RouteProtection,
} from "./api";

/** /runtime/protection: what each protection layer does, inside apps per route and per kind of call, and the connected apps. */
export function ProtectionView() {
  return (
    <div className="flex flex-col gap-8">
      <Layers />
      <CallModes />
      <Apps />
    </div>
  );
}

function Section({ id, title, about, action, children }: { id: string; title: string; about: string; action?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section aria-labelledby={id} className="flex flex-col gap-3">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 id={id} className="text-heading text-text">
            {title}
          </h2>
          <p className="max-w-[72ch] text-body-sm text-text-2">{about}</p>
        </div>
        {action}
      </div>
      {children}
    </section>
  );
}

interface Pending {
  title: string;
  description: string;
  run: (reason: string) => Promise<unknown>;
}

/** Makes a change at once, or asks for the reason first when it protects less than before. */
function useChange() {
  const toast = useToast();
  const [asking, setAsking] = React.useState<Pending | null>(null);
  const change = async (c: { title: string; done: string; weaker: boolean; run: (reason?: string) => Promise<unknown> }) => {
    const go = async (reason?: string) => {
      await c.run(reason);
      toast.show({ title: c.done, description: "It takes effect at once. Nothing has to restart." });
    };
    if (c.weaker) {
      setAsking({ title: c.title, description: "This protects less than now. You confirm it with your own device.", run: go });
      return;
    }
    try {
      await go();
    } catch (e) {
      const d = describeError(e);
      toast.show({ title: d.title, description: d.detail, tone: "error" });
    }
  };
  const dialog = (
    <ReasonDialog
      open={!!asking}
      onOpenChange={(o) => !o && setAsking(null)}
      tone="danger"
      title={asking?.title ?? ""}
      description={asking?.description}
      confirmLabel="Protect less"
      confirmingLabel="Changing…"
      onConfirm={async (reason) => asking?.run(reason)}
    />
  );
  return { change, dialog };
}

/* ------------------------------------------------------------------ layers */

const layerIcons: Record<LayerId, LucideIcon> = { edge: Globe, app: AppWindow, host: Server, agents: Bot, packages: Package };

function Live({ on }: { on: boolean }) {
  return <span aria-hidden className={cn("inline-block size-2 rounded-pill", on ? "animate-k-pulse bg-verified motion-reduce:animate-none" : "bg-border-3")} />;
}

function Layers() {
  const q = useProtectionLayers();
  const set = useSetLayer();
  const { change, dialog } = useChange();
  return (
    <Section id="layers-title" title="Protection layers" about="The places where Kestiro can stop an attack, in the order the attack meets them. Start by recording, then block when the alarms are right.">
      <Card padding="none">
        <QueryState query={{ ...q, data: q.data?.items }} loadingLabel="Loading protection layers" errorTitle="Could not load the protection layers" what="the protection layers">
          {(ls) => (
            <ol aria-label="Protection layers">
              {ls.map((l) => (
                <LayerRow key={l.id} layer={l} busy={set.isPending && set.variables?.id === l.id} onSet={(b, weaker, words) => change({ title: `${l.name}: ${words}?`, done: `${l.name}: ${words}`, weaker, run: (reason) => set.mutateAsync({ id: l.id, ...b, reason }) })} />
              ))}
            </ol>
          )}
        </QueryState>
      </Card>
      {dialog}
    </Section>
  );
}

function LayerRow({ layer: l, busy, onSet }: { layer: ProtectionLayer; busy: boolean; onSet: (b: { mode?: string; when_away?: string }, weaker: boolean, words: string) => void }) {
  const Icon = layerIcons[l.id];
  const on = l.running.length > 0;
  return (
    <li className="relative grid gap-x-6 gap-y-3 border-b border-border-1 p-4 last:border-b-0 lg:grid-cols-[minmax(0,1fr)_190px_250px]">
      <div className="flex min-w-0 gap-3">
        <span aria-hidden className={cn("flex size-9 shrink-0 items-center justify-center rounded-menu bg-hover [&_svg]:size-[18px]", on ? "text-link" : "text-text-2")}>
          <Icon />
        </span>
        <div className="min-w-0">
          <h3 className="text-body-sm font-semibold text-text">{l.name}</h3>
          <p className="text-body-sm text-text-2">{l.about}</p>
          <p className="mt-1.5 flex items-center gap-2 text-label font-normal text-text-2">
            <Live on={on} />
            {on ? `Running: ${[...new Set(l.running.map((r) => r.about || r.instance))].slice(0, 3).join(", ")}${l.running.length > 3 ? ` and ${l.running.length - 3} more` : ""}` : "Not running"}
          </p>
          {on || l.note ? null : <CodeBlock className="mt-2" compact code={l.start} language="shell" />}
          {l.note ? <p className="mt-2 text-body-sm text-text [overflow-wrap:anywhere]">{l.note}</p> : null}
        </div>
      </div>
      <Field label="When it sees an attack">
        <Select
          value={l.mode}
          disabled={busy}
          onValueChange={(v) => {
            if (v && v !== l.mode) onSet({ mode: v }, isWeaker(l.mode, v), l.modes.find((m) => m.id === v)?.label ?? v);
          }}
          options={l.modes.map((m) => ({ value: m.id, label: m.label }))}
        />
      </Field>
      <Field label="When it cannot reach Kestiro">
        <Select
          value={l.when_away}
          disabled={busy || l.when_away_choices.length < 2}
          onValueChange={(v) => {
            if (v && v !== l.when_away) onSet({ when_away: v }, isWeakerAway(l.when_away, v), l.when_away_choices.find((m) => m.id === v)?.label ?? v);
          }}
          options={l.when_away_choices.map((m) => ({ value: m.id, label: m.label }))}
        />
      </Field>
    </li>
  );
}

/* ------------------------------------------------------------------ calls and routes */

const FOLLOW = "follow";
const modeWords: Record<ProtectionMode, string> = { monitor: "Record only", block: "Block", off: "Off" };
const modeOptions = (follow: string) => [
  { value: FOLLOW, label: follow },
  ...(Object.keys(modeWords) as ProtectionMode[]).map((m) => ({ value: m as string, label: modeWords[m] })),
];
const pick = (v: string | null): ProtectionMode | "" => (v === null || v === FOLLOW ? "" : (v as ProtectionMode));

function CallModes() {
  const q = useProtectionModes();
  const set = useSetMode();
  const { change, dialog } = useChange();
  const [adding, setAdding] = React.useState(false);
  const apply = (m: ProtectionModes, at: { path?: string; method?: string; call?: CallKind }, from: ProtectionMode | "", to: ProtectionMode | "", what: string) =>
    change({
      title: to ? `${what}: ${modeWords[to]}?` : `Take away the setting for ${what}?`,
      done: to ? `${what}: ${modeWords[to]}` : `${what} follows the general setting again`,
      weaker: isWeaker(from || m.mode, to || m.mode),
      run: (reason) => set.mutateAsync({ ...at, mode: to, reason }),
    });
  return (
    <Section
      id="calls-title"
      title="Inside your apps"
      about="The library stops an attack at the call it reaches. Block one kind of call, or one route, while the rest still records."
      action={
        <Button variant="secondary" icon={<Plus aria-hidden />} onClick={() => setAdding(true)}>
          Add a route
        </Button>
      }
    >
      <QueryState query={q} loadingLabel="Loading modes" errorTitle="Could not load the modes" what="the modes">
        {(m) => (
          <div className="grid gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
            <Card padding="none">
              <h3 className="border-b border-border-1 px-4 py-3 text-body-sm font-semibold text-text">Every route</h3>
              <ul aria-label="Kinds of calls">
                {m.calls.map((c) => (
                  <li key={c.call} className="flex flex-wrap items-center justify-between gap-2 border-b border-border-1 px-4 py-2 last:border-b-0">
                    <span className="text-body-sm text-text">{c.label}</span>
                    <Select
                      size="sm"
                      className="w-[190px]"
                      aria-label={`Mode of ${c.label}`}
                      value={c.mode || FOLLOW}
                      options={modeOptions(`As the layer (${modeWords[m.mode].toLowerCase()})`)}
                      onValueChange={(v) => {
                        if (pick(v) !== c.mode) void apply(m, { call: c.call }, c.mode, pick(v), c.label);
                      }}
                    />
                  </li>
                ))}
              </ul>
            </Card>
            <Card padding="none">
              <h3 className="border-b border-border-1 px-4 py-3 text-body-sm font-semibold text-text">Single routes</h3>
              {m.routes.length === 0 ? (
                <EmptyState
                  framed={false}
                  level={3}
                  icon={<RouteIcon />}
                  title="No route has its own mode"
                  description="Add a route such as /checkout to block there first. A route also covers everything below it."
                />
              ) : (
                <ul aria-label="Routes with their own mode">
                  {m.routes.map((r) => (
                    <RouteRow key={`${r.method ?? ""} ${r.path}`} route={r} modes={m} apply={apply} />
                  ))}
                </ul>
              )}
            </Card>
          </div>
        )}
      </QueryState>
      <AddRoute open={adding} onOpenChange={setAdding} modes={q.data} apply={apply} />
      {dialog}
    </Section>
  );
}

type Apply = (m: ProtectionModes, at: { path?: string; method?: string; call?: CallKind }, from: ProtectionMode | "", to: ProtectionMode | "", what: string) => Promise<void>;

function RouteRow({ route: r, modes, apply }: { route: RouteProtection; modes: ProtectionModes; apply: Apply }) {
  const name = `${r.method ? `${r.method} ` : ""}${r.path}`;
  const at = { path: r.path, method: r.method };
  const set = [{ call: undefined, label: "All requests", mode: r.mode }, ...r.calls].filter((x) => x.mode !== "");
  return (
    <li className="flex flex-col gap-2 border-b border-border-1 px-4 py-3 last:border-b-0">
      <p className="font-mono text-label break-all text-text">{name}</p>
      <ul aria-label={`Modes on ${name}`} className="flex flex-col gap-1.5">
        {set.map((x) => (
          <li key={x.call ?? "all"} className="flex flex-wrap items-center gap-2">
            <span className="min-w-[180px] flex-1 text-body-sm text-text-2">{x.label}</span>
            <Badge tone={x.mode === "block" ? "verified" : "neutral"}>{modeWords[x.mode as ProtectionMode]}</Badge>
            <IconButton
              size="sm"
              label={`Take away ${x.label.toLowerCase()} on ${name}`}
              icon={<Trash2 />}
              onClick={() => {
                // What the call falls back to: the route, the kind of call, then the layer.
                const next = x.call ? r.mode || modes.calls.find((c) => c.call === x.call)?.mode || modes.mode : modes.mode;
                void apply({ ...modes, mode: next }, { ...at, call: x.call }, x.mode, "", `${x.label} on ${name}`);
              }}
            />
          </li>
        ))}
      </ul>
    </li>
  );
}

function AddRoute({ open, onOpenChange, modes, apply }: { open: boolean; onOpenChange: (o: boolean) => void; modes: ProtectionModes | undefined; apply: Apply }) {
  const [path, setPath] = React.useState("");
  const [method, setMethod] = React.useState("any");
  const [call, setCall] = React.useState("all");
  const [mode, setMode] = React.useState<ProtectionMode>("block");
  const [tried, setTried] = React.useState(false);
  React.useEffect(() => {
    if (!open) {
      setPath("");
      setTried(false);
    }
  }, [open]);
  const ok = /^\/\S*$/.test(path.trim());
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (!ok || !modes) return;
    const kind = call === "all" ? undefined : (call as CallKind);
    const m = method === "any" ? undefined : method;
    const label = kind ? modes.calls.find((c) => c.call === kind)!.label : "All requests";
    onOpenChange(false);
    void apply(modes, { path: path.trim(), method: m, call: kind }, kind ? (modes.calls.find((c) => c.call === kind)?.mode ?? "") : "", mode, `${label} on ${m ? `${m} ` : ""}${path.trim()}`);
  };
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Add a route"
      description="The setting also counts for everything below the route."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button type="submit" form="add-route">
            Set the mode
          </Button>
        </>
      }
    >
      <form id="add-route" onSubmit={submit} className="grid gap-4 sm:grid-cols-2">
        <Field label="Route" error={tried && !ok ? "Start with /, for example /checkout." : undefined} className="sm:col-span-2">
          <Input value={path} onChange={(e) => setPath(e.target.value)} placeholder="/checkout" autoComplete="off" spellCheck={false} />
        </Field>
        <Field label="Method">
          <Select value={method} onValueChange={(v) => setMethod(v ?? "any")} options={["any", "GET", "POST", "PUT", "PATCH", "DELETE"].map((x) => ({ value: x, label: x === "any" ? "Any method" : x }))} />
        </Field>
        <Field label="What">
          <Select value={call} onValueChange={(v) => setCall(v ?? "all")} options={[{ value: "all", label: "All requests" }, ...(modes?.calls ?? []).map((c) => ({ value: c.call as string, label: c.label }))]} />
        </Field>
        <Field label="Mode" className="sm:col-span-2">
          <Select value={mode} onValueChange={(v) => setMode((v as ProtectionMode) ?? "block")} options={(Object.keys(modeWords) as ProtectionMode[]).map((x) => ({ value: x, label: modeWords[x] }))} />
        </Field>
      </form>
    </Dialog>
  );
}

/* ------------------------------------------------------------------ connected apps */

function Apps() {
  const q = useProtectedApps();
  const setMode = useSetAppMode();
  const remove = useRemoveApp();
  const toast = useToast();
  const { change, dialog } = useChange();
  const layers = useProtectionLayers();
  const base = layers.data?.items.find((l) => l.id === "app")?.mode ?? "monitor";
  const [adding, setAdding] = React.useState(false);
  const [removing, setRemoving] = React.useState<ProtectedApp | null>(null);
  return (
    <Section
      id="apps-title"
      title="Connected apps and logs"
      about="Apps with the Kestiro library inside, and the places that send their logs here."
      action={
        <Button icon={<Plug aria-hidden />} onClick={() => setAdding(true)}>
          Connect an app
        </Button>
      }
    >
      <Card padding="none">
        <QueryState
          query={{ ...q, data: q.data?.items }}
          loadingLabel="Loading connected apps"
          errorTitle="Could not load the connected apps"
          what="the connected apps"
          isEmpty={(xs) => xs.length === 0}
          empty={
            <EmptyState
              framed={false}
              level={3}
              icon={<AppWindow />}
              title="No app is connected"
              description="Connect an app to stop attacks at the database, shell, file and web calls they reach. It starts by recording only."
              command="kestiro runtime apps add shop"
            />
          }
        >
          {(xs) => (
            <ul aria-label="Connected apps and logs">
              {xs.map((a) => (
                <AppRow
                  key={a.id}
                  app={a}
                  base={base}
                  onMode={(to) =>
                    void change({
                      title: to ? `${a.name}: ${modeWords[to]}?` : `Let ${a.name} follow the layer again?`,
                      done: to ? `${a.name}: ${modeWords[to]}` : `${a.name} follows the layer again`,
                      weaker: isWeaker(a.mode ?? base, to || base),
                      run: (reason) => setMode.mutateAsync({ id: a.id, mode: to, reason }),
                    })
                  }
                  onRemove={() => setRemoving(a)}
                />
              ))}
            </ul>
          )}
        </QueryState>
      </Card>
      <ConnectApp open={adding} onOpenChange={setAdding} />
      <Dialog
        open={!!removing}
        onOpenChange={(o) => !o && setRemoving(null)}
        size="sm"
        title={`Disconnect ${removing?.name ?? ""}?`}
        description={removing?.kind === "logs" ? "Its key stops working at once. New logs are refused." : "Its key stops working at once. The app goes on running with its last settings."}
        footer={
          <>
            <Button variant="ghost" onClick={() => setRemoving(null)}>
              Keep it
            </Button>
            <Button
              variant="danger"
              loading={remove.isPending}
              onClick={async () => {
                if (!removing) return;
                try {
                  await remove.mutateAsync(removing.id);
                  toast.show({ title: `Disconnected ${removing.name}` });
                } catch (e) {
                  const d = describeError(e);
                  toast.show({ title: d.title, description: d.detail, tone: "error" });
                }
                setRemoving(null);
              }}
            >
              Disconnect
            </Button>
          </>
        }
      />
      {dialog}
    </Section>
  );
}

function AppRow({ app: a, base, onMode, onRemove }: { app: ProtectedApp; base: ProtectionMode; onMode: (m: ProtectionMode | "") => void; onRemove: () => void }) {
  const Icon = a.kind === "logs" ? ScrollText : AppWindow;
  return (
    <li className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-border-1 p-4 last:border-b-0">
      <span aria-hidden className="flex size-9 shrink-0 items-center justify-center rounded-menu bg-hover text-text-2 [&_svg]:size-[18px]">
        <Icon />
      </span>
      <div className="min-w-[200px] flex-1">
        <h3 className="text-body-sm font-semibold break-words text-text">{a.name}</h3>
        <p className="flex items-center gap-2 text-label font-normal text-text-2">
          <Live on={a.running} />
          {a.running ? "Reporting now" : a.seen_at ? `Last heard ${relativeTime(a.seen_at)}` : "Not heard from yet"}
          {a.library ? ` · ${a.library.replace("/", " ")}` : ""}
          {a.program ? ` · ${a.program}` : ""}
        </p>
        {a.kind === "app" && a.requests > 0 ? (
          <p className="text-label font-normal text-text-2">
            {plural(a.requests, "request")} and {plural(a.calls, "call")} checked · {count(a.blocked)} blocked · {(a.micros_per_request / 1000).toFixed(2)} ms per request
          </p>
        ) : null}
      </div>
      {a.kind === "app" ? (
        <Select size="sm" className="w-[190px]" aria-label={`Mode of ${a.name}`} value={a.mode ?? FOLLOW} options={modeOptions(`As the layer (${modeWords[base].toLowerCase()})`)} onValueChange={(v) => pick(v) !== (a.mode ?? "") && onMode(pick(v))} />
      ) : null}
      <IconButton size="sm" variant="ghost" label={`Disconnect ${a.name}`} icon={<Trash2 />} onClick={onRemove} />
    </li>
  );
}

function ConnectApp({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const add = useAddApp();
  const apps = useProtectedApps();
  const [name, setName] = React.useState("");
  const [what, setWhat] = React.useState<string>("node");
  const [made, setMade] = React.useState<AddedProtectedApp | null>(null);
  const [error, setError] = React.useState<string | undefined>();
  React.useEffect(() => {
    if (!open) {
      setName("");
      setMade(null); // the key is not kept in the page
      setError(undefined);
    }
  }, [open]);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      setError("Give it a name you will recognise.");
      return;
    }
    try {
      setMade(await add.mutateAsync(what === "logs" ? { name: name.trim(), kind: "logs" } : { name: name.trim(), kind: "app", language: what }));
    } catch (err) {
      const d = describeError(err);
      setError(d.detail ?? d.title);
    }
  };
  if (made) {
    const env = `KESTIRO_APP_URL=${made.url}\nKESTIRO_APP_TOKEN=${made.key}`;
    return (
      <Dialog open={open} onOpenChange={onOpenChange} size="lg" disablePointerDismissal title={`${made.app.name} is connected`} description="The key is shown only now. Keep it with your other secrets." footer={<Button onClick={() => onOpenChange(false)}>I kept the key</Button>}>
        <ol className="flex flex-col gap-4 text-body-sm text-text">
          {made.app.kind === "app" ? (
            <>
              <li>
                <p className="mb-1.5">Give the app these two settings.</p>
                <CodeBlock code={env} label="Environment" wrap />
              </li>
              {made.setup ? (
                <li>
                  <p className="mb-1.5">Add the library. Run this in the folder of the app.</p>
                  <CodeBlock code={made.setup.install} label="Install" wrap />
                  <p className="my-1.5">Then start it with the app.</p>
                  <CodeBlock code={made.setup.code} label={made.setup.name} wrap />
                </li>
              ) : null}
            </>
          ) : (
            <li>
              <p className="mb-1.5">Send logs or traces to {made.url} with this key in the X-Kestiro-Key header.</p>
              <CodeBlock code={made.key} label="Key" wrap />
            </li>
          )}
          <li>
            <p className="mb-1.5">Start the program that {made.app.kind === "app" ? "the app talks to" : "takes the logs in"}, unless it already runs.</p>
            <CodeBlock compact code="kestiro runtime receiver" language="shell" />
          </li>
        </ol>
      </Dialog>
    );
  }
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Connect an app"
      description="It starts by recording only. Nothing is blocked until you say so."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button type="submit" form="connect-app" loading={add.isPending}>
            Connect
          </Button>
        </>
      }
    >
      <form id="connect-app" onSubmit={submit} className="flex flex-col gap-4">
        <Field label="Name" error={error}>
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="shop" autoComplete="off" />
        </Field>
        <Field label="Written in">
          <Select
            value={what}
            onValueChange={(v) => setWhat(v ?? "node")}
            options={[...(apps.data?.setups ?? []).map((s) => ({ value: s.id, label: s.name, description: s.works_with.join(", ") })), { value: "logs", label: "Only send logs or traces", description: "Web server, OpenTelemetry, AWS, Azure or Google" }]}
          />
        </Field>
      </form>
    </Dialog>
  );
}
