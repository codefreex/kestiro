import * as React from "react";
import { Badge, Banner, Button, Card, CardHeader, Checkbox, CodeBlock, ConfirmDialog, EmptyState, Field, Input, Select, Sheet, Switch, useToast } from "@kestiro/ui";
import { BellRing, CheckCircle2, CircleSlash, Clock3, Pencil, Plus, Send, Trash2, TriangleAlert, UserPlus } from "lucide-react";
import { describeError } from "../../api/client";
import { QueryState } from "../../components/States";
import { absoluteTime, relativeTime } from "../../lib/format";
import { plural } from "../../lib/words";
import {
  alertEndpoints,
  alertWords,
  useAlertAction,
  useAlerts,
  useAlertsSent,
  type AlertCategory,
  type AlertChannel,
  type AlertRules,
  type AlertSent,
  type Alerts,
  type Approver,
  type ChannelInput,
  type ChannelKind,
  type ChannelSettings,
} from "./alertsApi";

/** Settings, "Alerts": where Kestiro tells people, about what, when, and who may answer. */
export function AlertsSection() {
  const q = useAlerts();
  return (
    <QueryState query={q} loadingLabel="Loading your alerts" errorTitle="Could not load your alerts" what="your alerts">
      {(d) => (
        <div className="flex flex-col gap-4">
          <Channels data={d} />
          <People people={d.people} />
          <Rules rules={d.rules} />
          <Sent waiting={d.waiting} />
        </div>
      )}
    </QueryState>
  );
}

function useFail() {
  const toast = useToast();
  return (title: string) => (e: unknown) => {
    const d = describeError(e);
    toast.error(title, { description: d.detail ?? d.title });
  };
}

/* ------------------------------------------------------------ channels */

interface Ask {
  name: string;
  label: string;
  help: string;
  optional?: boolean;
}

interface KindWords {
  value: ChannelKind;
  label: string;
  description: string;
  asks: Ask[];
}

const kinds: KindWords[] = [
  {
    value: "slack",
    label: "Slack",
    description: "Messages in one Slack channel, with a link to answer here.",
    asks: [{ name: "url", label: "Webhook address", help: "In Slack: your app, Incoming Webhooks, Add New Webhook." }],
  },
  {
    value: "slack-app",
    label: "Slack with buttons",
    description: "Approve, deny and stop agents from Slack. No public address is needed.",
    asks: [
      { name: "bot_token", label: "Bot token", help: "Starts with xoxb-. In your Slack app: OAuth & Permissions. It needs chat:write." },
      { name: "app_token", label: "App-level token", help: "Starts with xapp-. In your Slack app: Basic Information, App-Level Tokens, with connections:write. The buttons need it.", optional: true },
      { name: "signing_secret", label: "Signing secret", help: "Only when Slack posts to an address of your own. Leave it empty otherwise.", optional: true },
    ],
  },
  {
    value: "teams",
    label: "Microsoft Teams",
    description: "Messages in one Teams channel.",
    asks: [{ name: "url", label: "Webhook address", help: 'In Teams: the channel\'s Workflows, "Post to a channel when a webhook request is received".' }],
  },
  {
    value: "discord",
    label: "Discord",
    description: "Messages in one Discord channel.",
    asks: [{ name: "url", label: "Webhook address", help: "In Discord: channel settings, Integrations, Webhooks." }],
  },
  {
    value: "email",
    label: "Email",
    description: "Through your own mail server. Approvals also go to each person who may answer.",
    asks: [{ name: "password", label: "Password", help: "Leave it empty when your mail server needs none.", optional: true }],
  },
  {
    value: "webhook",
    label: "Webhook",
    description: "A signed request to your own service (Standard Webhooks).",
    asks: [{ name: "secret", label: "Signing secret", help: "Leave it empty and Kestiro makes one and shows it once.", optional: true }],
  },
  {
    value: "pagerduty",
    label: "PagerDuty",
    description: "Pages whoever is on call and closes the page when it is answered.",
    asks: [{ name: "routing_key", label: "Integration key", help: "In PagerDuty: your service, Integrations, Events API v2." }],
  },
  { value: "desktop", label: "This computer", description: "A desktop notification while Kestiro runs.", asks: [] },
];

const kindOf = (k: ChannelKind) => kinds.find((x) => x.value === k)!;

function Channels({ data }: { data: Alerts }) {
  const [editing, setEditing] = React.useState<AlertChannel | "new" | null>(null);
  const [secret, setSecret] = React.useState<string | null>(null);
  const add = (
    <Button variant="primary" icon={<Plus aria-hidden />} onClick={() => setEditing("new")}>
      Add a channel
    </Button>
  );
  return (
    <Card as="section">
      <CardHeader
        className="mb-4"
        title={<span id="settings-alerts">Alerts</span>}
        level={2}
        description="Where Kestiro tells you and your team, for example when an agent waits for an answer. Messages never contain passwords or keys."
        actions={data.channels.length > 0 ? add : undefined}
      />
      {secret ? (
        <Banner tone="success" title="Give this signing secret to the service that receives the alerts" onDismiss={() => setSecret(null)} className="mb-4">
          <p className="mb-2">It is shown once. The service checks each message with it.</p>
          <CodeBlock compact code={secret} label="Signing secret" />
        </Banner>
      ) : null}
      {data.channels.length === 0 ? (
        <EmptyState
          icon={<BellRing />}
          title="Nobody is told yet"
          description="Without a channel, an action that waits for an answer is only seen here, and it is denied when its time runs out."
          action={add}
          command="kestiro alerts add slack"
        />
      ) : (
        <ul aria-label="Alert channels" className="flex flex-col divide-y divide-border-1 rounded-control border border-border-1">
          {data.channels.map((c) => (
            <ChannelRow key={c.id} c={c} categories={data.categories} onEdit={() => setEditing(c)} />
          ))}
        </ul>
      )}
      <Sheet
        open={editing !== null}
        onOpenChange={(o) => (o ? null : setEditing(null))}
        title={editing && editing !== "new" ? `Change ${editing.name}` : "Add a channel"}
        description="Secrets go to this computer's key store. They are never shown again."
        width={560}
      >
        {editing ? (
          <ChannelForm
            key={editing === "new" ? "new" : editing.id}
            channel={editing === "new" ? undefined : editing}
            categories={data.categories}
            onDone={(s) => {
              setEditing(null);
              setSecret(s ?? null);
            }}
          />
        ) : null}
      </Sheet>
    </Card>
  );
}

/** The server's reason as a sentence of its own. */
const sentence = (t: string) => t.charAt(0).toUpperCase() + t.slice(1) + (/[.!?]$/.test(t) ? "" : ".");

function ChannelRow({ c, categories, onEdit }: { c: AlertChannel; categories: AlertCategory[]; onEdit: () => void }) {
  const toast = useToast();
  const fail = useFail();
  const test = useAlertAction(alertEndpoints.test);
  const toggle = useAlertAction((enabled: boolean) => alertEndpoints.change(c.id, { enabled }));
  const remove = useAlertAction(alertEndpoints.remove);
  const [confirm, setConfirm] = React.useState(false);
  const labels = c.categories.map((id) => categories.find((x) => x.id === id)?.label ?? id);
  return (
    <li className="flex flex-col gap-2 px-3 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="min-w-0 flex-1 text-body font-semibold break-words text-text">{c.name}</span>
        {c.kind_label !== c.name ? <Badge tone="outline">{c.kind_label}</Badge> : null}
        <Switch
          checked={c.enabled}
          disabled={toggle.isPending}
          label={<span className="sr-only">Send alerts to {c.name}</span>}
          onCheckedChange={(on) =>
            toggle.mutate(on, { onSuccess: () => void toast.success(on ? `${c.name} is on` : `${c.name} is off`), onError: fail("The channel was not changed") })
          }
        />
      </div>
      <p className="text-body-sm text-text-2">
        {labels.length === categories.length ? "Every alert" : labels.length ? labels.join(", ") : "No alerts chosen"}
        {c.ignore_quiet ? ". Also in quiet hours" : ""}
      </p>
      {c.problem ? (
        <p className="flex items-start gap-1.5 text-body-sm text-text">
          <TriangleAlert aria-hidden className="mt-0.5 size-3.5 shrink-0 text-medium" />
          <span className="min-w-0 break-words">{c.problem}</span>
        </p>
      ) : null}
      {c.last_delivery ? (
        <p className="flex items-start gap-1.5 text-label font-normal text-text-2">
          {c.last_delivery.ok ? (
            <CheckCircle2 aria-hidden className="mt-0.5 size-3.5 shrink-0 text-success" />
          ) : (
            <TriangleAlert aria-hidden className="mt-0.5 size-3.5 shrink-0 text-critical" />
          )}
          <span className="min-w-0 break-words">
            {c.last_delivery.ok ? "Last message accepted" : "Last message failed"} {relativeTime(c.last_delivery.at)}: {alertWords(c.last_delivery.event_type)}
            {c.last_delivery.error ? `. ${sentence(c.last_delivery.error)}` : ""}
          </span>
        </p>
      ) : null}
      <div className="flex flex-wrap gap-1">
        <Button
          size="sm"
          variant="ghost"
          icon={<Send aria-hidden />}
          aria-label={`Send a test to ${c.name}`}
          loading={test.isPending}
          loadingLabel="Sending"
          onClick={() =>
            test.mutate(c.id, {
              onSuccess: (r) =>
                void (r.ok ? toast.success(`Test sent to ${c.name}`, { description: r.message }) : toast.error(`The test to ${c.name} failed`, { description: r.message })),
              onError: fail("The test was not sent"),
            })
          }
        >
          Send a test
        </Button>
        <Button size="sm" variant="ghost" icon={<Pencil aria-hidden />} aria-label={`Change ${c.name}`} onClick={onEdit}>
          Change
        </Button>
        {c.from_file ? (
          <span className="self-center text-label font-normal text-text-2">Named in Kestiro&apos;s settings file</span>
        ) : (
          <Button size="sm" variant="ghost" icon={<Trash2 aria-hidden />} aria-label={`Remove ${c.name}`} onClick={() => setConfirm(true)}>
            Remove
          </Button>
        )}
      </div>
      <ConfirmDialog
        open={confirm}
        onOpenChange={setConfirm}
        title={`Remove ${c.name}?`}
        description="It gets no more alerts, and its secrets are deleted from this computer."
        confirmLabel="Remove"
        onConfirm={async () => {
          try {
            await remove.mutateAsync(c.id);
            toast.success(`Removed ${c.name}`);
          } catch (e) {
            fail("The channel was not removed")(e);
          }
        }}
      />
    </li>
  );
}

const securityOptions = [
  { value: "starttls", label: "STARTTLS (usually port 587)" },
  { value: "tls", label: "TLS from the start (usually port 465)" },
];

const split = (s: string) =>
  s
    .split(/[\s,;]+/)
    .map((x) => x.trim())
    .filter(Boolean);

function ChannelForm({ channel, categories, onDone }: { channel?: AlertChannel; categories: AlertCategory[]; onDone: (signingSecret?: string) => void }) {
  const toast = useToast();
  const save = useAlertAction((b: ChannelInput) => (channel ? alertEndpoints.change(channel.id, b) : alertEndpoints.add(b)));
  const [kind, setKind] = React.useState<ChannelKind>(channel?.kind ?? "slack");
  const [set, setSet] = React.useState<ChannelSettings>(channel?.settings ?? { security: "starttls", port: 587 });
  const [to, setTo] = React.useState((channel?.settings.to ?? []).join(", "));
  const [secrets, setSecrets] = React.useState<Record<string, string>>({});
  const [cats, setCats] = React.useState<string[]>(channel?.categories ?? categories.filter((c) => c.default).map((c) => c.id));
  const [quiet, setQuiet] = React.useState(channel?.ignore_quiet ?? false);
  const [error, setError] = React.useState<{ title: string; detail?: string } | null>(null);
  const k = kindOf(kind);
  const put = (p: Partial<ChannelSettings>) => setSet((s) => ({ ...s, ...p }));

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const settings: ChannelSettings = { label: set.label?.trim() || undefined, env: set.env };
    if (kind === "email") Object.assign(settings, { host: set.host, port: set.port, security: set.security ?? "starttls", username: set.username, from: set.from, to: split(to) });
    if (kind === "webhook") settings.url = set.url;
    if (kind === "slack-app") settings.slack_channel = set.slack_channel;
    const given = Object.fromEntries(Object.entries(secrets).filter(([n, v]) => v.trim() !== "" && k.asks.some((a) => a.name === n)));
    try {
      const r = await save.mutateAsync({
        kind: channel ? undefined : kind,
        categories: cats,
        ignore_quiet: quiet,
        settings,
        secrets: Object.keys(given).length ? given : undefined,
      });
      toast.success(channel ? `Saved ${r.channel.name}` : `Added ${r.channel.name}`, { description: channel ? undefined : "Send a test to see that it arrives." });
      onDone(r.signing_secret);
    } catch (err) {
      setError(describeError(err));
    }
  };

  return (
    <form className="flex flex-col gap-5" onSubmit={submit} aria-label="Alert channel" autoComplete="off">
      {channel ? null : (
        <Field label="Kind" description={k.description}>
          <Select options={kinds.map(({ value, label }) => ({ value, label }))} value={kind} onValueChange={(v) => setKind((v ?? "slack") as ChannelKind)} searchable={false} />
        </Field>
      )}
      <Field label="Name" optional description={channel ? undefined : `Tells two ${k.label} channels apart, for example "On call".`}>
        <Input value={set.label ?? ""} maxLength={60} onChange={(e) => put({ label: e.target.value })} />
      </Field>
      {kind === "slack-app" ? (
        <Field label="Slack channel" description="Invite the app to it first." required>
          <Input value={set.slack_channel ?? ""} placeholder="#security" onChange={(e) => put({ slack_channel: e.target.value })} />
        </Field>
      ) : null}
      {kind === "webhook" ? (
        <Field label="Address" description="An https address of your own service." required>
          <Input mono value={set.url ?? ""} placeholder="https://example.com/kestiro" onChange={(e) => put({ url: e.target.value })} />
        </Field>
      ) : null}
      {kind === "email" ? (
        <>
          <div className="grid gap-4 sm:grid-cols-[minmax(0,1fr)_120px]">
            <Field label="Mail server" required>
              <Input mono value={set.host ?? ""} placeholder="smtp.example.com" onChange={(e) => put({ host: e.target.value })} />
            </Field>
            <Field label="Port" required>
              <Input type="number" min={1} max={65535} value={set.port ? String(set.port) : ""} onChange={(e) => put({ port: Number(e.target.value) || undefined })} />
            </Field>
          </div>
          <Field label="Encryption">
            <Select options={securityOptions} value={set.security ?? "starttls"} onValueChange={(v) => put({ security: v ?? "starttls" })} />
          </Field>
          <Field label="User name" optional>
            <Input value={set.username ?? ""} onChange={(e) => put({ username: e.target.value })} />
          </Field>
          <Field label="From" required>
            <Input value={set.from ?? ""} placeholder="kestiro@example.com" onChange={(e) => put({ from: e.target.value })} />
          </Field>
          <Field label="To" description="One or more addresses, with commas between them." required>
            <Input value={to} placeholder="security@example.com" onChange={(e) => setTo(e.target.value)} />
          </Field>
        </>
      ) : null}
      {k.asks.map((a) =>
        set.env?.[a.name] ? (
          <p key={a.name} className="text-body-sm text-text-2">
            {a.label}: read from the environment variable <span className="font-mono text-[12px] text-text">{set.env[a.name]}</span>.
          </p>
        ) : (
          <Field
            key={a.name}
            label={a.label}
            optional={a.optional}
            required={!a.optional && !channel}
            description={channel ? `${a.help} Leave it empty to keep the one you have.` : a.help}
          >
            <Input type="password" mono autoComplete="off" value={secrets[a.name] ?? ""} onChange={(e) => setSecrets((s) => ({ ...s, [a.name]: e.target.value }))} />
          </Field>
        ),
      )}
      {kind === "slack-app" ? (
        <p className="text-body-sm text-text-2">
          Only people you list under &quot;Who may answer&quot; can use the buttons. Actions that need your fingerprint or passphrase can be denied in Slack, and approved only here.
        </p>
      ) : null}
      <fieldset className="flex flex-col gap-2.5">
        <legend className="mb-2 text-label font-semibold text-text">Tell this channel about</legend>
        {categories.map((c) => (
          <Checkbox
            key={c.id}
            checked={cats.includes(c.id)}
            label={c.label}
            description={c.about}
            onCheckedChange={(on) => setCats((l) => (on ? [...l, c.id] : l.filter((x) => x !== c.id)))}
          />
        ))}
      </fieldset>
      <Switch
        checked={quiet}
        onCheckedChange={setQuiet}
        label="Send during quiet hours too"
        description="Approvals and other urgent alerts are sent then anyway, unless your rules hold them back."
      />
      {error ? (
        <Banner tone="danger" title={error.title} role="alert">
          {error.detail}
        </Banner>
      ) : null}
      <div className="flex justify-end gap-2">
        <Button type="button" variant="ghost" onClick={() => onDone()}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" loading={save.isPending} loadingLabel="Saving">
          {channel ? "Save" : "Add channel"}
        </Button>
      </div>
    </form>
  );
}

/* ------------------------------------------------------------ people */

function People({ people }: { people: Approver[] }) {
  const toast = useToast();
  const fail = useFail();
  const save = useAlertAction(alertEndpoints.savePerson);
  const remove = useAlertAction(alertEndpoints.removePerson);
  const [editing, setEditing] = React.useState<Approver | null>(null);
  const [removing, setRemoving] = React.useState<Approver | null>(null);
  const isNew = !!editing && !people.some((p) => p.name === editing.name);
  return (
    <Card as="section" aria-labelledby="alerts-people">
      <CardHeader
        className="mb-4"
        title={<span id="alerts-people">Who may answer</span>}
        level={2}
        description="These people are told by email or mentioned in Slack when an action waits, and may answer from Slack. You can always answer here."
        actions={
          <Button variant="secondary" icon={<UserPlus aria-hidden />} onClick={() => setEditing({ name: "", roles: [] })}>
            Add a person
          </Button>
        }
      />
      {people.length === 0 ? (
        <p className="text-body-sm text-text-2">Nobody yet, so only you can answer, in this console or in the terminal.</p>
      ) : (
        <ul aria-label="People who may answer" className="flex flex-col divide-y divide-border-1 rounded-control border border-border-1">
          {people.map((p) => (
            <li key={p.name} className="flex flex-wrap items-center gap-2 px-3 py-2.5">
              <div className="min-w-0 flex-1">
                <p className="text-body break-words text-text">{p.name}</p>
                <p className="text-body-sm break-words text-text-2">
                  {[p.email, p.slack_user ? `Slack ${p.slack_user}` : null, p.roles.length ? `answers for ${p.roles.join(", ")}` : null].filter(Boolean).join(" · ") ||
                    "No address, so nobody tells them"}
                </p>
              </div>
              <Button size="sm" variant="ghost" icon={<Pencil aria-hidden />} aria-label={`Change ${p.name}`} onClick={() => setEditing(p)}>
                Change
              </Button>
              <Button size="sm" variant="ghost" icon={<Trash2 aria-hidden />} aria-label={`Remove ${p.name}`} onClick={() => setRemoving(p)}>
                Remove
              </Button>
            </li>
          ))}
        </ul>
      )}
      <Sheet open={!!editing} onOpenChange={(o) => (o ? null : setEditing(null))} title={isNew ? "Add a person" : `Change ${editing?.name ?? ""}`} width={480}>
        {editing ? (
          <PersonForm
            key={editing.name}
            person={editing}
            fresh={isNew}
            busy={save.isPending}
            onCancel={() => setEditing(null)}
            onSave={async (p) => {
              await save.mutateAsync(p);
              toast.success(`Saved ${p.name}`);
              setEditing(null);
            }}
          />
        ) : null}
      </Sheet>
      <ConfirmDialog
        open={!!removing}
        onOpenChange={(o) => (o ? null : setRemoving(null))}
        title={`Remove ${removing?.name ?? "this person"}?`}
        description="They are no longer told, and can no longer answer from Slack."
        confirmLabel="Remove"
        onConfirm={async () => {
          if (!removing) return;
          try {
            await remove.mutateAsync(removing.name);
            toast.success(`Removed ${removing.name}`);
          } catch (e) {
            fail("The person was not removed")(e);
          }
          setRemoving(null);
        }}
      />
    </Card>
  );
}

interface PersonFormProps {
  person: Approver;
  fresh: boolean;
  busy: boolean;
  onSave: (p: Approver) => Promise<void>;
  onCancel: () => void;
}

function PersonForm({ person, fresh, busy, onSave, onCancel }: PersonFormProps) {
  const [p, setP] = React.useState(person);
  const [roles, setRoles] = React.useState(person.roles.join(", "));
  const [error, setError] = React.useState<{ title: string; detail?: string } | null>(null);
  return (
    <form
      className="flex flex-col gap-4"
      aria-label="Person who may answer"
      onSubmit={async (e) => {
        e.preventDefault();
        setError(null);
        try {
          await onSave({ ...p, name: p.name.trim(), roles: split(roles) });
        } catch (err) {
          setError(describeError(err));
        }
      }}
    >
      <Field label="Name" required>
        <Input value={p.name} disabled={!fresh} maxLength={80} onChange={(e) => setP({ ...p, name: e.target.value })} />
      </Field>
      <Field label="Email" optional description="Approvals go to this address through your email channel.">
        <Input type="email" value={p.email ?? ""} onChange={(e) => setP({ ...p, email: e.target.value })} />
      </Field>
      <Field label="Slack member id" optional description="In Slack: their profile, More, Copy member ID.">
        <Input mono value={p.slack_user ?? ""} placeholder="U012AB3CD" onChange={(e) => setP({ ...p, slack_user: e.target.value })} />
      </Field>
      <Field label="Slack team id" optional description="Starts with T, in the address of Slack in a browser. Needed with the member id.">
        <Input mono value={p.slack_team ?? ""} placeholder="T012AB3CD" onChange={(e) => setP({ ...p, slack_team: e.target.value })} />
      </Field>
      <Field label="Roles" optional description="The approver names in your Guard policy, for example dba. Empty means this person can answer whatever names nobody.">
        <Input value={roles} onChange={(e) => setRoles(e.target.value)} />
      </Field>
      {error ? (
        <Banner tone="danger" title={error.title} role="alert">
          {error.detail}
        </Banner>
      ) : null}
      <div className="flex justify-end gap-2">
        <Button type="button" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" loading={busy} disabled={!p.name.trim()}>
          Save
        </Button>
      </div>
    </form>
  );
}

/* ------------------------------------------------------------ rules */

const whole = (s: string) => Math.max(0, Math.round(Number(s) || 0));

function Rules({ rules }: { rules: AlertRules }) {
  const toast = useToast();
  const save = useAlertAction(alertEndpoints.rules);
  const [r, setR] = React.useState(rules);
  const [error, setError] = React.useState<{ title: string; detail?: string } | null>(null);
  const quiet = (p: Partial<AlertRules["quiet"]>) => setR((x) => ({ ...x, quiet: { ...x.quiet, ...p } }));
  const due = (p: Partial<AlertRules["due_days"]>) => setR((x) => ({ ...x, due_days: { ...x.due_days, ...p } }));
  const dirty = JSON.stringify(r) !== JSON.stringify(rules);
  return (
    <Card as="section" aria-labelledby="alerts-rules">
      <CardHeader className="mb-4" title={<span id="alerts-rules">When alerts are sent</span>} level={2} description="These rules apply to every channel." />
      <form
        className="flex flex-col gap-5"
        aria-label="When alerts are sent"
        onSubmit={async (e) => {
          e.preventDefault();
          setError(null);
          try {
            setR(await save.mutateAsync(r));
            toast.success("Saved when alerts are sent");
          } catch (err) {
            setError(describeError(err));
          }
        }}
      >
        <Switch
          checked={r.quiet.enabled}
          onCheckedChange={(v) => quiet({ enabled: v })}
          label="Quiet hours"
          description="Alerts that are not urgent wait until the quiet hours end."
        />
        {r.quiet.enabled ? (
          <>
            <div className="grid gap-4 sm:grid-cols-3">
              <Field label="From">
                <Input type="time" value={r.quiet.from} onChange={(e) => quiet({ from: e.target.value })} />
              </Field>
              <Field label="To">
                <Input type="time" value={r.quiet.to} onChange={(e) => quiet({ to: e.target.value })} />
              </Field>
              <Field label="Time zone" optional>
                <Input value={r.quiet.zone ?? ""} placeholder="This computer's" onChange={(e) => quiet({ zone: e.target.value })} />
              </Field>
            </div>
            <Checkbox
              checked={r.quiet.hold_urgent}
              onCheckedChange={(v) => quiet({ hold_urgent: v })}
              label="Hold back urgent alerts too"
              description="An approval may then time out and be denied before anyone hears of it."
            />
          </>
        ) : null}
        <div className="grid gap-4 sm:grid-cols-3">
          <Field label="Collect alerts for, seconds" description="Alerts close together arrive as one message.">
            <Input type="number" min={0} value={String(r.group_seconds)} onChange={(e) => setR({ ...r, group_seconds: whole(e.target.value) })} />
          </Field>
          <Field label="Most messages a minute" description="The rest arrive together.">
            <Input type="number" min={1} value={String(r.max_per_minute)} onChange={(e) => setR({ ...r, max_per_minute: whole(e.target.value) })} />
          </Field>
          <Field label="Remind before the time runs out, minutes" description="0 sends no reminder.">
            <Input type="number" min={0} value={String(r.reminder_minutes)} onChange={(e) => setR({ ...r, reminder_minutes: whole(e.target.value) })} />
          </Field>
        </div>
        <fieldset>
          <legend className="mb-1 text-label font-semibold text-text">Days to fix a finding</legend>
          <p className="mb-3 text-body-sm text-text-2">Kestiro reminds you when 80% of the time is used. 0 sets no due date.</p>
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            {(["critical", "high", "medium", "low"] as const).map((s) => (
              <Field key={s} label={s[0]!.toUpperCase() + s.slice(1)}>
                <Input type="number" min={0} value={String(r.due_days[s])} onChange={(e) => due({ [s]: whole(e.target.value) })} />
              </Field>
            ))}
          </div>
        </fieldset>
        <Field label="Address for links" optional description="Where your team opens Kestiro. Without it, links open the console on this computer.">
          <Input mono value={r.console_url ?? ""} placeholder="https://kestiro.example.com" onChange={(e) => setR({ ...r, console_url: e.target.value })} />
        </Field>
        {error ? (
          <Banner tone="danger" title={error.title} role="alert">
            {error.detail}
          </Banner>
        ) : null}
        <Button type="submit" variant="primary" className="self-start" loading={save.isPending} disabled={!dirty}>
          Save
        </Button>
      </form>
    </Card>
  );
}

/* ------------------------------------------------------------ sent */

/** One alert to one channel, and what became of it. */
export function SentRow({ s }: { s: AlertSent }) {
  const Icon = s.waiting ? Clock3 : s.ok ? CheckCircle2 : CircleSlash;
  const state = s.waiting ? (s.attempts > 0 ? "Trying again" : "Not sent yet") : s.ok ? "Accepted" : "Failed";
  return (
    <li className="flex items-start gap-2 py-2">
      <Icon aria-hidden className={`mt-0.5 size-4 shrink-0 ${s.waiting ? "text-text-2" : s.ok ? "text-success" : "text-critical"}`} />
      <div className="min-w-0 flex-1 text-body-sm">
        <p className="break-words text-text">
          {alertWords(s.event_type)} <span className="text-text-2">to {s.channel_name}</span>
        </p>
        <p className="break-words text-label font-normal text-text-2">
          {state}, {absoluteTime(s.at)}
          {s.error ? `. ${sentence(s.error)}` : ""}
        </p>
      </div>
    </li>
  );
}

function Sent({ waiting }: { waiting: number }) {
  const q = useAlertsSent();
  return (
    <Card as="section" aria-labelledby="alerts-sent">
      <CardHeader className="mb-4" title={<span id="alerts-sent">Last messages</span>} level={2} description={waiting > 0 ? `${plural(waiting, "alert")} still to be sent.` : undefined} />
      <QueryState
        query={{ ...q, data: q.data?.items }}
        loadingLabel="Loading the last messages"
        errorTitle="Could not load the last messages"
        what="messages"
        isEmpty={(xs) => xs.length === 0}
        empty={<p className="text-body-sm text-text-2">No message was sent yet.</p>}
      >
        {(xs) => (
          <div
            role="group"
            aria-label="Last messages, scrollable"
            tabIndex={0}
            className="max-h-[360px] overflow-y-auto rounded-control focus-visible:outline-2 focus-visible:outline-focus"
          >
            <ul aria-label="Last messages" className="divide-y divide-border-1">
              {xs.map((s, i) => (
                <SentRow key={`${s.at}-${s.channel}-${i}`} s={s} />
              ))}
            </ul>
          </div>
        )}
      </QueryState>
    </Card>
  );
}
