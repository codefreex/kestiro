import * as React from "react";
import { Badge, Banner, Button, Card, ConfirmDialog, EmptyState, Field, Input, Select, Sheet, Textarea, useToast } from "@kestiro/ui";
import { BadgeCheck, Library, Plus, Trash2 } from "lucide-react";
import { describeError } from "../../api/client";
import { QueryState } from "../../components/States";
import { automationLevels, levelLabel } from "../../lib/automation";
import { absoluteTime } from "../../lib/format";
import { plural } from "../../lib/words";
import { registryEndpoints, useRegistries, useRegistryAction, useRegistryItems, useRegistryReview, type Registry, type RegistryItem } from "./registryApi";

/**
 * Skills and Guard policies from signed registries. Nothing is offered until enough of the
 * maintainers a person trusts signed the list, and only the exact content that was looked at is
 * installed.
 */
export function BrowseRegistry({ onInstalled }: { onInstalled: (skill: string) => void }) {
  const q = useRegistries();
  const [name, setName] = React.useState<string | null>(null);
  const [adding, setAdding] = React.useState(false);
  return (
    <QueryState query={{ ...q, data: q.data?.items }} loadingLabel="Loading registries" errorTitle="Could not load registries" what="registries">
      {(all) => {
        const reg = all.find((r) => r.name === name) ?? all.find((r) => r.ready) ?? all[0];
        return (
          <div className="flex flex-col gap-4">
            <div className="flex flex-wrap items-center gap-2">
              <div className="w-full sm:w-72">
                <Select
                  aria-label="Registry"
                  searchable={false}
                  options={all.map((r) => ({ value: r.name, label: r.official ? "Kestiro" : r.name, description: r.location }))}
                  value={reg?.name ?? null}
                  onValueChange={setName}
                />
              </div>
              <Button variant="secondary" icon={<Plus aria-hidden />} onClick={() => setAdding(true)}>
                Add a registry
              </Button>
              {reg && !reg.official ? <RemoveRegistry reg={reg} onRemoved={() => setName(null)} /> : null}
            </div>
            {reg ? <RegistryItems key={reg.name} reg={reg} onInstalled={onInstalled} /> : null}
            <Sheet
              open={adding}
              onOpenChange={setAdding}
              title="Add a registry"
              description="Ask its maintainers for their public keys, and check them another way than the page you got them from."
              width={520}
            >
              <AddRegistry
                onCancel={() => setAdding(false)}
                onAdded={(r) => {
                  setAdding(false);
                  setName(r.name);
                }}
              />
            </Sheet>
          </div>
        );
      }}
    </QueryState>
  );
}

function RemoveRegistry({ reg, onRemoved }: { reg: Registry; onRemoved: () => void }) {
  const remove = useRegistryAction(registryEndpoints.remove);
  const toast = useToast();
  const [open, setOpen] = React.useState(false);
  return (
    <>
      <Button variant="ghost" icon={<Trash2 aria-hidden />} onClick={() => setOpen(true)}>
        Remove {reg.name}
      </Button>
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title={`Remove the registry ${reg.name}?`}
        description="What you installed from it stays. Kestiro no longer hears when its maintainers withdraw something."
        confirmLabel="Remove"
        onConfirm={async () => {
          try {
            await remove.mutateAsync(reg.name);
            toast.success(`Removed ${reg.name}`);
            onRemoved();
          } catch (e) {
            const d = describeError(e);
            toast.error(d.title, { description: d.detail });
          }
        }}
      />
    </>
  );
}

function AddRegistry({ onAdded, onCancel }: { onAdded: (r: Registry) => void; onCancel: () => void }) {
  const add = useRegistryAction(registryEndpoints.add);
  const [name, setName] = React.useState("");
  const [location, setLocation] = React.useState("");
  const [keys, setKeys] = React.useState("");
  const [error, setError] = React.useState<{ title: string; detail?: string } | null>(null);
  const list = keys.split(/\s+/).filter(Boolean);
  return (
    <form
      className="flex flex-col gap-4"
      aria-label="Add a registry"
      onSubmit={async (e) => {
        e.preventDefault();
        setError(null);
        try {
          onAdded(await add.mutateAsync({ name: name.trim(), location: location.trim(), keys: list }));
        } catch (err) {
          setError(describeError(err));
        }
      }}
    >
      <Field label="Name" description="Your own short name for it." required>
        <Input value={name} maxLength={40} onChange={(e) => setName(e.target.value)} />
      </Field>
      <Field label="Address or folder" description="An https address, or a folder on this computer." required>
        <Input mono value={location} placeholder="https://skills.example.com/v1" onChange={(e) => setLocation(e.target.value)} />
      </Field>
      <Field label="Public keys you trust" description="One on each line. With two or more keys, two maintainers have to sign." required>
        <Textarea mono rows={4} value={keys} onChange={(e) => setKeys(e.target.value)} spellCheck={false} />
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
        <Button type="submit" variant="primary" loading={add.isPending} disabled={!name.trim() || !location.trim() || list.length === 0}>
          Add registry
        </Button>
      </div>
    </form>
  );
}

const kindWords: Record<string, string> = { skill: "Skill", guard_policy: "Guard policy" };

function RegistryItems({ reg, onInstalled }: { reg: Registry; onInstalled: (skill: string) => void }) {
  const q = useRegistryItems(reg.ready ? reg.name : undefined);
  const [open, setOpen] = React.useState<RegistryItem | null>(null);
  if (!reg.ready) {
    return (
      <EmptyState
        icon={<Library />}
        title={reg.official ? "Kestiro's own registry is not open yet" : "This registry has too few keys"}
        description={
          reg.official
            ? "This version of Kestiro does not hold its maintainers' keys yet, so nothing from it can be checked or installed. You can add a registry of your own."
            : `${reg.need} trusted maintainers have to sign, and only ${plural(reg.keys.length, "key")} ${reg.keys.length === 1 ? "is" : "are"} known. Remove it and add it again with their keys.`
        }
        command="kestiro skills registry add"
      />
    );
  }
  return (
    <QueryState query={q} loadingLabel="Checking the signatures" errorTitle="Nothing from this registry is offered" what="this registry" loadingVariant="table">
      {(d) => (
        <>
          {d.withdrawn.length > 0 ? (
            <Banner tone="warn" title={`${plural(d.withdrawn.length, "installed skill")} withdrawn by the maintainers, and turned off`}>
              {d.withdrawn.map((w) => `${w.id}: ${w.reason}`).join(". ")}
            </Banner>
          ) : null}
          <p className="flex items-center gap-1.5 text-body-sm text-text-2">
            <BadgeCheck aria-hidden className="size-4 shrink-0 text-success" />
            Signature checked: signed by {plural(d.signed_by.length, "maintainer")} you trust. The list is good until {absoluteTime(d.expires_at)}.
          </p>
          {d.items.length === 0 ? (
            <p className="text-body-sm text-text-2">This registry is empty.</p>
          ) : (
            <ul aria-label="Offered by this registry" className="flex flex-col divide-y divide-border-1 rounded-panel border border-border-1 bg-card">
              {d.items.map((it) => (
                <li key={`${it.kind}/${it.id}`} className="flex flex-wrap items-center gap-3 px-4 py-3">
                  <div className="min-w-0 flex-1 basis-60">
                    <p className="text-body font-semibold break-words text-text">{it.name}</p>
                    <p className="text-body-sm break-words text-text-2">{it.description}</p>
                  </div>
                  <Badge tone="outline">{kindWords[it.kind] ?? it.kind}</Badge>
                  {it.installed ? <Badge tone={it.up_to_date || it.kind !== "skill" ? "success" : "medium"}>{it.up_to_date || it.kind !== "skill" ? "Installed" : "Update"}</Badge> : null}
                  {it.blocked ? <Badge tone="neutral">Name in use</Badge> : null}
                  <Button size="sm" variant="secondary" aria-label={`Look at ${it.name}`} onClick={() => setOpen(it)}>
                    Look at it
                  </Button>
                </li>
              ))}
            </ul>
          )}
          <Sheet open={!!open} onOpenChange={(o) => (o ? null : setOpen(null))} title={open?.name ?? "Review"} description={open?.description} width={600}>
            {open ? (
              <Review
                reg={reg}
                item={open}
                onClose={() => setOpen(null)}
                onInstalled={(skill) => {
                  setOpen(null);
                  if (skill) onInstalled(skill);
                }}
              />
            ) : null}
          </Sheet>
        </>
      )}
    </QueryState>
  );
}

/** "Suggest" for "suggest", as the skill file writes it. */
function minLevelWords(v?: string): string {
  const l = automationLevels.find((x) => String(x.level) === v || x.label.toLowerCase() === (v ?? "").replace(/_/g, " ").toLowerCase());
  return l ? levelLabel(l.level) : v ? v.replace(/_/g, " ") : "Any level";
}

const changeWords: Record<string, string> = { added: "New", changed: "Changed", removed: "Removed" };

function Review({ reg, item, onInstalled, onClose }: { reg: Registry; item: RegistryItem; onInstalled: (skill?: string) => void; onClose: () => void }) {
  const q = useRegistryReview(reg.name, item);
  const install = useRegistryAction(registryEndpoints.install);
  const toast = useToast();
  const [error, setError] = React.useState<{ title: string; detail?: string } | null>(null);
  return (
    <QueryState query={q} loadingLabel="Checking its content" errorTitle="This cannot be installed" what="this" loadingVariant="spinner">
      {(d) => {
        const it = d.item;
        const update = it.kind === "skill" && !!it.installed && !it.up_to_date;
        const again = it.kind === "skill" && it.up_to_date;
        return (
          <div className="flex flex-col gap-5">
            <Banner tone="success" title="Signature checked">
              Signed by {plural(d.signed_by.length, "maintainer")} you trust. The content matches what they signed.
            </Banner>
            <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-2 text-body-sm">
              <dt className="text-text-2">Version</dt>
              <dd className="font-mono text-text">{it.version}</dd>
              {update ? (
                <>
                  <dt className="text-text-2">You have</dt>
                  <dd className="font-mono break-all text-text">{it.installed}</dd>
                </>
              ) : null}
              {it.kind === "skill" ? (
                <>
                  <dt className="text-text-2">Tools it asks for</dt>
                  <dd className="text-text">{it.tools.length ? it.tools.join(", ") : "None"}</dd>
                  <dt className="text-text-2">Useful from</dt>
                  <dd className="text-text">{minLevelWords(it.min_level)}</dd>
                </>
              ) : null}
              {it.licence ? (
                <>
                  <dt className="text-text-2">Licence</dt>
                  <dd className="text-text">{it.licence}</dd>
                </>
              ) : null}
            </dl>
            {it.blocked ? (
              <Banner tone="warn" title="It cannot be installed">
                {it.blocked}
              </Banner>
            ) : null}
            {update && d.new_tools.length > 0 ? (
              <Banner tone="warn" title="It asks for more than the version you have">
                {d.new_tools.join(", ")}
              </Banner>
            ) : null}
            {d.scripts.length > 0 ? (
              <Banner tone="warn" title={`It contains ${plural(d.scripts.length, "file")} that ${d.scripts.length === 1 ? "looks" : "look"} runnable`}>
                {d.scripts.join(", ")}. Kestiro does not run {d.scripts.length === 1 ? "it" : "them"} on install.
              </Banner>
            ) : null}
            {update && d.changes.length > 0 ? (
              <section aria-labelledby="registry-changes" className="flex flex-col gap-1">
                <h3 id="registry-changes" className="text-label font-semibold text-text">
                  What changes
                </h3>
                <ul className="text-body-sm text-text">
                  {d.changes.map((c) => (
                    <li key={c.path} className="flex gap-2">
                      <span className="w-20 shrink-0 text-text-2">{changeWords[c.state] ?? c.state}</span>
                      <span className="min-w-0 font-mono text-[12px] break-all">{c.path}</span>
                    </li>
                  ))}
                </ul>
              </section>
            ) : null}
            <div className="flex flex-col gap-2">
              <h3 id="registry-text" className="text-label font-semibold text-text">
                {it.kind === "skill" ? "What it tells the agent" : "Its rules"}
              </h3>
              <pre
                tabIndex={0}
                aria-labelledby="registry-text"
                role="region"
                className="max-h-[360px] overflow-auto rounded-inset border border-border-1 bg-bg p-3 font-mono text-[12px] leading-5 whitespace-pre-wrap text-text"
              >
                {d.text}
              </pre>
            </div>
            {error ? (
              <Banner tone="danger" title={error.title} role="alert">
                {error.detail}
              </Banner>
            ) : null}
            {it.blocked ? null : (
              <Card padding="sm">
                <p className="text-body-sm text-text-2">
                  {it.kind === "skill"
                    ? "It is turned off after the install. Scheduled jobs that use an older version pause until you review them again."
                    : "Nothing uses it until you choose it for a scheduled job."}
                </p>
              </Card>
            )}
            <div className="flex justify-end gap-2">
              <Button variant="ghost" onClick={onClose}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={install.isPending}
                loadingLabel="Installing"
                disabled={again || !!it.blocked}
                onClick={async () => {
                  setError(null);
                  try {
                    const r = await install.mutateAsync({ registry: reg.name, kind: it.kind, id: it.id, version: it.version, digest: it.digest });
                    toast.success(`Installed ${it.name} ${it.version}`, { description: r.skill ? "It is turned off. Turn it on when you are ready." : "You can now choose it for a scheduled job." });
                    onInstalled(r.skill?.id);
                  } catch (e) {
                    setError(describeError(e));
                  }
                }}
              >
                {again ? "Installed" : update ? `Update to ${it.version}` : `Install ${it.version}`}
              </Button>
            </div>
          </div>
        );
      }}
    </QueryState>
  );
}
