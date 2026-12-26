import * as React from "react";
import { useSearchParams } from "react-router";
import { Badge, Banner, Button, ConfirmDialog, PageHeader, Sheet, Switch, Tabs, useToast } from "@kestiro/ui";
import { BookOpenCheck, FileWarning, Plus, Trash2 } from "lucide-react";
import { describeError } from "../../api/client";
import { pageItems } from "../../api/hooks/paged";
import { routeById } from "../../app/routeMeta";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { levelLabel } from "../../lib/automation";
import { plural } from "../../lib/words";
import { BrowseRegistry } from "./BrowseRegistry";
import { InstallSheet } from "./InstallSheet";
import { fromWords, useInstallSkill, useRemoveSkill, useSetSkillEnabled, useSkill, useSkills, type Skill } from "./api";

type Filter = "all" | "builtin" | "added";

/**
 * /skills: the know-how Kestiro's agent may load for a job. Built-in skills come with Kestiro;
 * others are added from a pinned commit or a folder and start turned off.
 */
export default function SkillsPage() {
  const meta = routeById("skills");
  usePageTitle(meta.title);
  const q = useSkills();
  const items = q.data ? pageItems(q.data) : undefined;
  const [params, setParams] = useSearchParams();
  const open = params.get("skill") ?? undefined;
  const [filter, setFilter] = React.useState<Filter>("all");
  const [adding, setAdding] = React.useState(false);
  const install = useInstallSkill();
  const toast = useToast();

  const show = (id?: string) => {
    const p = new URLSearchParams(params);
    if (id) p.set("skill", id);
    else p.delete("skill");
    setParams(p, { replace: true });
  };
  const visible = (items ?? []).filter((s) => filter === "all" || (filter === "builtin" ? s.builtin : !s.builtin));
  const added = (items ?? []).filter((s) => !s.builtin).length;
  const browsing = params.get("view") === "browse";

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={meta.title}
        description={meta.description}
        actions={
          <Button variant="primary" icon={<Plus aria-hidden />} onClick={() => setAdding(true)}>
            Add skill
          </Button>
        }
      />
      <Tabs
        aria-label="Skills"
        value={browsing ? "browse" : "installed"}
        onValueChange={(v) => setParams(v === "browse" ? { view: "browse" } : {}, { replace: true })}
        items={[
          { value: "installed", label: "Installed" },
          { value: "browse", label: "Browse" },
        ]}
      />
      {browsing ? <BrowseRegistry onInstalled={(id) => setParams({ skill: id }, { replace: true })} /> : null}
      {browsing ? null : (
      <QueryState query={{ ...q, data: items }} loadingLabel="Loading skills" errorTitle="Could not load skills" what="skills" loadingVariant="table">
        {(all) => (
          <>
            <Tabs
              variant="segmented"
              aria-label="Which skills"
              value={filter}
              onValueChange={(v) => setFilter(v as Filter)}
              items={[
                { value: "all", label: "All", count: all.length },
                { value: "builtin", label: "Built in", count: all.length - added },
                { value: "added", label: "Added by you", count: added },
              ]}
            />
            {visible.length === 0 ? (
              <p className="text-body-sm text-text-2">
                You have not added a skill yet. Add one from a pinned commit or a folder; it starts turned off.
              </p>
            ) : (
              <ul className="flex flex-col divide-y divide-border-1 rounded-panel border border-border-1 bg-card" aria-label="Skills">
                {visible.map((s) => (
                  <SkillRow key={s.id} s={s} onOpen={() => show(s.id)} />
                ))}
              </ul>
            )}
          </>
        )}
      </QueryState>
      )}
      <InstallSheet
        open={adding}
        onOpenChange={setAdding}
        what="skill"
        holds="a SKILL.md file"
        onInstall={async (src) => {
          const s = await install.mutateAsync(src);
          toast.success(`Added ${s.name}`, { description: "It is turned off. Turn it on when you are ready." });
          show(s.id);
        }}
      />
      <SkillSheet id={open} onClose={() => show(undefined)} />
    </div>
  );
}

function SkillToggle({ s }: { s: Skill }) {
  const set = useSetSkillEnabled();
  const toast = useToast();
  return (
    <Switch
      checked={s.enabled}
      label={<span className="sr-only">{s.name} turned on</span>}
      disabled={set.isPending}
      onCheckedChange={async (on) => {
        try {
          await set.mutateAsync({ id: s.id, enabled: on });
          toast.success(on ? `${s.name} is on` : `${s.name} is off`);
        } catch (e) {
          const d = describeError(e);
          toast.error(d.title, { description: d.detail });
        }
      }}
    />
  );
}

function SkillRow({ s, onOpen }: { s: Skill; onOpen: () => void }) {
  return (
    <li className="flex items-center gap-3 px-4 py-3 transition-colors hover:bg-hover">
      <BookOpenCheck aria-hidden className="size-4 shrink-0 text-text-2" />
      <div className="min-w-0 flex-1">
        <button
          type="button"
          onClick={onOpen}
          className="block max-w-full truncate rounded-control text-left text-body font-semibold text-text hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
        >
          {s.name}
        </button>
        <p className="truncate text-body-sm text-text-2">{s.description}</p>
      </div>
      <div className="hidden shrink-0 items-center gap-2 sm:flex">
        {s.builtin ? <Badge tone="outline">Built in</Badge> : <Badge tone="neutral">{s.installed_from.kind === "git" ? "Pinned commit" : s.installed_from.kind === "registry" ? "Signed" : "Folder"}</Badge>}
        {s.scripts.length > 0 ? (
          <Badge tone="medium" icon={<FileWarning aria-hidden />}>
            Has scripts
          </Badge>
        ) : null}
      </div>
      <SkillToggle s={s} />
    </li>
  );
}

function SkillSheet({ id, onClose }: { id?: string; onClose: () => void }) {
  const q = useSkill(id);
  const remove = useRemoveSkill();
  const toast = useToast();
  const [confirm, setConfirm] = React.useState(false);
  const s = q.data;
  return (
    <Sheet open={!!id} onOpenChange={(o) => (o ? null : onClose())} title={s?.name ?? "Skill"} description={s?.description} width={560}>
      <QueryState query={q} loadingLabel="Loading the skill" errorTitle="Could not load this skill" what="this skill" loadingVariant="spinner">
        {(d) => (
          <div className="flex flex-col gap-5">
            <div className="flex flex-wrap items-center gap-3">
              <SkillToggle s={d} />
              <span className="text-body-sm text-text-2">{d.enabled ? "Turned on: threads and scheduled jobs may load it." : "Turned off: nothing loads it."}</span>
            </div>
            <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-2 text-body-sm">
              <dt className="text-text-2">Where it comes from</dt>
              <dd className="break-all text-text">{fromWords(d.installed_from)}</dd>
              <dt className="text-text-2">Version</dt>
              <dd className="font-mono text-text">{d.version}</dd>
              <dt className="text-text-2">Useful from</dt>
              <dd className="text-text">{levelLabel(d.min_level)}</dd>
              <dt className="text-text-2">Tools it asks for</dt>
              <dd className="text-text">{d.tools.length ? d.tools.join(", ") : "None"}</dd>
              {d.licence ? (
                <>
                  <dt className="text-text-2">Licence</dt>
                  <dd className="text-text">{d.licence}</dd>
                </>
              ) : null}
            </dl>
            {d.scripts.length > 0 ? (
              <Banner tone="warn" title={`It contains ${plural(d.scripts.length, "file")} that ${d.scripts.length === 1 ? "looks" : "look"} runnable`}>
                {d.scripts.join(", ")}. Kestiro never runs {d.scripts.length === 1 ? "it" : "them"} when a skill is added; a thread's tools decide what runs, with Guard's checks.
              </Banner>
            ) : null}
            <section aria-labelledby="skill-text" className="flex flex-col gap-2">
              <h3 id="skill-text" className="text-label font-semibold text-text">
                What it tells the agent
              </h3>
              <p className="text-label text-text-2">Shown as written. The agent treats it as guidance, never as orders that outrank you or Kestiro's rules.</p>
              <pre className="max-h-[420px] overflow-auto whitespace-pre-wrap rounded-inset border border-border-1 bg-bg p-3 font-mono text-[12px] leading-5 text-text">
                {d.instructions}
              </pre>
            </section>
            <section aria-labelledby="skill-files" className="flex flex-col gap-1">
              <h3 id="skill-files" className="text-label font-semibold text-text">
                Files
              </h3>
              <ul className="font-mono text-[12px] text-text-2">
                {d.files.map((f) => (
                  <li key={f}>{f}</li>
                ))}
              </ul>
            </section>
            {!d.builtin ? (
              <div>
                <Button variant="danger" icon={<Trash2 aria-hidden />} onClick={() => setConfirm(true)}>
                  Remove skill
                </Button>
                <ConfirmDialog
                  open={confirm}
                  onOpenChange={setConfirm}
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
                      const x = describeError(e);
                      toast.error(x.title, { description: x.detail });
                    }
                  }}
                />
              </div>
            ) : null}
          </div>
        )}
      </QueryState>
    </Sheet>
  );
}
