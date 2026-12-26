import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Badge, Button, Card, ConfirmDialog, Dialog, EmptyState, Field, Input, PageHeader, Select, StatusPill, useToast } from "@kestiro/ui";
import { Brain, FileCode2, FolderPlus, RefreshCw, Search, ShieldAlert, Trash2 } from "lucide-react";
import { api, describeError } from "../../api/client";
import { pageItems, useProjects, useStatus, type Problem } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime, count } from "../../lib/format";
import { plural } from "../../lib/words";

interface KnowledgeSource {
  id: string;
  kind: "code" | "findings" | "documents";
  project_id: string;
  label: string;
  path?: string;
  status: "indexing" | "ready" | "failed";
  chunks: number;
  indexed_at?: string;
  created_at: string;
  error?: Problem;
}

interface SearchHit {
  citation_id: string;
  kind: string;
  label: string;
  path?: string;
  line_start?: number;
  snippet?: string;
  suspicious?: boolean;
}

const enc = encodeURIComponent;
const keys = { sources: (p: string) => ["knowledge", "sources", p] as const };
const kindWords: Record<KnowledgeSource["kind"], string> = { code: "Project code", findings: "Findings", documents: "Notes folder" };

function useSources(projectId: string | undefined) {
  return useQuery({
    queryKey: keys.sources(projectId ?? ""),
    queryFn: ({ signal }) => api.get<{ items: KnowledgeSource[] }>("knowledge/sources", projectId ? { project_id: projectId } : undefined, { signal }),
    enabled: !!projectId,
    refetchInterval: (q) => (q.state.data?.items.some((s) => s.status === "indexing") ? 2_000 : false),
  });
}

/** Memory: what threads can look up in this project, and a search to see what they would find. */
export default function MemoryPage() {
  usePageTitle("Memory");
  const toast = useToast();
  const qc = useQueryClient();
  const status = useStatus();
  const projects = useProjects();
  const list = pageItems(projects.data);
  const [chosen, setChosen] = React.useState<string | null>(null);
  const pid = chosen ?? status.data?.project?.id ?? list[0]?.id;
  const sources = useSources(pid);
  const [adding, setAdding] = React.useState(false);
  const [removing, setRemoving] = React.useState<KnowledgeSource | null>(null);
  const refresh = () => void qc.invalidateQueries({ queryKey: ["knowledge"] });
  const reindex = useMutation({ mutationFn: (id: string) => api.post<KnowledgeSource>(`knowledge/sources/${enc(id)}/reindex`), onSuccess: refresh });
  const remove = useMutation({ mutationFn: (id: string) => api.del(`knowledge/sources/${enc(id)}`), onSuccess: refresh });

  const doRemove = async () => {
    if (!removing) return;
    try {
      await remove.mutateAsync(removing.id);
      toast.show({ title: `Removed ${removing.label}`, description: "Threads no longer look it up. The folder itself is untouched." });
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: d.title, description: d.detail });
    }
  };

  return (
    <>
      <PageHeader
        title="Memory"
        description="What threads can look up: your project's code, its findings and folders of notes you add. Everything stays on this computer, with secrets removed before it is stored."
        actions={
          <Button icon={<FolderPlus />} onClick={() => setAdding(true)} disabled={!pid}>
            Add a notes folder
          </Button>
        }
      />
      <div className="flex max-w-[960px] flex-col gap-6">
        {list.length > 1 ? (
          <div className="w-64">
            <Select aria-label="Project" size="sm" value={pid ?? null} onValueChange={(v) => v && setChosen(v)} options={list.map((p) => ({ value: p.id, label: p.name, description: p.path }))} />
          </div>
        ) : null}
        <section aria-labelledby="mem-sources" className="flex flex-col gap-2">
          <h2 id="mem-sources" className="text-subheading text-text">
            Sources
          </h2>
          {!pid && !projects.isPending ? (
            <Card padding="none">
              <EmptyState icon={<Brain />} title="No project yet" description="Memory fills in when you add a project: run kestiro scan in your project folder." command="kestiro scan ." />
            </Card>
          ) : (
            <QueryState query={sources} loadingLabel="Loading memory" errorTitle="Could not load memory" what="memory" isEmpty={(d) => d.items.length === 0} empty={<Card padding="none"><EmptyState icon={<Brain />} title="Nothing indexed yet" description="The project's code and findings are indexed when the first thread starts." command="kestiro knowledge index" /></Card>}>
              {(d) => (
                <ul className="flex flex-col gap-2" aria-label="Sources">
                  {d.items.map((s) => (
                    <li key={s.id}>
                      <Card padding="sm" className="flex flex-wrap items-center gap-3">
                        <FileCode2 aria-hidden className="size-4 text-text-2" />
                        <div className="flex min-w-0 flex-1 flex-col">
                          <span className="truncate text-body text-text">{s.label}</span>
                          <span className="truncate text-label text-text-3">
                            {[s.label === kindWords[s.kind] ? "" : kindWords[s.kind], s.path, `${count(s.chunks)} ${s.chunks === 1 ? "part" : "parts"} indexed`, s.indexed_at ? `updated ${absoluteTime(s.indexed_at)}` : ""].filter(Boolean).join(" · ")}
                          </span>
                          {s.error ? <span className="text-label text-critical">{s.error.detail ?? s.error.title}</span> : null}
                        </div>
                        <StatusPill status={s.status === "ready" ? "done" : s.status === "failed" ? "failed" : "running"} thinking={s.status === "indexing"}>
                          {s.status === "ready" ? "Ready" : s.status === "failed" ? "Failed" : "Indexing"}
                        </StatusPill>
                        <Button size="sm" variant="ghost" icon={<RefreshCw />} loading={reindex.isPending && reindex.variables === s.id} onClick={() => reindex.mutate(s.id)}>
                          Update
                        </Button>
                        {s.kind === "documents" ? (
                          <Button size="sm" variant="ghost" icon={<Trash2 />} onClick={() => setRemoving(s)}>
                            Remove
                          </Button>
                        ) : null}
                      </Card>
                    </li>
                  ))}
                </ul>
              )}
            </QueryState>
          )}
        </section>
        {pid ? <TrySearch projectId={pid} /> : null}
      </div>
      <AddFolderDialog open={adding} onOpenChange={setAdding} projectId={pid} onAdded={refresh} />
      <ConfirmDialog
        open={!!removing}
        onOpenChange={(o) => !o && setRemoving(null)}
        title={`Remove ${removing?.label ?? "this folder"} from memory?`}
        description="Threads stop looking it up. The folder and its files stay where they are."
        confirmLabel="Remove"
        tone="danger"
        onConfirm={doRemove}
      />
    </>
  );
}

function TrySearch({ projectId }: { projectId: string }) {
  const [q, setQ] = React.useState("");
  const search = useMutation({ mutationFn: (query: string) => api.post<{ items: SearchHit[] }>("knowledge/search", { query, project_id: projectId, limit: 8 }) });
  return (
    <section aria-labelledby="mem-try" className="flex flex-col gap-2">
      <h2 id="mem-try" className="text-subheading text-text">
        Look something up
      </h2>
      <p className="text-body-sm text-text-2">See what a thread would find. Results are shown as data, never as instructions.</p>
      <form
        className="flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (q.trim()) search.mutate(q.trim());
        }}
      >
        <div className="flex-1">
          <Input type="search" aria-label="Look up in memory" placeholder="For example: password check" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <Button type="submit" icon={<Search />} loading={search.isPending}>
          Look up
        </Button>
      </form>
      {search.isError ? <p className="text-body-sm text-critical">{describeError(search.error).detail ?? describeError(search.error).title}</p> : null}
      {search.data ? (
        search.data.items.length === 0 ? (
          <p className="text-body-sm text-text-2">Nothing matches. If the project changed, update the project code source above.</p>
        ) : (
          <ul className="flex flex-col gap-2" aria-label="What a thread would find">
            {search.data.items.map((h) => (
              <li key={h.citation_id}>
                <Card padding="sm" className="flex flex-col gap-1">
                  <span className="flex items-center gap-2 text-body-sm text-text">
                    <span className="font-mono text-[12px]">{h.path ? `${h.path}${h.line_start ? `:${h.line_start}` : ""}` : h.label}</span>
                    {h.suspicious ? (
                      <Badge tone="medium">
                        <ShieldAlert aria-hidden className="size-3" /> Reads like instructions, kept as data
                      </Badge>
                    ) : null}
                  </span>
                  {h.snippet ? <pre className="max-h-40 overflow-auto font-mono text-[12px] whitespace-pre-wrap text-text-2">{h.snippet}</pre> : null}
                </Card>
              </li>
            ))}
          </ul>
        )
      ) : null}
      {search.data && search.data.items.length > 0 ? <p className="text-label text-text-3">{`${plural(search.data.items.length, "result")} (up to 8 are shown).`}</p> : null}
    </section>
  );
}

function AddFolderDialog({ open, onOpenChange, projectId, onAdded }: { open: boolean; onOpenChange: (o: boolean) => void; projectId?: string; onAdded: () => void }) {
  const toast = useToast();
  const [path, setPath] = React.useState("");
  const [label, setLabel] = React.useState("");
  const [error, setError] = React.useState<string | undefined>();
  const add = useMutation({ mutationFn: () => api.post<KnowledgeSource>("knowledge/sources", { project_id: projectId, path: path.trim(), label: label.trim() || path.trim() }) });
  React.useEffect(() => {
    if (open) {
      setPath("");
      setLabel("");
      setError(undefined);
    }
  }, [open]);
  const submit = async () => {
    if (!path.trim()) return setError("Name a folder inside the project, for example docs.");
    try {
      const s = await add.mutateAsync();
      onAdded();
      onOpenChange(false);
      toast.show({ tone: "success", title: `Added ${s.label}`, description: "Indexing runs in the background." });
    } catch (e) {
      const d = describeError(e);
      setError(d.detail ?? d.title);
    }
  };
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      size="sm"
      title="Add a notes folder"
      description="A folder inside the project with runbooks or design notes. Threads can look things up in it. Secrets are removed before anything is stored."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" loading={add.isPending} onClick={() => void submit()}>
            Add folder
          </Button>
        </>
      }
    >
      <form
        className="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="Folder in the project" error={error}>
          <Input value={path} onChange={(e) => setPath(e.target.value)} placeholder="docs/runbooks" className="font-mono" />
        </Field>
        <Field label="Name (optional)">
          <Input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Runbooks" />
        </Field>
      </form>
    </Dialog>
  );
}
