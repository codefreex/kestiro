import * as React from "react";
import { Banner, Button, Dialog, Field, Input, Select, useToast } from "@kestiro/ui";
import { Save } from "lucide-react";
import { describeError } from "../../api";
import { useSaveProfile, useScanProfiles, type ScanProfile } from "../findings/depth/api";

const depthWords = { quick: "Quick", standard: "Standard", deep: "Deep" } as const;

/** A named set of scan settings, the same on the command line, in CI and here. */
export function ProfilePicker({ projectId, value, onChange }: { projectId: string | undefined; value: string; onChange: (name: string, p?: ScanProfile) => void }) {
  const q = useScanProfiles(projectId);
  const items = q.data?.items ?? [];
  const chosen = items.find((p) => p.name === value);
  return (
    <>
      <Field label="Profile" description={chosen ? chosen.description : q.error ? "The profiles of this project could not be loaded. You can still choose the checks yourself." : "A named set of checks, depth and budget. Choose one, or pick the checks yourself."}>
        <Select
          value={value || "own"}
          onValueChange={(v) => onChange(v && v !== "own" ? v : "", items.find((p) => p.name === v))}
          options={[
            { value: "own", label: "Choose the checks myself" },
            ...items.map((p) => ({ value: p.name, label: p.name, description: `${depthWords[p.depth]}, ${p.plan.steps.length} ${p.plan.steps.length === 1 ? "check" : "checks"}${p.source === "project" ? ", from this project" : ""}` })),
          ]}
        />
      </Field>
      {q.data?.notes.length ? (
        <Banner tone="warn" title="Some profile files cannot be used">
          {q.data.notes.join(" ")}
        </Banner>
      ) : null}
      {chosen ? (
        <div className="ws-fade flex flex-col gap-2 rounded-md border border-border-1 p-3">
          <p className="text-label text-text-2">Checks, in the order they run</p>
          <ol className="flex flex-wrap gap-1.5">
            {chosen.plan.steps.map((s, i) => (
              <li key={s.check} className="rounded-full border border-border-1 px-2 py-0.5 text-label text-text">
                {i + 1}. {s.name}
              </li>
            ))}
          </ol>
          <p className="text-label text-text-2">
            {[
              chosen.plan.model_review ? "Your AI model reviews the code" : "No AI use",
              chosen.plan.history_commits ? "past commits are searched for keys" : "",
              chosen.plan.prove ? "serious findings are reproduced" : "findings are not reproduced",
              chosen.exclude?.length ? `leaves out ${chosen.exclude.join(", ")}` : "",
            ]
              .filter(Boolean)
              .join("; ")}
            .
          </p>
          {chosen.instructions ? <p className="text-label whitespace-pre-wrap text-text-2">{`Instructions: ${chosen.instructions}`}</p> : null}
          <p className="text-label text-text-2">
            From the terminal: <code className="font-mono">kestiro scan . --profile {chosen.name}</code>
          </p>
        </div>
      ) : null}
    </>
  );
}

/** Keeps the chosen checks as a profile file in the project's folder. */
export function SaveAsProfile({ projectId, checks, budget, onSaved }: { projectId: string | undefined; checks: string[]; budget?: number; onSaved: (name: string) => void }) {
  const save = useSaveProfile(projectId);
  const toast = useToast();
  const [open, setOpen] = React.useState(false);
  const [name, setName] = React.useState("");
  const [depth, setDepth] = React.useState<ScanProfile["depth"]>("standard");
  const [error, setError] = React.useState<string>();
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    const n = name.trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9-]{0,39}$/.test(n)) return setError("Use small letters, digits and dashes, at most 40.");
    try {
      const p = await save.mutateAsync({ name: n, checks, depth, ...(budget !== undefined ? { budget_usd: budget } : {}) });
      toast.show({ tone: "success", title: `Saved the profile ${n}`, description: p.file ? `It is in ${p.file}. Add it to your repository so that CI and your team use it too.` : undefined });
      setOpen(false);
      setName("");
      onSaved(n);
    } catch (err) {
      const d = describeError(err);
      setError(d.detail ?? d.title);
    }
  };
  return (
    <>
      <div>
        <Button size="sm" variant="ghost" icon={<Save />} disabled={!projectId || checks.length === 0} onClick={() => setOpen(true)}>
          Save these settings as a profile
        </Button>
      </div>
      <Dialog
        open={open}
        onOpenChange={setOpen}
        size="sm"
        title="Save as a profile"
        description="Kestiro writes a small file into the project's folder, .kestiro/profiles."
        footer={
          <Button variant="primary" type="submit" form="save-profile" loading={save.isPending}>
            Save the profile
          </Button>
        }
      >
        <form id="save-profile" className="flex flex-col gap-3" onSubmit={(e) => void submit(e)}>
          <Field label="Name" error={error}>
            <Input
              value={name}
              spellCheck={false}
              placeholder="payments"
              onChange={(e) => {
                setName(e.target.value);
                setError(undefined);
              }}
            />
          </Field>
          <Field label="Depth" description="Quick uses no AI. Deep also reads all past commits and more files.">
            <Select value={depth} onValueChange={(v) => v && setDepth(v)} options={(["quick", "standard", "deep"] as const).map((d) => ({ value: d, label: depthWords[d] }))} />
          </Field>
        </form>
      </Dialog>
    </>
  );
}
