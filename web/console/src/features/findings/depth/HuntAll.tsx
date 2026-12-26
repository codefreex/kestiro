import * as React from "react";
import { Link } from "react-router";
import { Button, ConfirmDialog, useToast } from "@kestiro/ui";
import { FolderSearch } from "lucide-react";
import { describeError, type FindingDetail } from "../../../api";
import { useHunt, type HuntResult } from "./api";

/** Looks for the same flaw in every project on this computer. */
export function HuntAll({ f }: { f: FindingDetail }) {
  const hunt = useHunt(f.uid);
  const toast = useToast();
  const [confirm, setConfirm] = React.useState(false);
  if (f.kind === "secrets" || f.kind === "deps") return null;
  const run = async (real: boolean) => {
    try {
      const r = await hunt.mutateAsync(real);
      toast.show({ tone: "success", title: r.found.length ? `Found in ${r.found.length} more ${r.found.length === 1 ? "place" : "places"}` : "Not found anywhere else", description: "Later scans of every project look for it too." });
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: "Could not search the projects", description: d.detail ?? d.title });
    }
  };
  return (
    <div className="flex flex-col gap-2">
      <div>
        <Button size="sm" variant="secondary" icon={<FolderSearch />} loading={hunt.isPending} loadingLabel="Searching…" onClick={() => (f.label === "verified" ? void run(false) : setConfirm(true))}>
          Search all projects
        </Button>
      </div>
      {hunt.data ? <Results r={hunt.data} /> : null}
      <ConfirmDialog
        open={confirm}
        onOpenChange={setConfirm}
        tone="primary"
        title={`Is ${f.id} a real flaw?`}
        description="It is not confirmed yet. Search all projects only if you know it is real, for example from a report you received. What the search finds is saved as unconfirmed."
        confirmLabel="It is real, search"
        onConfirm={() => {
          setConfirm(false);
          void run(true);
        }}
      />
    </div>
  );
}

function Results({ r }: { r: HuntResult }) {
  const missed = r.projects.filter((p) => p.problem);
  return (
    <div className="ws-fade flex flex-col gap-1.5" role="status">
      <p className="text-label text-text-2">{`${r.projects.length - missed.length} ${r.projects.length - missed.length === 1 ? "project" : "projects"} searched, ${r.found.length} found, ${r.new} new.`}</p>
      {r.found.length ? (
        <ul className="flex flex-col divide-y divide-border-1" aria-label="Found in other places">
          {r.found.map((x) => (
            <li key={x.uid} className="flex flex-col gap-0.5 py-1.5 text-body-sm">
              <Link to={`/findings/${encodeURIComponent(x.uid)}`} className="text-link">
                {x.project}: {x.id}
              </Link>
              <span className="font-mono text-[12px] break-all text-text-2">
                {x.file}:{x.line}
              </span>
            </li>
          ))}
        </ul>
      ) : null}
      {missed.map((p) => (
        <p key={p.id} className="text-label text-text-2">{`${p.name} was not searched: ${p.problem}.`}</p>
      ))}
    </div>
  );
}
