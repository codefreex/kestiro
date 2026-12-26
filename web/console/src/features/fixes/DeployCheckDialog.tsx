import * as React from "react";
import { Link } from "react-router";
import { Badge, Banner, Button, Checkbox, Dialog, Field, Input, Select } from "@kestiro/ui";
import { describeError, pageItems, useAssets, useJob, type DeployCheck } from "../../api";
import { ProgressBar } from "../findings/parts";
import { useCheckDeploy, useDeployChecks } from "./api";

const NO_TARGET = "none";
const stateTone = { fixed: "success", still_there: "critical", could_not_check: "medium" } as const;

/** After a deploy: runs the checks that showed the flaws again, on the running system or the deployed commit. */
export function DeployCheckDialog({ projectId, finding, open, onOpenChange }: { projectId: string; finding?: string; open: boolean; onOpenChange: (o: boolean) => void }) {
  const assets = useAssets(open ? { status: "verified" } : {});
  const targets = pageItems(assets.data).filter((a) => a.status === "verified" && ["url", "domain", "host"].includes(a.kind));
  const start = useCheckDeploy();
  const [target, setTarget] = React.useState(NO_TARGET);
  const [commit, setCommit] = React.useState("");
  const [own, setOwn] = React.useState(false);
  const [jobId, setJobId] = React.useState<string>();
  const [error, setError] = React.useState<string>();
  const job = useJob(jobId);
  const status = job.data?.status;
  const running = !!jobId && (!status || status === "queued" || status === "running");
  const done = status === "done";
  const results = useDeployChecks({ project: projectId, ...(finding ? { finding } : {}), limit: 50 }, open && done);
  const asset = targets.find((a) => a.id === target);
  const production = asset?.env === "production";

  React.useEffect(() => {
    if (!open) return;
    setJobId(undefined);
    setError(undefined);
    setOwn(false);
  }, [open]);

  const submit = async () => {
    setError(undefined);
    setJobId(undefined);
    try {
      const j = await start.mutateAsync({
        project_id: projectId,
        ...(asset ? { target: asset.value, environment: asset.env } : {}),
        ...(production ? { i_own_this_production_system: own } : {}),
        ...(commit.trim() ? { commit: commit.trim() } : {}),
        ...(finding ? { findings: [finding] } : {}),
      });
      setJobId(j.id);
    } catch (e) {
      const d = describeError(e);
      setError(d.detail ?? d.title);
    }
  };

  // The list holds earlier checks too. Only the ones of this run belong here.
  const since = job.data?.created_at ? Date.parse(job.data.created_at) - 1000 : 0;
  const found = (results.data?.items ?? []).filter((c) => Date.parse(c.at) >= since);

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Check a deploy"
      description={finding ? `Kestiro runs the check that showed ${finding} again, on what you deployed.` : "Kestiro checks every finding with a merged fix again, on what you deployed."}
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Close</Button>
          <Button variant="primary" loading={start.isPending || running} loadingLabel="Checking…" disabled={(!asset && !commit.trim()) || (production && !own)} onClick={submit}>
            Check it now
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <Field label="Running system" description="Only systems that you registered and proved to be yours. In production, Kestiro sends harmless requests only.">
          <Select
            value={target}
            onValueChange={(v) => {
              setTarget(v ?? NO_TARGET);
              setOwn(false);
            }}
            options={[{ value: NO_TARGET, label: "None, check the commit only" }, ...targets.map((a) => ({ value: a.id, label: a.value, description: a.env }))]}
          />
        </Field>
        {targets.length === 0 && !assets.isPending ? (
          <p className="text-body-sm text-text-2">
            No system is verified yet. <Link to="/assets" className="text-link underline underline-offset-2">Go to Assets</Link>
          </p>
        ) : null}
        {production ? <Checkbox checked={own} onCheckedChange={setOwn} label="I own this production system" description="Needed before Kestiro sends anything to it." /> : null}
        <Field label="Deployed commit" optional description="Findings in code, packages and settings are checked in this version, in isolation.">
          <Input mono value={commit} onChange={(e) => setCommit(e.target.value)} placeholder="HEAD" spellCheck={false} />
        </Field>
        {running ? <ProgressBar value={undefined} label="Checking the deploy" /> : null}
        {error || status === "failed" ? (
          <Banner tone="danger" title="The check did not finish">
            {error ?? job.data?.error?.detail ?? job.data?.error?.title ?? "Try it again."}
          </Banner>
        ) : null}
        {status === "cancelled" ? <Banner tone="warn" title="The check was stopped">What was found before that is saved.</Banner> : null}
        {done && results.data ? found.length ? <Results list={found} /> : <p className="text-body-sm text-text-2">Nothing to check: no fix is merged, and no flaw was seen on this system.</p> : null}
        {done && results.isError ? <Banner tone="danger" title="Could not load the results">Close this window and open it again.</Banner> : null}
      </div>
    </Dialog>
  );
}

function Results({ list }: { list: DeployCheck[] }) {
  return (
    <ul aria-label="Results of this check" className="flex flex-col">
      {list.map((c) => (
        <li key={c.id} className="flex flex-col gap-1 border-b border-border-1 py-2 last:border-b-0">
          <span className="flex flex-wrap items-center gap-2 text-body-sm text-text">
            <Link to={`/findings/${encodeURIComponent(c.finding_uid)}`} className="font-mono text-[12px] text-link">
              {c.finding_id}
            </Link>
            <Badge tone={stateTone[c.state]}>{c.label}</Badge>
            {c.reopened ? <span className="text-text-2">The finding is open again.</span> : null}
          </span>
          <span className="break-words text-label text-text-2">{c.detail}</span>
        </li>
      ))}
    </ul>
  );
}
