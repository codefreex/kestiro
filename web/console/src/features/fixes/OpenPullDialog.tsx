import * as React from "react";
import { Link } from "react-router";
import { Banner, Button, Checkbox, Dialog, useToast } from "@kestiro/ui";
import { GitPullRequest } from "lucide-react";
import { describeError, useOpenFixPullRequest, type Fix, type FixProposal } from "../../api";
import { QueryState } from "../../components/States";
import { Facts } from "../findings/parts";
import { useFixProposal } from "./api";
import { capital } from "./fixWords";

/** Asks before anything leaves this computer: where it goes, with which account, and as what. */
export function OpenPullDialog({ fix, candidateNo, open, onOpenChange }: { fix: Fix; candidateNo: number; open: boolean; onOpenChange: (o: boolean) => void }) {
  const toast = useToast();
  const q = useFixProposal(fix.id, open);
  const openPull = useOpenFixPullRequest();
  const [ready, setReady] = React.useState(false);
  const [error, setError] = React.useState<string>();
  React.useEffect(() => {
    if (open) {
      setReady(false);
      setError(undefined);
    }
  }, [open]);
  const p = q.data;
  const name = p?.request || "pull request";

  const submit = async () => {
    setError(undefined);
    try {
      const res = await openPull.mutateAsync({ id: fix.id, candidateNo, ready });
      onOpenChange(false);
      if (res.pr) {
        const { url, number } = res.pr;
        toast.show({ tone: "success", title: `Opened ${res.pr.request_name ?? "pull request"} #${number}`, action: { label: "View", onClick: () => window.open(url, "_blank", "noopener") } });
      } else toast.show({ title: "Asked for approval", description: "It opens when someone approves. Approvals not decided in time are denied." });
    } catch (e) {
      const d = describeError(e);
      setError(d.detail ?? d.title);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => !openPull.isPending && onOpenChange(o)}
      title={`Open a ${name}?`}
      description="Kestiro sends the branch with the fix to your code host. Your main branch does not change."
      footer={
        <>
          <Button onClick={() => onOpenChange(false)} disabled={openPull.isPending}>
            Cancel
          </Button>
          <Button variant="primary" icon={<GitPullRequest />} disabled={!p || !!p.problem} loading={openPull.isPending} loadingLabel="Opening…" onClick={submit}>
            {ready ? `Open the ${name}` : `Open a draft ${name}`}
          </Button>
        </>
      }
    >
      <QueryState query={q} loadingLabel="Looking up your code host" errorTitle="Could not look up your code host" what="this fix">
        {(d) => (
          <div className="flex flex-col gap-4">
            {d.problem ? <Problem p={d} /> : null}
            <Facts
              items={[
                d.repo ? ["Goes to", `${d.repo} on ${d.host_name}`] : null,
                d.account ? ["Account", d.account] : null,
                ["Branch", <span className="font-mono text-[12px]">{d.branch}</span>],
                d.onto ? ["To be merged into", <span className="font-mono text-[12px]">{d.onto}</span>] : null,
                ["Title", d.title],
              ]}
            />
            {!d.problem ? <Checkbox checked={ready} onCheckedChange={setReady} label="Ready for review right away" description="Without this it is a draft: nobody is asked to review it yet, and nobody can merge it by accident." /> : null}
            {error ? (
              <Banner tone="danger" title={`Could not open the ${name}`}>
                {error}
              </Banner>
            ) : null}
          </div>
        )}
      </QueryState>
    </Dialog>
  );
}

function Problem({ p }: { p: FixProposal }) {
  return (
    <Banner
      tone="warn"
      title={p.connect ? `${p.host_name || "Your code host"} is not connected` : "It cannot be opened now"}
      action={
        p.connect ? (
          <Link to="/extensions?view=connectors" className="text-label font-semibold text-link">
            {`Connect ${p.host_name || "it"}`}
          </Link>
        ) : undefined
      }
    >
      <p className="break-words">{capital(p.problem ?? "")}</p>
    </Banner>
  );
}
