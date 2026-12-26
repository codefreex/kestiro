import * as React from "react";
import { Link } from "react-router";
import { Banner, Button, useToast } from "@kestiro/ui";
import { FlaskConical } from "lucide-react";
import { describeError, useVerifyScan, type Scan, type ScanFinding, type ScanVerification } from "../../api";
import { count } from "../../lib/format";
import { plural } from "../../lib/words";
import { Pill, ProgressBar, Section } from "../findings/parts";

const stops: Record<NonNullable<ScanVerification["stop_reason"]>, { title: string; next: React.ReactNode }> = {
  no_isolation: {
    title: "Docker is not running",
    next: "Kestiro runs these tests in an isolated container and never directly on your computer. Start Docker or Podman, then continue.",
  },
  no_model: {
    title: "No AI model is connected",
    next: (
      <>
        A model writes the test for each finding. Connect one in{" "}
        <Link to="/settings?section=models" className="font-semibold text-link underline-offset-2 hover:underline">
          Settings › Models
        </Link>
        , then continue.
      </>
    ),
  },
  budget: { title: "The budget is used up", next: "Continue to spend up to your limit per command again. Tests that were already paid for are used again." },
  time: { title: "It took longer than half an hour", next: "Continue with the findings that are left." },
  limit: { title: "Kestiro tries the most serious ones first", next: "Continue with the next ones when you want." },
  interrupted: { title: "It was interrupted", next: "Continue where it stopped. Tests that were already paid for are used again." },
  errors: { title: "Some findings could not be tried", next: "Continue to try them again. If it keeps failing, run kestiro verify check in the project folder: it shows what goes wrong." },
  stop_agents: { title: "Stop agents ended it", next: "Let agents work again first, then continue." },
};

function FindingLinks({ of }: { of: ScanFinding[] }) {
  const shown = of.slice(0, 8);
  return (
    <>
      {shown.map((f, i) => (
        <React.Fragment key={f.uid}>
          {i > 0 ? ", " : null}
          <Link to={`/findings/${encodeURIComponent(f.uid)}`} className="whitespace-nowrap font-mono text-link underline-offset-2 hover:underline">
            {f.id}
          </Link>
        </React.Fragment>
      ))}
      {of.length > shown.length ? ` and ${count(of.length - shown.length)} more` : null}
    </>
  );
}

const pills = {
  waiting: { status: "idle", text: "Waiting" },
  running: { status: "running", text: "Running" },
  done: { status: "done", text: "Done" },
  stopped: { status: "waiting", text: "Not finished" },
} as const;

/** The step after a scan's checks: Kestiro reproduces the critical and high findings. */
export function ReproduceSection({ s }: { s: Scan }) {
  const toast = useToast();
  const again = useVerifyScan();
  const active = s.status === "queued" || s.status === "running";
  const v = s.verification;
  const serious = (s.counts?.critical ?? 0) + (s.counts?.high ?? 0);
  if (!v && (active || serious === 0)) return null;

  const go = async () => {
    try {
      await again.mutateAsync(s.id);
      toast.show({ title: "Started reproducing the serious findings" });
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: "Could not start", description: d.detail ?? d.title });
    }
  };
  const button = (label: string) => (
    <Button icon={<FlaskConical />} loading={again.isPending} loadingLabel="Starting…" onClick={() => void go()}>
      {label}
    </Button>
  );
  const stop = v?.status === "stopped" ? stops[v.stop_reason ?? "errors"] : undefined;

  return (
    <Section title="Serious findings, reproduced" id="scan-reproduce" description="For each critical and high finding, Kestiro writes a test and runs it in an isolated container with the network off. Only a signed proof makes a finding Confirmed.">
      {!v ? (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-body-sm text-text-2">This scan did not try to reproduce its findings.</p>
          {button("Reproduce them now")}
        </div>
      ) : (
        <>
          <div className="flex flex-wrap items-center justify-between gap-2 text-body-sm">
            <span className="text-text">
              {v.status === "waiting"
                ? "Starts when the checks above are done."
                : v.total === 0
                  ? "Nothing in this scan needs a test. Findings in settings and pipelines come from exact rules."
                  : `${count(v.done)} of ${count(v.total)} tried, ${count(v.confirmed)} confirmed`}
            </span>
            <Pill status={pills[v.status].status}>{pills[v.status].text}</Pill>
          </div>
          {v.status === "running" ? (
            <>
              <ProgressBar value={v.total > 0 ? (v.done / v.total) * 100 : undefined} label="Reproducing findings" />
              {v.current ? (
                <p className="text-body-sm text-text-2">
                  Now trying <FindingLinks of={[v.current]} />
                </p>
              ) : null}
            </>
          ) : null}
          {v.status === "done" && v.total > v.confirmed ? (
            <p className="text-body-sm text-text-2">A test that does not show the flaw does not prove there is none, so the others keep their label and stay open.</p>
          ) : null}
          {stop ? (
            <Banner tone="warn" title={stop.title} action={active ? undefined : button("Continue")}>
              {stop.next}
              {v.left?.length ? (
                <span className="mt-1 block">
                  {`${plural(v.left.length, "finding")} left: `}
                  <FindingLinks of={v.left} />
                </span>
              ) : null}
            </Banner>
          ) : null}
          {v.live_check?.length ? (
            <p className="text-body-sm text-text-2">
              Leaked keys and passwords need a live check with their provider instead: <FindingLinks of={v.live_check} />. In the terminal: <code className="font-mono">{`kestiro verify ${v.live_check[0]!.id} --live`}</code>
            </p>
          ) : null}
        </>
      )}
    </Section>
  );
}
