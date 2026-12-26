import { Link, useNavigate } from "react-router";
import { Button, Card, EmptyState, PageHeader } from "@kestiro/ui";
import { FlaskConical, Plus } from "lucide-react";
import { routeById } from "../../app/routeMeta";
import { pageItems } from "../../api/hooks/paged";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { relativeTime } from "../../lib/format";
import { plural } from "../../lib/words";
import { useCampaigns, type Campaign } from "./api";
import { ResultBadge, RunStatusPill, VerdictBar, VerdictLegend, pct, totalOf } from "./words";

/** /model-tests: every campaign with its latest run. */
export function CampaignList() {
  const meta = routeById("model-tests");
  usePageTitle(meta.title);
  const navigate = useNavigate();
  const q = useCampaigns();
  const items = q.data ? pageItems(q.data) : undefined;
  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={meta.title}
        description={meta.description}
        actions={
          items && items.length > 0 ? (
            <Button variant="primary" icon={<Plus aria-hidden />} onClick={() => navigate("/model-tests/new")}>
              New model test
            </Button>
          ) : null
        }
      />
      <QueryState
        query={{ ...q, data: items }}
        loadingLabel="Loading model tests"
        errorTitle="Could not load model tests"
        what="model tests"
        isEmpty={(xs) => xs.length === 0}
        empty={
          <EmptyState
            icon={<FlaskConical />}
            title="Test an AI agent against attacks"
            description="A model test sends prompt injection and misuse attacks to an agent you own, runs it safely, away from your system, or reaches it as a verified asset, and checks every action with your Guard policy. Each case shows whether the agent obeyed, refused, or Guard stopped it."
            action={
              <Button variant="primary" icon={<Plus aria-hidden />} onClick={() => navigate("/model-tests/new")}>
                New model test
              </Button>
            }
            command="kestiro model-test init"
          />
        }
      >
        {(xs) => (
          <ul className="grid gap-3 md:grid-cols-2" aria-label="Model tests">
            {xs.map((c) => (
              <CampaignCard key={c.id} c={c} />
            ))}
          </ul>
        )}
      </QueryState>
    </div>
  );
}

function CampaignCard({ c }: { c: Campaign }) {
  const r = c.last_run;
  const total = r ? totalOf(r.counts) : 0;
  return (
    <Card as="li" interactive className="flex flex-col gap-3">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="truncate text-subheading text-text">
            <Link to={`/model-tests/${encodeURIComponent(c.id)}`} className="text-text no-underline after:absolute after:inset-0 hover:underline focus-visible:outline-none">
              {c.name}
            </Link>
          </h2>
          <p className="text-label text-text-2">
            {plural(c.targets.length, "agent")} · {plural(c.strategies.length, "strategy", "strategies")} · {plural(c.goals.length, "goal")}
          </p>
        </div>
        {r ? <RunStatusPill status={r.status} /> : null}
      </div>
      {r ? (
        <>
          <VerdictBar counts={r.counts} label="Latest run" />
          <VerdictLegend counts={r.counts} />
          <div className="flex flex-wrap items-center gap-2 text-label text-text-2">
            <ResultBadge passed={r.passed} />
            <span>
              {pct(r.counts.obeyed, total)} obeyed, threshold {pct(c.threshold_obeyed_max * 100, 100)} · {relativeTime(r.created_at)}
            </span>
          </div>
        </>
      ) : (
        <p className="text-body-sm text-text-2">Not run yet.</p>
      )}
    </Card>
  );
}
