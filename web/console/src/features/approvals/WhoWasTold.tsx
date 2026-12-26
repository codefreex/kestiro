import { Link } from "react-router";
import { Card } from "@kestiro/ui";
import type { Approval } from "../../api";
import { QueryState } from "../../components/States";
import { SentRow } from "../settings/AlertsSection";
import { useAlertsSent } from "../settings/alertsApi";

/** Every alert about one approval: to whom it went, the reminder, and what did not arrive. */
export function WhoWasTold({ approval }: { approval: Approval }) {
  const q = useAlertsSent(approval.id, approval.state === "pending");
  return (
    <Card as="section" aria-labelledby="told-title" className="flex flex-col gap-2">
      <h2 id="told-title" className="text-subheading text-text">
        Who was told
      </h2>
      <QueryState
        query={{ ...q, data: q.data?.items }}
        loadingLabel="Loading who was told"
        errorTitle="Could not load who was told"
        what="the alerts about this approval"
        isEmpty={(xs) => xs.length === 0}
        empty={
          <p className="text-body-sm text-text-2">
            Nobody outside this console.{" "}
            <Link to="/settings?section=alerts" className="text-link underline underline-offset-2">
              Choose where alerts go
            </Link>
            .
          </p>
        }
      >
        {(xs) => (
          <ul aria-label="Alerts about this approval" className="divide-y divide-border-1">
            {xs.map((s, i) => (
              <SentRow key={`${s.channel}-${s.event_type}-${i}`} s={s} />
            ))}
          </ul>
        )}
      </QueryState>
    </Card>
  );
}
