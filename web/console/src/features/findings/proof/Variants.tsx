import { Badge, Button, ProofLabel, SeverityBadge, useToast } from "@kestiro/ui";
import { Copy } from "lucide-react";
import { describeError } from "../../../api/client";
import { QueryState } from "../../../components/States";
import { useHuntVariants, useVariants } from "./api";

export interface VariantsProps {
  /** Finding id: KST-12 or the internal id. */
  findingId: string;
  /** Whether the finding is confirmed; looking for variants starts from a confirmed finding. */
  confirmed: boolean;
}

/**
 * Places with the same risky call as a confirmed finding. Each stays Unconfirmed, with its severity
 * capped at medium, until it is verified on its own.
 */
export function Variants({ findingId, confirmed }: VariantsProps) {
  const q = useVariants(findingId);
  const hunt = useHuntVariants(findingId);
  const toast = useToast();
  const look = () =>
    hunt.mutate(undefined, {
      onSuccess: (r) => toast.show({ tone: "success", title: r.found ? `Found ${r.found} possible ${r.found === 1 ? "variant" : "variants"}` : "Found no variants" }),
      onError: (e) => toast.error(describeError(e).title, { description: describeError(e).detail }),
    });
  return (
    <section className="flex flex-col gap-2" aria-labelledby="variants-title">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="variants-title" className="font-display text-subheading text-text">
          Same flaw elsewhere
        </h3>
        <Button size="sm" variant="secondary" icon={<Copy aria-hidden />} onClick={look} disabled={!confirmed || hunt.isPending} loading={hunt.isPending}>
          Look for variants
        </Button>
      </div>
      {!confirmed ? <p className="text-label text-text-2">Looking for variants starts from a confirmed finding. Verify this one first.</p> : null}
      <QueryState query={q} loadingLabel="Loading variants" errorTitle="Could not load variants" loadingVariant="spinner">
        {(page) =>
          page.items.length === 0 ? (
            <p className="text-body-sm text-text-2">No variants are recorded.</p>
          ) : (
            <ul className="flex flex-col gap-1.5" aria-label="Variants">
              {page.items.map((v) => (
                <li key={v.uid} className="flex flex-wrap items-center gap-2 rounded-panel border border-border-1 bg-card px-3 py-2 text-label">
                  <span className="font-mono text-text">{v.id}</span>
                  <SeverityBadge severity={v.severity} />
                  <ProofLabel proof={v.label} />
                  <span className="min-w-0 truncate font-mono text-text-2" title={`${v.location.file}:${v.location.start_line}`}>
                    {v.location.file}:{v.location.start_line}
                  </span>
                  {v.status === "fixed" ? <Badge tone="success">Fixed</Badge> : null}
                </li>
              ))}
            </ul>
          )
        }
      </QueryState>
    </section>
  );
}
