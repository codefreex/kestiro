import * as React from "react";
import { Badge, type BadgeTone } from "../Badge/Badge";

export type Proof = "verified" | "likely" | "lead";

export const proofLabels: Record<Proof, string> = {
  verified: "Confirmed",
  likely: "Likely",
  lead: "Unconfirmed",
};

/** What each label means, for tooltips and help text. The one set every app uses (console and Cloud). */
export const proofDescriptions: Record<Proof, string> = {
  verified: "Kestiro reproduced it and attached a signed evidence file.",
  likely: "Two independent checks agree; not reproduced yet.",
  lead: "One signal only; worth a look, not reproduced yet.",
};

/** Filled check for Verified, a half circle for Likely, a dot for Lead. */
export function ProofShape({ proof, size = 12 }: { proof: Proof; size?: number }) {
  const common = { width: size, height: size, viewBox: "0 0 12 12", "aria-hidden": true as const, focusable: "false" as const };
  if (proof === "verified")
    return (
      <svg {...common} data-shape="check-filled">
        <circle cx="6" cy="6" r="5.2" fill="currentColor" />
        <path d="m3.6 6.1 1.7 1.7 3.2-3.4" fill="none" stroke="var(--k-card, #fff)" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    );
  if (proof === "likely")
    return (
      <svg {...common} data-shape="half-circle">
        <circle cx="6" cy="6" r="4.6" fill="none" stroke="currentColor" strokeWidth="1.3" />
        <path d="M6 1.4a4.6 4.6 0 0 1 0 9.2Z" fill="currentColor" />
      </svg>
    );
  return (
    <svg {...common} data-shape="dot">
      <circle cx="6" cy="6" r="2.6" fill="currentColor" />
    </svg>
  );
}

export interface ProofLabelProps extends Omit<React.HTMLAttributes<HTMLSpanElement>, "children"> {
  proof: Proof;
  children?: React.ReactNode;
  /** Adds the meaning as a title (hover) and to the accessible description. */
  explain?: boolean;
}

/**
 * How sure Kestiro is. Verified only with a reproduced proof in a signed bundle; otherwise
 * Likely or Lead. Verified uses the brand blue on purpose: proof is the brand.
 */
export function ProofLabel({ proof, children, explain, ...rest }: ProofLabelProps) {
  const tone: BadgeTone = proof;
  return (
    <Badge tone={tone} icon={<ProofShape proof={proof} />} data-proof={proof} title={explain ? proofDescriptions[proof] : undefined} {...rest}>
      {children ?? proofLabels[proof]}
    </Badge>
  );
}
