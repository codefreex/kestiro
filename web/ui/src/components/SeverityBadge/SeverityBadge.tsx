import * as React from "react";
import { Badge, type BadgeTone } from "../Badge/Badge";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const severityLabels: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

/** The shape for each severity, so it survives grayscale and color blindness: ▲ ▲ ■ ▼ ●. */
export function SeverityShape({ severity, size = 12 }: { severity: Severity; size?: number }) {
  const common = { width: size, height: size, viewBox: "0 0 12 12", "aria-hidden": true as const, focusable: "false" as const };
  switch (severity) {
    case "critical":
      return (
        <svg {...common} data-shape="triangle-filled">
          <path d="M6 1 11.2 10.5H.8Z" fill="currentColor" />
          <path d="M6 4.6v2.6" stroke="var(--k-card, #fff)" strokeWidth="1.3" strokeLinecap="round" />
          <circle cx="6" cy="8.8" r=".75" fill="var(--k-card, #fff)" />
        </svg>
      );
    case "high":
      return (
        <svg {...common} data-shape="triangle">
          <path d="M6 1.2 11 10.4H1Z" fill="currentColor" />
        </svg>
      );
    case "medium":
      return (
        <svg {...common} data-shape="square">
          <rect x="2" y="2" width="8" height="8" rx="1" fill="currentColor" />
        </svg>
      );
    case "low":
      return (
        <svg {...common} data-shape="triangle-down">
          <path d="M6 10.8 1 1.6h10Z" fill="currentColor" />
        </svg>
      );
    default:
      return (
        <svg {...common} data-shape="circle">
          <circle cx="6" cy="6" r="4" fill="none" stroke="currentColor" strokeWidth="1.6" />
        </svg>
      );
  }
}

const toneFor: Record<Severity, BadgeTone> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  info: "neutral",
};

export interface SeverityBadgeProps extends Omit<React.HTMLAttributes<HTMLSpanElement>, "children"> {
  severity: Severity;
  /** Replace the text, e.g. "3 critical". Keep the severity word in it. */
  children?: React.ReactNode;
}

/**
 * Severity as text plus a shape, never color alone. Critical red belongs to verified findings:
 * pair it with ProofLabel.
 */
export function SeverityBadge({ severity, children, ...rest }: SeverityBadgeProps) {
  return (
    <Badge tone={toneFor[severity]} icon={<SeverityShape severity={severity} />} data-severity={severity} {...rest}>
      {children ?? severityLabels[severity]}
    </Badge>
  );
}
