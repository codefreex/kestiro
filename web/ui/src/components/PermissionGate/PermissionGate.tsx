import * as React from "react";
import { Eye, Lock } from "lucide-react";
import { cn } from "../../lib/cn";
import { Banner } from "../Banner/Banner";

export interface PermissionGateProps {
  /** When true the control works as normal and nothing extra is shown. */
  allowed: boolean;
  /** The control to lock (Button, IconButton, Switch trigger...). It stays visible and focusable. */
  children: React.ReactElement<Record<string, unknown>>;
  /** Who can do this or grant it: "Owners", "Priya (Owner)". Shown as "Owners can do this." */
  grantedBy: string;
  /** Why it is locked, when more than the role matters: "Billing changes need the Owner role." */
  reason?: string;
  /** Shows a Request access button that asks an Owner, with the reason. */
  onRequestAccess?: () => void;
  /** Lay the explanation under the control instead of beside it. */
  stacked?: boolean;
  className?: string;
}

/**
 * Role-based locking that never hides what exists. The control keeps its place with
 * aria-disabled, a lock icon and a sentence saying who can do it, linked by aria-describedby.
 */
export function PermissionGate({ allowed, children, grantedBy, reason, onRequestAccess, stacked, className }: PermissionGateProps) {
  const id = React.useId();
  if (allowed) return children;
  const reasonId = `gate-${id}`;
  const childProps = children.props;
  const describedBy = [childProps["aria-describedby"] as string | undefined, reasonId].filter(Boolean).join(" ");
  const locked = React.cloneElement(children, {
    "aria-disabled": true,
    "aria-describedby": describedBy,
    "data-locked": "true",
    onClick: (e: React.MouseEvent) => {
      e.preventDefault();
      e.stopPropagation();
    },
  });
  return (
    <span className={cn("inline-flex gap-2", stacked ? "flex-col items-start" : "flex-wrap items-center", className)}>
      {locked}
      <span id={reasonId} className="inline-flex items-center gap-1.5 text-[11px] leading-[14px] text-text-2">
        <Lock aria-hidden className="size-3.5 shrink-0" />
        <span>
          {reason ? `${reason} ` : ""}
          {grantedBy} can do this.
        </span>
        {onRequestAccess ? (
          <button
            type="button"
            onClick={onRequestAccess}
            className="cursor-pointer rounded-[4px] font-semibold text-link underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
          >
            Request access
          </button>
        ) : null}
      </span>
    </span>
  );
}

/** Persistent banner for read-only roles (Auditor, Viewer). */
export function ReadOnlyBanner({ role, grantedBy = "An Owner", className }: { role: string; grantedBy?: string; className?: string }) {
  return (
    <Banner tone="info" icon={<Eye />} title={`You are viewing as ${role}`} className={className}>
      You can see everything here but not change it. {grantedBy} can give you more access.
    </Banner>
  );
}
