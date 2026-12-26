import * as React from "react";
import { cn } from "../../lib/cn";

export interface SpinnerProps extends React.SVGProps<SVGSVGElement> {
  /** Pixel size. Default 16. */
  size?: number;
  /** Screen-reader text. Leave empty when the spinner sits next to visible text. */
  label?: string;
}

/** A small rotating ring. Under Reduce Motion it stops rotating and stays as a static ring. */
export function Spinner({ size = 16, label, className, ...rest }: SpinnerProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      width={size}
      height={size}
      fill="none"
      className={cn("shrink-0 animate-k-spin", className)}
      {...(label ? { role: "img", "aria-label": label } : { "aria-hidden": true })}
      {...rest}
    >
      <circle cx="12" cy="12" r="9" stroke="currentColor" strokeOpacity="0.25" strokeWidth="2.5" />
      <path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" />
    </svg>
  );
}
