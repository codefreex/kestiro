import * as React from "react";
import { cn } from "../../lib/cn";
import { useFieldControl, useFieldContext } from "../Field/Field";

export const controlBase =
  "w-full rounded-control border border-border-2 bg-panel text-text font-sans placeholder:text-text-3 transition-[border-color,box-shadow] duration-120 hover:border-border-3 focus:border-focus focus:shadow-[0_0_0_3px_var(--k-focus-ring)] focus:outline-none focus-visible:outline-none aria-[invalid=true]:border-critical disabled:cursor-not-allowed disabled:opacity-55 read-only:bg-bg";

export interface InputProps extends Omit<React.ComponentProps<"input">, "size"> {
  /** sm 28px, md 32px (default), lg 40px. */
  size?: "sm" | "md" | "lg";
  /** Icon or text inside the field, before the value. */
  leading?: React.ReactNode;
  /** Icon, unit or button inside the field, after the value. */
  trailing?: React.ReactNode;
  /** Mark invalid without a Field (Field sets this from its error). */
  invalid?: boolean;
  /** Use the mono font (ids, paths, keys). */
  mono?: boolean;
}

const sizes = { sm: "h-control-sm text-label", md: "h-control-md text-body-sm", lg: "h-control-lg text-body pointer-coarse:h-control-touch" };

/** A single-line text field. Inside a Field it picks up the label, help and error text. */
export function Input({ size = "md", leading, trailing, invalid, mono, className, disabled, ...rest }: InputProps) {
  const field = useFieldControl({ id: rest.id, "aria-describedby": rest["aria-describedby"], "aria-invalid": invalid || rest["aria-invalid"] });
  const ctx = useFieldContext();
  const fieldProps = field;
  const input = (
    <input
      {...rest}
      {...fieldProps}
      // Browsers fill a saved password into a hidden field that says "off", and
      // the email into the field before it. They leave a new one alone.
      autoComplete={rest.type === "password" && rest.autoComplete === "off" ? "new-password" : rest.autoComplete}
      disabled={disabled ?? ctx?.disabled}
      className={cn(controlBase, sizes[size], "px-2.5", leading ? "pl-8" : "", trailing ? "pr-8" : "", mono && "font-mono", className)}
    />
  );
  if (!leading && !trailing) return input;
  return (
    <div className="relative flex w-full items-center">
      {leading ? (
        <span className="pointer-events-none absolute left-2.5 inline-flex text-text-2 [&_svg]:size-4">{leading}</span>
      ) : null}
      {input}
      {trailing ? <span className="absolute right-1.5 inline-flex items-center text-text-2 [&_svg]:size-4">{trailing}</span> : null}
    </div>
  );
}
