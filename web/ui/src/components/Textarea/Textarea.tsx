import * as React from "react";
import { cn } from "../../lib/cn";
import { useFieldControl, useFieldContext } from "../Field/Field";
import { controlBase } from "../Input/Input";

export interface TextareaProps extends React.ComponentProps<"textarea"> {
  invalid?: boolean;
  mono?: boolean;
  /** Grow with the content up to maxRows. */
  autoGrow?: boolean;
  maxRows?: number;
}

/** A multi-line text field. Inside a Field it picks up the label, help and error text. */
export function Textarea({ invalid, mono, autoGrow, maxRows = 12, className, rows = 3, disabled, onInput, ...rest }: TextareaProps) {
  const field = useFieldControl({ id: rest.id, "aria-describedby": rest["aria-describedby"], "aria-invalid": invalid || rest["aria-invalid"] });
  const ctx = useFieldContext();
  const fieldProps = field;
  return (
    <textarea
      rows={rows}
      {...rest}
      {...fieldProps}
      disabled={disabled ?? ctx?.disabled}
      onInput={(e) => {
        if (autoGrow) {
          const el = e.currentTarget;
          el.style.height = "auto";
          const line = parseFloat(getComputedStyle(el).lineHeight) || 18;
          el.style.height = `${Math.min(el.scrollHeight, line * maxRows + 16)}px`;
        }
        onInput?.(e);
      }}
      className={cn(controlBase, "min-h-16 resize-y px-2.5 py-2 text-body-sm", mono && "font-mono text-code", className)}
    />
  );
}
