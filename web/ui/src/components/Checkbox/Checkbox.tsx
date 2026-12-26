import * as React from "react";
import { Checkbox as BaseCheckbox } from "@base-ui/react/checkbox";
import { Check, Minus } from "lucide-react";
import { cn } from "../../lib/cn";
import { useFieldControl, useFieldContext } from "../Field/Field";

export interface CheckboxProps {
  checked?: boolean;
  defaultChecked?: boolean;
  onCheckedChange?: (checked: boolean) => void;
  /** Shows a dash: some, not all, children are checked. */
  indeterminate?: boolean;
  /** Text next to the box. Clicking it toggles the box. */
  label?: React.ReactNode;
  /** Second line under the label. */
  description?: React.ReactNode;
  disabled?: boolean;
  name?: string;
  value?: string;
  id?: string;
  /** Needed when there is no visible label (table row selection). */
  "aria-label"?: string;
  className?: string;
}

/** A checkbox with an optional label and help line. */
export function Checkbox({
  checked,
  defaultChecked,
  onCheckedChange,
  indeterminate,
  label,
  description,
  disabled,
  name,
  value,
  id,
  "aria-label": ariaLabel,
  className,
}: CheckboxProps) {
  const auto = React.useId();
  const field = useFieldControl({ id });
  const ctx = useFieldContext();
  const controlId = field.id ?? `cb-${auto}`;
  const descId = description ? `${controlId}-desc` : undefined;
  const labelledBy = ariaLabel ? undefined : label ? `${controlId}-label` : ctx?.labelId;
  const box = (
    <BaseCheckbox.Root
      id={controlId}
      checked={checked}
      defaultChecked={defaultChecked}
      onCheckedChange={(c) => onCheckedChange?.(c)}
      indeterminate={indeterminate}
      disabled={disabled ?? ctx?.disabled}
      name={name}
      value={value}
      aria-label={ariaLabel}
      aria-labelledby={labelledBy}
      aria-describedby={[field["aria-describedby"], descId].filter(Boolean).join(" ") || undefined}
      aria-invalid={field["aria-invalid"]}
      className={cn(
        "relative inline-flex size-4 shrink-0 cursor-pointer items-center justify-center rounded-[4px] border border-border-3 bg-panel text-on-primary",
        "before:absolute before:-inset-1.5 before:content-['']",
        "data-[checked]:border-primary data-[checked]:bg-primary data-[indeterminate]:border-primary data-[indeterminate]:bg-primary",
        "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus",
        "data-[disabled]:cursor-not-allowed data-[disabled]:opacity-55",
        !label && className,
      )}
    >
      <BaseCheckbox.Indicator className="inline-flex data-[unchecked]:hidden">
        {indeterminate ? <Minus aria-hidden className="size-3" strokeWidth={3} /> : <Check aria-hidden className="size-3" strokeWidth={3} />}
      </BaseCheckbox.Indicator>
    </BaseCheckbox.Root>
  );
  if (!label) return box;
  return (
    <div className={cn("flex items-start gap-2", className)}>
      <span className="mt-0.5 inline-flex">{box}</span>
      <span className="flex flex-col">
        <label htmlFor={controlId} id={`${controlId}-label`} className="cursor-pointer text-body-sm text-text">
          {label}
        </label>
        {description ? (
          <span id={descId} className="text-label font-normal text-text-2">
            {description}
          </span>
        ) : null}
      </span>
    </div>
  );
}
