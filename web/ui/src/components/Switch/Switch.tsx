import * as React from "react";
import { Switch as BaseSwitch } from "@base-ui/react/switch";
import { cn } from "../../lib/cn";
import { useFieldControl, useFieldContext } from "../Field/Field";

export interface SwitchProps {
  checked?: boolean;
  defaultChecked?: boolean;
  onCheckedChange?: (checked: boolean) => void;
  /** Text next to the switch. Name the setting, not the state: "Email me about approvals". */
  label?: React.ReactNode;
  description?: React.ReactNode;
  disabled?: boolean;
  name?: string;
  id?: string;
  "aria-label"?: string;
  /** Show "On"/"Off" next to the track, so the state is never color alone. Default true. */
  showState?: boolean;
  className?: string;
}

/** An on/off setting that applies immediately. */
export function Switch({
  checked,
  defaultChecked,
  onCheckedChange,
  label,
  description,
  disabled,
  name,
  id,
  "aria-label": ariaLabel,
  showState = true,
  className,
}: SwitchProps) {
  const auto = React.useId();
  const field = useFieldControl({ id });
  const ctx = useFieldContext();
  const controlId = field.id ?? `sw-${auto}`;
  const descId = description ? `${controlId}-desc` : undefined;
  const labelledBy = ariaLabel ? undefined : label ? `${controlId}-label` : ctx?.labelId;
  const [inner, setInner] = React.useState(defaultChecked ?? false);
  const on = checked ?? inner;
  const control = (
    <span className="inline-flex items-center gap-2">
      <BaseSwitch.Root
        id={controlId}
        checked={checked}
        defaultChecked={defaultChecked}
        onCheckedChange={(c) => {
          setInner(c);
          onCheckedChange?.(c);
        }}
        disabled={disabled ?? ctx?.disabled}
        name={name}
        aria-label={ariaLabel}
        aria-labelledby={labelledBy}
        aria-describedby={[field["aria-describedby"], descId].filter(Boolean).join(" ") || undefined}
        className={cn(
          "relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-pill border border-border-3 bg-hover p-0.5 transition-colors duration-120",
          "data-[checked]:border-primary data-[checked]:bg-primary",
          "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus",
          "data-[disabled]:cursor-not-allowed data-[disabled]:opacity-55",
        )}
      >
        <BaseSwitch.Thumb className="block size-3.5 rounded-pill bg-text-2 shadow-sm transition-transform duration-120 data-[checked]:translate-x-4 data-[checked]:bg-white" />
      </BaseSwitch.Root>
      {showState ? (
        <span aria-hidden className="w-6 text-label text-text-2">
          {on ? "On" : "Off"}
        </span>
      ) : null}
    </span>
  );
  if (!label) return <span className={className}>{control}</span>;
  return (
    <div className={cn("flex items-start justify-between gap-4", className)}>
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
      {control}
    </div>
  );
}
