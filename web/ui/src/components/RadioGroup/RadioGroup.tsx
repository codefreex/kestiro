import * as React from "react";
import { RadioGroup as BaseRadioGroup } from "@base-ui/react/radio-group";
import { Radio } from "@base-ui/react/radio";
import { cn } from "../../lib/cn";
import { useFieldContext } from "../Field/Field";

export interface RadioOption<V extends string = string> {
  value: V;
  label: React.ReactNode;
  description?: React.ReactNode;
  disabled?: boolean;
}

export interface RadioGroupProps<V extends string = string> {
  options: ReadonlyArray<RadioOption<V>>;
  value?: V;
  defaultValue?: V;
  onValueChange?: (value: V) => void;
  /** Group label. Use it, or aria-label, or put the group inside a Field. */
  label?: React.ReactNode;
  "aria-label"?: string;
  orientation?: "vertical" | "horizontal";
  disabled?: boolean;
  name?: string;
  className?: string;
}

/** Pick one of a few options, all visible at once. */
export function RadioGroup<V extends string = string>({
  options,
  value,
  defaultValue,
  onValueChange,
  label,
  "aria-label": ariaLabel,
  orientation = "vertical",
  disabled,
  name,
  className,
}: RadioGroupProps<V>) {
  const ctx = useFieldContext();
  const auto = React.useId();
  const labelId = label ? `rg-${auto}` : ctx?.labelId;
  return (
    <div className={cn("flex flex-col gap-2", className)}>
      {label ? (
        <span id={labelId} className="text-label text-text-2">
          {label}
        </span>
      ) : null}
      <BaseRadioGroup
        value={value}
        defaultValue={defaultValue}
        onValueChange={(v) => onValueChange?.(v as V)}
        disabled={disabled ?? ctx?.disabled}
        name={name}
        aria-label={ariaLabel}
        aria-labelledby={ariaLabel ? undefined : labelId}
        className={cn("flex gap-2", orientation === "vertical" ? "flex-col" : "flex-row flex-wrap gap-4")}
      >
        {options.map((o) => {
          const id = `rg-${auto}-${o.value}`;
          return (
            <div key={o.value} className="flex items-start gap-2">
              <Radio.Root
                id={id}
                value={o.value}
                disabled={o.disabled}
                aria-labelledby={`${id}-label`}
                aria-describedby={o.description ? `${id}-desc` : undefined}
                className={cn(
                  "relative mt-0.5 inline-flex size-4 shrink-0 cursor-pointer items-center justify-center rounded-pill border border-border-3 bg-panel",
                  "before:absolute before:-inset-1.5 before:content-['']",
                  "data-[checked]:border-primary",
                  "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus",
                  "data-[disabled]:cursor-not-allowed data-[disabled]:opacity-55",
                )}
              >
                <Radio.Indicator className="block size-2 rounded-pill bg-primary data-[unchecked]:hidden" />
              </Radio.Root>
              <span className="flex flex-col">
                <label htmlFor={id} id={`${id}-label`} className="cursor-pointer text-body-sm text-text">
                  {o.label}
                </label>
                {o.description ? (
                  <span id={`${id}-desc`} className="text-label font-normal text-text-2">
                    {o.description}
                  </span>
                ) : null}
              </span>
            </div>
          );
        })}
      </BaseRadioGroup>
    </div>
  );
}
