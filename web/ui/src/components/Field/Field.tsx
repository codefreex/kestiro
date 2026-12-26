import * as React from "react";
import { CircleAlert } from "lucide-react";
import { cn } from "../../lib/cn";

interface FieldContextValue {
  controlId: string;
  labelId: string;
  descriptionId?: string;
  errorId?: string;
  invalid: boolean;
  required: boolean;
  disabled: boolean;
}

const FieldContext = React.createContext<FieldContextValue | null>(null);

/**
 * Props a control spreads to join its Field: id, aria-describedby, aria-invalid, required.
 * Input, Textarea, Select, Checkbox, Switch and RadioGroup call it for you.
 */
export interface FieldControlProps {
  id: string | undefined;
  "aria-describedby": string | undefined;
  "aria-invalid": React.AriaAttributes["aria-invalid"];
  "aria-required"?: boolean;
}

export function useFieldControl(
  own: { id?: string; "aria-describedby"?: string; "aria-invalid"?: React.AriaAttributes["aria-invalid"] } = {},
): FieldControlProps {
  const ctx = React.useContext(FieldContext);
  const invalidOwn = own["aria-invalid"] === false ? undefined : own["aria-invalid"];
  if (!ctx) return { id: own.id, "aria-describedby": own["aria-describedby"], "aria-invalid": invalidOwn };
  const describedBy = [own["aria-describedby"], ctx.descriptionId, ctx.errorId].filter(Boolean).join(" ") || undefined;
  return {
    id: own.id ?? ctx.controlId,
    "aria-describedby": describedBy,
    "aria-invalid": invalidOwn ?? (ctx.invalid || undefined),
    "aria-required": ctx.required || undefined,
  };
}

export function useFieldContext() {
  return React.useContext(FieldContext);
}

export interface LabelProps extends React.LabelHTMLAttributes<HTMLLabelElement> {
  /** Shows "(optional)" after the label text. Kestiro marks optional fields, not required ones. */
  optional?: boolean;
}

/** A form label: 12px, text-2. */
export function Label({ className, children, optional, ...rest }: LabelProps) {
  return (
    <label className={cn("text-label text-text-2", className)} {...rest}>
      {children}
      {optional ? <span className="ml-1 font-normal text-text-2">(optional)</span> : null}
    </label>
  );
}

export interface FieldProps extends Omit<React.HTMLAttributes<HTMLDivElement>, "children"> {
  /** Visible label. */
  label: React.ReactNode;
  /** One line under the control that helps people fill it in. */
  description?: React.ReactNode;
  /** Error text. When set, the control is marked invalid and the text is announced. Say what to change. */
  error?: React.ReactNode;
  /** Marks the control aria-required. */
  required?: boolean;
  /** Shows "(optional)" after the label. */
  optional?: boolean;
  disabled?: boolean;
  /** Id for the control; generated when missing. */
  id?: string;
  /** The control. Input, Textarea, Select, Checkbox and Switch connect themselves. */
  children: React.ReactNode;
}

/** Label, control, help text and error text, wired together for screen readers. */
export function Field({ label, description, error, required = false, optional, disabled = false, id, className, children, ...rest }: FieldProps) {
  const auto = React.useId();
  const controlId = id ?? `field-${auto}`;
  const ctx: FieldContextValue = {
    controlId,
    labelId: `${controlId}-label`,
    descriptionId: description ? `${controlId}-description` : undefined,
    errorId: error ? `${controlId}-error` : undefined,
    invalid: !!error,
    required,
    disabled,
  };
  return (
    <FieldContext.Provider value={ctx}>
      <div className={cn("flex flex-col gap-1.5", className)} {...rest}>
        <Label htmlFor={controlId} id={ctx.labelId} optional={optional}>
          {label}
        </Label>
        {children}
        {description ? (
          <p id={ctx.descriptionId} className="text-label font-normal text-text-2">
            {description}
          </p>
        ) : null}
        {error ? (
          <p id={ctx.errorId} role="alert" className="flex items-start gap-1.5 text-label font-normal text-critical">
            <CircleAlert aria-hidden className="mt-px size-3.5 shrink-0" />
            <span>{error}</span>
          </p>
        ) : null}
      </div>
    </FieldContext.Provider>
  );
}
