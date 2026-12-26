import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../../lib/cn";
import { Spinner } from "../Spinner/Spinner";

export const buttonVariants = cva(
  [
    "relative inline-flex shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-control border font-sans font-medium leading-none",
    "cursor-pointer select-none transition-[background-color,border-color,color] duration-120",
    "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus",
    "aria-disabled:cursor-not-allowed aria-disabled:opacity-55",
    "[&_svg]:size-4 [&_svg]:shrink-0",
  ],
  {
    variants: {
      variant: {
        primary:
          "border-transparent bg-primary text-on-primary hover:bg-primary-hover aria-disabled:hover:bg-primary",
        secondary:
          "border-border-2 bg-transparent text-text hover:border-border-3 hover:bg-hover aria-disabled:hover:border-border-2 aria-disabled:hover:bg-transparent",
        ghost: "border-transparent bg-transparent text-text hover:bg-hover aria-disabled:hover:bg-transparent",
        danger:
          "border-danger-border bg-danger-bg text-critical hover:border-critical aria-disabled:hover:border-danger-border",
      },
      size: {
        sm: "h-control-sm px-2.5 text-label",
        md: "h-control-md px-3 text-body-sm",
        lg: "h-control-lg px-4 text-body pointer-coarse:h-control-touch",
      },
      block: { true: "w-full", false: "" },
    },
    defaultVariants: { variant: "secondary", size: "md", block: false },
  },
);

export type ButtonVariant = NonNullable<VariantProps<typeof buttonVariants>["variant"]>;
export type ButtonSize = NonNullable<VariantProps<typeof buttonVariants>["size"]>;

export interface ButtonProps extends Omit<React.ComponentProps<"button">, "disabled"> {
  /** primary (one per view), secondary (default), ghost (toolbars, rows), danger (stop, delete, revoke). */
  variant?: ButtonVariant;
  /** sm 28px, md 32px (default), lg 40px (44px on touch screens). */
  size?: ButtonSize;
  /** Stretch to the container width. */
  block?: boolean;
  /** Shows a spinner, sets aria-busy and ignores clicks. The button keeps its width. */
  loading?: boolean;
  /** Label while loading, in the present tense: "Scanning…". Defaults to the normal label. */
  loadingLabel?: React.ReactNode;
  /**
   * Not available right now. The button stays visible and focusable (aria-disabled), and clicks
   * do nothing. Explain why next to it, or wrap it in PermissionGate.
   */
  disabled?: boolean;
  /** Icon before the label. */
  icon?: React.ReactNode;
  /** Icon after the label. */
  iconEnd?: React.ReactNode;
}

/** Starts an action. The label says exactly what happens: "Open fix PR", not "Submit". */
export function Button({
  variant,
  size,
  block,
  loading = false,
  loadingLabel,
  disabled = false,
  icon,
  iconEnd,
  className,
  children,
  onClick,
  type = "button",
  ...rest
}: ButtonProps) {
  const inert = disabled || loading;
  const label = (
    <span className="inline-flex items-center gap-1.5">
      {icon}
      {children}
      {iconEnd}
    </span>
  );
  return (
    <button
      type={type}
      className={cn(buttonVariants({ variant, size, block }), className)}
      aria-disabled={inert || undefined}
      aria-busy={loading || undefined}
      onClick={(e) => {
        if (inert) {
          e.preventDefault();
          return;
        }
        onClick?.(e);
      }}
      {...rest}
    >
      {loading ? (
        <span className="grid items-center justify-items-center">
          <span aria-hidden className="invisible col-start-1 row-start-1">
            {label}
          </span>
          <span className="col-start-1 row-start-1 inline-flex items-center gap-1.5">
            <Spinner size={14} />
            {loadingLabel ?? children}
          </span>
        </span>
      ) : (
        label
      )}
    </button>
  );
}
