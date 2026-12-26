import * as React from "react";
import { cn } from "../../lib/cn";
import { buttonVariants, type ButtonSize, type ButtonVariant } from "../Button/Button";
import { Spinner } from "../Spinner/Spinner";
import { Tooltip } from "../Tooltip/Tooltip";

export interface IconButtonProps extends Omit<React.ComponentProps<"button">, "disabled" | "children"> {
  /** Required: what the button does, read by screen readers and shown as the tooltip. */
  label: string;
  /** The icon (lucide-react, 16px). */
  icon: React.ReactNode;
  variant?: ButtonVariant;
  size?: ButtonSize;
  /** Shortcut shown in the tooltip, registry syntax ("mod+k"). */
  shortcut?: string;
  /** Hide the tooltip (for example inside a toolbar that has its own labels). */
  noTooltip?: boolean;
  tooltipSide?: "top" | "bottom" | "left" | "right";
  /** Stays focusable with aria-disabled; clicks do nothing. */
  disabled?: boolean;
  loading?: boolean;
}

const squareSize: Record<ButtonSize, string> = {
  sm: "w-control-sm px-0",
  md: "w-control-md px-0",
  lg: "w-control-lg px-0 pointer-coarse:w-control-touch",
};

/** An icon-only button. Always has an aria-label and a tooltip with its shortcut. */
export function IconButton({
  label,
  icon,
  variant = "ghost",
  size = "md",
  shortcut,
  noTooltip,
  tooltipSide,
  disabled,
  loading,
  className,
  onClick,
  type = "button",
  ...rest
}: IconButtonProps) {
  const inert = disabled || loading;
  const button = (
    <button
      type={type}
      aria-label={label}
      aria-disabled={inert || undefined}
      aria-busy={loading || undefined}
      className={cn(buttonVariants({ variant, size }), squareSize[size], className)}
      onClick={(e) => {
        if (inert) {
          e.preventDefault();
          return;
        }
        onClick?.(e);
      }}
      {...rest}
    >
      {loading ? <Spinner size={14} /> : icon}
    </button>
  );
  if (noTooltip) return button;
  return (
    <Tooltip content={label} shortcut={shortcut} side={tooltipSide}>
      {button}
    </Tooltip>
  );
}
