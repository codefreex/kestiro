import * as React from "react";
import { CircleAlert, CircleCheck, Info, TriangleAlert, X } from "lucide-react";
import { cn } from "../../lib/cn";

export interface BannerProps extends Omit<React.HTMLAttributes<HTMLDivElement>, "title"> {
  /** info (blue tint), warn (amber: a person is needed), danger (red), success (green). */
  tone?: "info" | "warn" | "danger" | "success";
  title?: React.ReactNode;
  children?: React.ReactNode;
  /** A button or link at the end. */
  action?: React.ReactNode;
  /** Shows a dismiss button. */
  onDismiss?: () => void;
  /** Override the icon. */
  icon?: React.ReactNode;
}

const toneClass = {
  info: "bg-verified-bg",
  warn: "bg-medium-bg",
  danger: "bg-critical-bg",
  success: "bg-success-bg",
};
const iconClass = { info: "text-verified", warn: "text-medium", danger: "text-critical", success: "text-success" };
const icons = { info: Info, warn: TriangleAlert, danger: CircleAlert, success: CircleCheck };

/** A message across a page or panel. Text stays in the text color; the tone shows in the tint and icon. */
export function Banner({ tone = "info", title, children, action, onDismiss, icon, className, role, ...rest }: BannerProps) {
  const Icon = icons[tone];
  return (
    <div
      role={role ?? (tone === "danger" ? "alert" : "status")}
      className={cn("flex items-start gap-2.5 rounded-menu px-3 py-2 text-label font-normal text-text", toneClass[tone], className)}
      {...rest}
    >
      <span aria-hidden className={cn("mt-px inline-flex shrink-0 [&_svg]:size-4", iconClass[tone])}>
        {icon ?? <Icon />}
      </span>
      <div className="min-w-0 flex-1 pt-px">
        {title ? <p className="font-semibold">{title}</p> : null}
        {children ? <div className={cn(title ? "mt-0.5" : "")}>{children}</div> : null}
      </div>
      {action ? <div className="flex shrink-0 items-center">{action}</div> : null}
      {onDismiss ? (
        <button
          type="button"
          aria-label="Dismiss"
          onClick={onDismiss}
          className="-my-1 inline-flex size-control-sm shrink-0 cursor-pointer items-center justify-center rounded-control text-text-2 hover:bg-hover hover:text-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
        >
          <X aria-hidden className="size-3.5" />
        </button>
      ) : null}
    </div>
  );
}
