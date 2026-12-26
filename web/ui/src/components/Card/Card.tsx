import * as React from "react";
import { cn } from "../../lib/cn";

export interface CardProps extends React.HTMLAttributes<HTMLDivElement> {
  /** Hover lift for clickable cards (border, not shadow). */
  interactive?: boolean;
  /** Amber border: a person decides here (approvals, production). */
  attention?: boolean;
  /** Inner padding. Default "md" (16px). */
  padding?: "none" | "sm" | "md" | "lg";
  /** Render as another element (section, article, li). */
  as?: "div" | "section" | "article" | "li";
}

const pad = { none: "", sm: "p-3", md: "p-4", lg: "p-6" };

/** In-flow container: card surface, hairline border, 12px radius. No shadow. */
export function Card({ interactive, attention, padding = "md", as = "div", className, ...rest }: CardProps) {
  const Tag = as as "div";
  return (
    <Tag
      className={cn(
        "rounded-panel border bg-card text-text",
        attention ? "border-medium-border" : "border-border-1",
        interactive && "cursor-pointer transition-colors duration-120 hover:border-border-3 hover:bg-card-hover",
        pad[padding],
        className,
      )}
      {...rest}
    />
  );
}

export interface CardHeaderProps extends Omit<React.HTMLAttributes<HTMLDivElement>, "title"> {
  title: React.ReactNode;
  /** One line under the title. */
  description?: React.ReactNode;
  /** Buttons or a menu at the right. */
  actions?: React.ReactNode;
  /** Heading level for the title. Default 3. */
  level?: 2 | 3 | 4;
}

export function CardHeader({ title, description, actions, level = 3, className, ...rest }: CardHeaderProps) {
  const H = `h${level}` as "h2" | "h3" | "h4";
  return (
    <div className={cn("flex items-start gap-3", className)} {...rest}>
      <div className="min-w-0 flex-1">
        <H className="text-subheading text-text">{title}</H>
        {description ? <p className="mt-0.5 text-body-sm text-text-2">{description}</p> : null}
      </div>
      {actions ? <div className="flex shrink-0 items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function CardFooter({ className, ...rest }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("mt-4 flex flex-wrap items-center gap-2", className)} {...rest} />;
}
