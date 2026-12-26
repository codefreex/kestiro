import * as React from "react";
import { cn } from "../../lib/cn";
import { Breadcrumbs, type Crumb } from "../Breadcrumbs/Breadcrumbs";

export interface PageHeaderProps extends Omit<React.HTMLAttributes<HTMLElement>, "title"> {
  /** Page title (Schibsted Grotesk, 24px). One h1 per page. */
  title: React.ReactNode;
  /** One line under the title. */
  description?: React.ReactNode;
  breadcrumbs?: ReadonlyArray<Crumb>;
  /** Badges next to the title (environment, status). */
  meta?: React.ReactNode;
  /** Page actions at the right. One primary at most. */
  actions?: React.ReactNode;
  /** Tabs or filters under the header. */
  children?: React.ReactNode;
}

/** Title, context and the page's actions. Under 640px the actions stack under the description. */
export function PageHeader({ title, description, breadcrumbs, meta, actions, children, className, ...rest }: PageHeaderProps) {
  return (
    <header className={cn("flex flex-col gap-3 pb-4", className)} {...rest}>
      {breadcrumbs && breadcrumbs.length > 0 ? <Breadcrumbs items={breadcrumbs} /> : null}
      {/* Under 640px the actions sit under the description, so the title and text get the full width. */}
      <div data-slot="page-header-row" className="flex flex-col items-start gap-3 sm:flex-row sm:flex-wrap sm:gap-x-4">
        <div className="w-full min-w-0 sm:w-auto sm:flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="font-display text-title text-text">{title}</h1>
            {meta}
          </div>
          {description ? <p className="mt-1 max-w-[720px] text-body text-text-2">{description}</p> : null}
        </div>
        {actions ? (
          <div data-slot="page-header-actions" className="flex flex-wrap items-center gap-2">
            {actions}
          </div>
        ) : null}
      </div>
      {children}
    </header>
  );
}
