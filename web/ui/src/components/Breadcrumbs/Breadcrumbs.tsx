import * as React from "react";
import { ChevronRight } from "lucide-react";
import { cn } from "../../lib/cn";

export interface Crumb {
  label: string;
  href?: string;
  onClick?: () => void;
}

export interface BreadcrumbsProps {
  items: ReadonlyArray<Crumb>;
  /** Render links with your router. */
  renderLink?: (crumb: Crumb, props: { href?: string; className: string; children: React.ReactNode }) => React.ReactElement;
  className?: string;
}

/** Where this page sits: Workspace / Findings / Finding 12. The last item is the current page. */
export function Breadcrumbs({ items, renderLink, className }: BreadcrumbsProps) {
  return (
    <nav aria-label="Breadcrumb" className={className}>
      <ol className="flex flex-wrap items-center gap-1 text-label font-normal text-text-2">
        {items.map((c, i) => {
          const last = i === items.length - 1;
          const linkClass =
            "rounded-[4px] text-text-2 no-underline hover:text-text hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus";
          return (
            <li key={`${c.label}-${i}`} className="inline-flex min-w-0 items-center gap-1">
              {last ? (
                <span aria-current="page" className="truncate font-medium text-text">
                  {c.label}
                </span>
              ) : c.href || c.onClick ? (
                renderLink && c.href ? (
                  renderLink(c, { href: c.href, className: linkClass, children: c.label })
                ) : (
                  <a
                    href={c.href ?? "#"}
                    className={linkClass}
                    onClick={(e) => {
                      if (c.onClick) {
                        e.preventDefault();
                        c.onClick();
                      }
                    }}
                  >
                    {c.label}
                  </a>
                )
              ) : (
                <span className="truncate">{c.label}</span>
              )}
              {last ? null : <ChevronRight aria-hidden className="size-3.5 shrink-0 text-text-2" />}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
