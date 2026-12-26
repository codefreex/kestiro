import * as React from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { cn } from "../../lib/cn";
import { Button } from "../Button/Button";

export interface PaginationProps {
  /** Cursor of the previous page; null or undefined when this is the first page. */
  prevCursor?: string | null;
  /** Cursor of the next page; null or undefined when this is the last page. */
  nextCursor?: string | null;
  /** Load a page by cursor (`?cursor=&limit=` in the API). */
  onPageChange: (cursor: string, direction: "prev" | "next") => void;
  /** "Showing 51–100" or "100 of about 2,400". Optional; cursors rarely know the total. */
  summary?: React.ReactNode;
  /** Page size options; shows a size picker when given with onLimitChange. */
  limit?: number;
  limitOptions?: ReadonlyArray<number>;
  onLimitChange?: (limit: number) => void;
  loading?: boolean;
  className?: string;
}

/** Previous / Next for cursor-paginated lists. */
export function Pagination({ prevCursor, nextCursor, onPageChange, summary, limit, limitOptions, onLimitChange, loading, className }: PaginationProps) {
  const id = React.useId();
  return (
    <nav aria-label="Pagination" className={cn("flex flex-wrap items-center gap-2 text-label font-normal text-text-2", className)}>
      {summary ? (
        <span aria-live="polite" className="mr-auto">
          {summary}
        </span>
      ) : (
        <span className="mr-auto" />
      )}
      {limit && limitOptions && onLimitChange ? (
        <span className="inline-flex items-center gap-1.5">
          <label htmlFor={id}>Rows</label>
          <select
            id={id}
            value={limit}
            onChange={(e) => onLimitChange(Number(e.target.value))}
            className="h-control-sm cursor-pointer rounded-control border border-border-2 bg-panel px-1.5 text-label text-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
          >
            {limitOptions.map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
        </span>
      ) : null}
      <Button size="sm" icon={<ChevronLeft aria-hidden />} disabled={!prevCursor || loading} onClick={() => prevCursor && onPageChange(prevCursor, "prev")}>
        Previous
      </Button>
      <Button size="sm" iconEnd={<ChevronRight aria-hidden />} disabled={!nextCursor || loading} onClick={() => nextCursor && onPageChange(nextCursor, "next")}>
        Next
      </Button>
    </nav>
  );
}
