import * as React from "react";
import { Lock } from "lucide-react";
import { EmptyState, ErrorState, GlyphLinkLost, LoadingState, useOnlineStatus } from "@kestiro/ui";
import { describeError, isApiError } from "../api/client";

/** Shown when the API answers 403 for this page or object. */
export function NoPermissionState({ what = "this page" }: { what?: string }) {
  return (
    <EmptyState
      icon={<Lock />}
      title={`You do not have access to ${what}`}
      description="This needs the owner of this Kestiro install. Run the command from the terminal as that user, or ask them."
    />
  );
}

/** Shown when the browser is offline and the page has nothing cached to show. */
export function OfflineState() {
  return (
    <EmptyState
      glyph={<GlyphLinkLost reconnecting />}
      title="You are offline"
      description="This page needs a connection to Kestiro. It loads by itself when the connection is back."
    />
  );
}

interface QueryLike<T> {
  data: T | undefined;
  error: unknown;
  isPending: boolean;
  isError: boolean;
  refetch: () => unknown;
}

export interface QueryStateProps<T> {
  query: QueryLike<T>;
  /** Read by screen readers while loading: "Loading findings". */
  loadingLabel: string;
  /** What failed: "Could not load findings". */
  errorTitle: string;
  loadingVariant?: "spinner" | "skeleton" | "table";
  isEmpty?: (data: T) => boolean;
  /** The empty state (an EmptyState with the one action that fills the page). */
  empty?: React.ReactNode;
  /** Name used in the no-permission message: "findings". */
  what?: string;
  children: (data: T) => React.ReactNode;
}

/**
 * Every screen's states in one place: loading (after 250 ms), error with retry, no permission,
 * offline, empty, then the data. "Kestiro is not running" and "open the link" are handled once
 * by the shell, not here.
 */
export function QueryState<T>({ query, loadingLabel, errorTitle, loadingVariant = "skeleton", isEmpty, empty, what, children }: QueryStateProps<T>) {
  const online = useOnlineStatus();
  if (query.isPending) return <LoadingState loading variant={loadingVariant} label={loadingLabel} />;
  if (query.isError) {
    const e = query.error;
    if (isApiError(e) && e.kind === "forbidden") return <NoPermissionState what={what} />;
    if (!online) return <OfflineState />;
    const d = describeError(e);
    return (
      <ErrorState
        title={errorTitle}
        description={d.detail ?? d.title}
        reference={d.reference}
        onRetry={async () => {
          await query.refetch();
        }}
      />
    );
  }
  const data = query.data as T;
  if (isEmpty && isEmpty(data) && empty) return <>{empty}</>;
  return <>{children(data)}</>;
}
