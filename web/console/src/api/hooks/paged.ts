import { useInfiniteQuery, type InfiniteData, type QueryKey } from "@tanstack/react-query";
import type { ListParams, Page } from "../types";

/**
 * Cursor-paged list as an infinite query. `data.pages` holds the pages; use `pageItems(data)` for
 * one flat array, `fetchNextPage()` for "Load more", `hasNextPage` to show it.
 */
export function useCursorList<T, F extends ListParams, P extends Page<T> = Page<T>>(
  key: QueryKey,
  fetchPage: (params: F, opts: { signal?: AbortSignal }) => Promise<P>,
  params: F,
  options: { enabled?: boolean; refetchInterval?: number | false } = {},
) {
  return useInfiniteQuery({
    queryKey: key,
    queryFn: ({ pageParam, signal }) => fetchPage({ ...params, cursor: pageParam }, { signal }),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last: P) => last.next_cursor ?? undefined,
    enabled: options.enabled,
    refetchInterval: options.refetchInterval,
  });
}

export function pageItems<T>(data: InfiniteData<Page<T>> | undefined): T[] {
  return data ? data.pages.flatMap((p) => p.items) : [];
}

export function pageTotal<T>(data: InfiniteData<Page<T>> | undefined): number | undefined {
  return data?.pages[0]?.total;
}
