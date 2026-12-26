import { EmptyState, PageHeader } from "@kestiro/ui";
import { routeById, type RouteId } from "../app/routeMeta";
import { usePageTitle } from "./usePageTitle";

/**
 * Holds a page's place until its feature lands: the page header, then an empty state that says
 * plainly this view is not in this build, and the terminal command that shows the same thing.
 * It never shows rows or numbers it does not have.
 */
export function PlaceholderPage({ id }: { id: RouteId }) {
  const route = routeById(id);
  usePageTitle(route.title);
  const Icon = route.icon;
  return (
    <>
      <PageHeader title={route.title} description={route.description} />
      <EmptyState
        icon={<Icon />}
        title={`${route.title} is not in this build of the console yet`}
        description="Everything on this page is already available in the terminal. Run the command below to see it."
        command={route.command}
      />
    </>
  );
}
