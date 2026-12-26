import { Card, PageHeader } from "@kestiro/ui";
import { routeById, type RouteId } from "../app/routeMeta";
import { usePageTitle } from "./usePageTitle";

/**
 * Holds the place of a page whose feature is still being built: the page header, what the page
 * will let you do, and a plain sentence that nothing is set up here yet. It never shows rows,
 * numbers or sample results it does not have.
 */
export function ComingSoonPage({ id, points }: { id: RouteId; points: string[] }) {
  const route = routeById(id);
  usePageTitle(route.title);
  const Icon = route.icon;
  return (
    <>
      <PageHeader title={route.title} description={route.description} />
      <Card className="max-w-[720px]">
        <div className="flex items-start gap-3">
          <div aria-hidden className="flex size-10 shrink-0 items-center justify-center rounded-menu bg-hover text-text-2 [&_svg]:size-5">
            <Icon />
          </div>
          <div className="min-w-0">
            <h2 className="text-subheading text-text">{route.title} is coming to the console</h2>
            <p className="mt-1 text-body-sm text-text-2">This page is not available in this build yet. When it is, you will be able to:</p>
            <ul className="mt-3 flex list-disc flex-col gap-1.5 pl-5 text-body-sm text-text">
              {points.map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
            <p className="mt-3 text-label text-text-2">Nothing is set up here yet, so there is nothing to show.</p>
          </div>
        </div>
      </Card>
    </>
  );
}
