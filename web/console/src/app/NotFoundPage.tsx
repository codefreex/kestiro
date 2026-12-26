import { Link, useLocation } from "react-router";
import { buttonVariants, ShortcutKeys } from "@kestiro/ui";
import { usePageTitle } from "../components/usePageTitle";

/** Typographic not-found page: what happened, the path asked for, and two ways on. */
export default function NotFoundPage() {
  usePageTitle("Page not found");
  const { pathname } = useLocation();
  return (
    <div className="flex flex-col items-center gap-3 px-6 py-12 text-center">
      <h1 className="font-display text-title text-text">Page not found</h1>
      <p className="max-w-full break-all font-mono text-body-sm text-text-2" data-testid="missing-path">
        {pathname}
      </p>
      <p className="max-w-[460px] text-body-sm text-text-2">The address may be mistyped, or the page moved.</p>
      <div className="mt-2 flex flex-wrap items-center justify-center gap-3">
        <Link to="/findings" className={buttonVariants({ variant: "primary" })}>
          Go to Findings
        </Link>
        <span className="flex items-center gap-1.5 text-body-sm text-text-2">
          Search <ShortcutKeys keys="mod+k" />
        </span>
      </div>
    </div>
  );
}
