/**
 * Service worker registration, limited to the Approvals and Stop agents views (UI-016). The
 * shell calls this when one of those views opens; other pages never register it. The worker
 * itself (public/sw.js) also only serves those two views and never touches /api.
 */
export const PWA_PATHS = ["/approvals", "/stop"];

export function isPwaPath(pathname: string): boolean {
  return PWA_PATHS.some((p) => pathname === p || pathname.startsWith(`${p}/`));
}

let registered = false;

export async function registerServiceWorker(): Promise<boolean> {
  if (registered) return true;
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) return false;
  // Development serves modules the worker must not cache.
  if (!import.meta.env.PROD) return false;
  try {
    const base = new URL("./", document.baseURI);
    await navigator.serviceWorker.register(new URL("sw.js", base).toString(), { scope: base.pathname });
    registered = true;
    return true;
  } catch {
    return false; // the views still work without it, only not offline
  }
}
