import * as React from "react";
import { WifiOff } from "lucide-react";
import { Banner } from "../Banner/Banner";

/** Tracks navigator.onLine. */
export function useOnlineStatus(): boolean {
  const subscribe = React.useCallback((cb: () => void) => {
    window.addEventListener("online", cb);
    window.addEventListener("offline", cb);
    return () => {
      window.removeEventListener("online", cb);
      window.removeEventListener("offline", cb);
    };
  }, []);
  return React.useSyncExternalStore(
    subscribe,
    () => (typeof navigator === "undefined" ? true : navigator.onLine),
    () => true,
  );
}

export interface OfflineBannerProps {
  /** Force the state (tests, or when the app knows better than the browser, e.g. the API is unreachable). */
  offline?: boolean;
  /** What still works while offline. */
  whatStillWorks?: React.ReactNode;
  /** Button shown at the end (Retry now). */
  action?: React.ReactNode;
  className?: string;
}

/** Shows only while offline: says so plainly and what still works. */
export function OfflineBanner({ offline, whatStillWorks, action, className }: OfflineBannerProps) {
  const online = useOnlineStatus();
  const isOffline = offline ?? !online;
  if (!isOffline) return null;
  return (
    <Banner tone="warn" icon={<WifiOff />} title="You are offline" action={action} className={className}>
      {whatStillWorks ?? "You can still read what is on screen. Changes are not sent while you are offline; try again when the connection is back."}
    </Banner>
  );
}
