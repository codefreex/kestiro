import { usePersistentState } from "@kestiro/ui";
import type { RunLocation, RunsOn } from "../../features/missions/api/types";

/** Where new threads run by default (the sidebar footer switcher and the composer's chip). */
export function useDefaultPlace(): [RunsOn, (p: RunsOn) => void] {
  const [place, setPlace] = usePersistentState<RunsOn>("kestiro.console.runs-on", "this_computer");
  return [place === "kestiro_cloud" || place === "repository" ? place : "this_computer", setPlace];
}

export const placeWords: Record<RunsOn, { label: string; short: string }> = {
  this_computer: { label: "This computer", short: "Local" },
  kestiro_cloud: { label: "Kestiro Cloud", short: "Cloud" },
  repository: { label: "GitHub repository", short: "Repository" },
};

/** The label people see for a place: the repository's owner/name and branch when there is one. */
export function placeLabel(id: RunsOn, locations?: ReadonlyArray<RunLocation>): string {
  const l = locations?.find((x) => x.id === id);
  if (id === "repository" && l?.repository) return l.repository.branch ? `${l.repository.name} · ${l.repository.branch}` : l.repository.name;
  return placeWords[id].label;
}

/**
 * The chosen place, and when it cannot take threads, the location record with the reason. The
 * composer then refuses to start until the person picks another place: a thread never moves to
 * another place silently.
 */
export function effectivePlace(chosen: RunsOn, locations: ReadonlyArray<RunLocation> | undefined): { place: RunsOn; blocked?: RunLocation } {
  if (chosen === "this_computer") return { place: chosen };
  const l = locations?.find((x) => x.id === chosen);
  if (l?.available) return { place: chosen };
  // Not known yet (still loading, or the check failed): never start there on a guess.
  return { place: chosen, blocked: l ?? { ...fallbackLocations.find((x) => x.id === chosen)!, reason: "Kestiro could not check this place yet." } };
}

/** What each place means, for when the live check has not answered. Only This computer is usable. */
export const fallbackLocations: RunLocation[] = [
  {
    id: "this_computer",
    label: "This computer",
    available: true,
    code_goes: "Your code stays on this computer. Kestiro sends the parts it reads to the model you choose, with secrets removed.",
    result: "Changes stay on a local branch. Nothing is pushed or opened without your click.",
  },
  { id: "kestiro_cloud", label: "Kestiro Cloud", available: false, reason: "Kestiro could not check this place yet.", code_goes: "Kestiro Cloud clones your repository onto a separate server. This computer sends no code.", result: "The thread stays in Kestiro Cloud, with its answers, findings and drafted changes." },
  { id: "repository", label: "GitHub repository", available: false, reason: "Kestiro could not check this place yet.", code_goes: "Kestiro Cloud clones the repository onto a separate server.", result: "A pull request opens only when you click Open pull request." },
];

/** The live places, with the fallback for any the check has not answered (This computer always listed). */
export function withFallback(items: ReadonlyArray<RunLocation> | undefined): RunLocation[] {
  return fallbackLocations.map((f) => items?.find((x) => x.id === f.id) ?? f);
}
