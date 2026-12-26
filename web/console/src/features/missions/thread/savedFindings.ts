import type { MissionFinding } from "../api/types";

/**
 * A thread lists every finding it saved or looked at. The server says which is which
 * (`relation`); a finding without it (threads recorded before the field existed) counts as a
 * reference, so the page never claims more than it knows.
 */
export function splitFindings(findings: ReadonlyArray<MissionFinding>): { saved: MissionFinding[]; referenced: MissionFinding[] } {
  const saved: MissionFinding[] = [];
  const referenced: MissionFinding[] = [];
  for (const f of findings) (f.relation === "saved" ? saved : referenced).push(f);
  return { saved, referenced };
}
