// The terminal commands shown with a finding. Each one is a real `kestiro` command
// (cli/internal/cli): `verify <finding>...`, `fix <finding>...`, `findings show <KST-id>` and
// `findings update <KST-id> --status open`. KST numbers belong to a project, and the CLI reads the
// project from the folder it runs in (or --project), so the console says where to run them.
import type { FindingDetail } from "../../../api";

export interface FindingCommand {
  /** What the command does, in plain words. */
  label: string;
  command: string;
}

/** Characters a KST id can have; anything else is never put in a command. */
const ID_RE = /^KST-\d+$/;

/**
 * The next step for the finding's state, then the command that shows it.
 *
 *   open or being fixed, not confirmed  kestiro verify KST-12   (reproduce it)
 *   open, confirmed                     kestiro fix KST-12      (write and test a fix)
 *   being fixed, confirmed              kestiro verify KST-12   (check the proof again)
 *   fixed, risk accepted, not reproduced  kestiro findings update KST-12 --status open
 */
export function findingCommands(f: Pick<FindingDetail, "id" | "status" | "label">): FindingCommand[] {
  if (!ID_RE.test(f.id)) return [];
  const show: FindingCommand = { label: "Show it", command: `kestiro findings show ${f.id}` };
  const closed = f.status === "fixed" || f.status === "accepted" || f.status === "not_reproduced";
  if (closed) return [{ label: "Reopen it", command: `kestiro findings update ${f.id} --status open` }, show];
  if (f.label !== "verified") return [{ label: "Reproduce it", command: `kestiro verify ${f.id}` }, show];
  if (f.status === "fixing") return [{ label: "Check the proof again", command: `kestiro verify ${f.id}` }, show];
  return [{ label: "Fix it", command: `kestiro fix ${f.id}` }, show];
}
