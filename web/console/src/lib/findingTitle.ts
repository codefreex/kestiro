/**
 * A finding's title as people read it. Dependency findings are titled "<package> <version>: <text>",
 * and when the advisory has no summary the scanner fills <text> with the package's own description
 * ("Flask is a web server gateway interface…"), which says nothing about the flaw. That case reads
 * "<package> <version> has a known vulnerability" (plus the advisory id when known); every other
 * title is shown as it is.
 */
export function findingTitle(title: string, advisory?: string): string {
  const m = /^(\S+) (\S+): (.+)$/.exec(title);
  if (!m) return title;
  const [, pkg, version, text] = m as unknown as [string, string, string, string];
  const name = pkg.split("/").pop() ?? pkg;
  // A package description starts with the package's own name followed by "is" ("Flask is a…").
  const describesPackage = new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b[^.]{0,40}\\b(is|are)\\b`, "i").test(text);
  if (!describesPackage) return title;
  const id = advisory && /^(GHSA|CVE|PYSEC|OSV|RUSTSEC|GO)-/i.test(advisory) ? ` (${advisory})` : "";
  return `${pkg} ${version} has a known vulnerability${id}`;
}
