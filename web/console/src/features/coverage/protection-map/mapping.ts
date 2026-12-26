import type { Coverage, CoverageDomain, CoverageDomainKey, CoverageState } from "../../../api";

/**
 * The seven modules of the 3D Protection map and the coverage areas each one stands for
 * (docs/prd/24 section 3). Fixed, so people learn it once. `node` is the module's node name in
 * Kestiro-Infrastructure.glb (three.js sanitizes it: spaces become underscores). The center module
 * has `node: null`: its node carries an internal name, so the scene finds it as the module at the
 * origin of the model.
 */
export type ModuleId = "identity_cloud" | "edge" | "code_ai" | "servers" | "data" | "external" | "validation";

export interface MapModule {
  id: ModuleId;
  node: string | null;
  name: string;
  domains: CoverageDomainKey[];
  /** Keyboard 1–7 on the stage. */
  key: string;
}

export const mapModules: ReadonlyArray<MapModule> = [
  { id: "identity_cloud", node: null, name: "Identity and cloud", domains: ["identity", "cloud_kubernetes"], key: "1" },
  { id: "edge", node: "Edge gateway", name: "Edge, apps and APIs", domains: ["apps_apis", "network_edge"], key: "2" },
  { id: "code_ai", node: "Compute core", name: "Code, CI/CD and AI agents", domains: ["code_supply_chain", "ci_cd", "ai_agents"], key: "3" },
  { id: "servers", node: "Server spire", name: "Endpoints and servers", domains: ["endpoints_servers"], key: "4" },
  { id: "data", node: "Data vault", name: "Data, SaaS and backups", domains: ["data_saas", "backups_recovery"], key: "5" },
  { id: "external", node: "Radar array", name: "External surface and vendors", domains: ["email_domains", "third_parties"], key: "6" },
  // Continuous validation has no coverage area of its own in the API; it shows no status until one exists.
  { id: "validation", node: "Sentry drone", name: "Continuous validation", domains: [], key: "7" },
];

/** Every one of the twelve areas belongs to exactly one module (tested). */
export function moduleForDomain(key: CoverageDomainKey): MapModule {
  const m = mapModules.find((x) => x.domains.includes(key));
  if (!m) throw new Error(`no module for ${key}`);
  return m;
}

/**
 * A module's status, read in one second (24 section 4.1):
 * - critical: a confirmed critical finding is open in one of its areas;
 * - needs_work: open findings, or an area that is not covered;
 * - holding: every area covered and nothing open (shown as "No open issues");
 * - unknown: no area reported (continuous validation).
 */
export type ModuleStatus = "critical" | "needs_work" | "holding" | "unknown";

export interface ModuleView extends MapModule {
  status: ModuleStatus;
  areas: CoverageDomain[];
  openFindings: number;
  openCritical: number;
  controls: number;
  notCovered: number;
  /** The weakest coverage state among its areas. */
  weakest?: CoverageState;
}

const stateRank: Record<CoverageState, number> = { protected: 0, can_act: 1, monitored: 2, not_covered: 3 };

export function moduleViews(coverage: Coverage): ModuleView[] {
  return mapModules.map((m) => {
    const areas = m.domains.map((k) => coverage.domains.find((d) => d.key === k)).filter((d): d is CoverageDomain => !!d);
    const openFindings = areas.reduce((n, d) => n + d.open_findings, 0);
    const openCritical = areas.reduce((n, d) => n + (d.open_confirmed_critical ?? 0), 0);
    const controls = areas.reduce((n, d) => n + d.controls, 0);
    const notCovered = areas.filter((d) => d.state === "not_covered").length;
    const weakest = areas.length ? areas.reduce((w, d) => (stateRank[d.state] > stateRank[w] ? d.state : w), areas[0]!.state) : undefined;
    const status: ModuleStatus = areas.length === 0 ? "unknown" : openCritical > 0 ? "critical" : openFindings > 0 || notCovered > 0 ? "needs_work" : "holding";
    return { ...m, status, areas, openFindings, openCritical, controls, notCovered, weakest };
  });
}

export const moduleStatusWords: Record<ModuleStatus, string> = {
  critical: "Confirmed critical",
  needs_work: "Needs work",
  holding: "No open issues",
  unknown: "No status reported",
};

/** One sentence for the top of the map: "One confirmed critical in Edge, apps and APIs. Every other area is holding." */
export function headline(views: ModuleView[]): string {
  const critical = views.filter((v) => v.status === "critical");
  const work = views.filter((v) => v.status === "needs_work");
  if (critical.length > 0) {
    const n = critical.reduce((s, v) => s + v.openCritical, 0);
    const where = critical.map((v) => v.name).join(" and ");
    const rest = work.length ? `${work.length} other ${work.length === 1 ? "module needs" : "modules need"} work.` : "Nothing is open anywhere else.";
    return `${n === 1 ? "One confirmed critical" : `${n} confirmed criticals`} in ${where}. ${rest}`;
  }
  if (work.length > 0) return `No confirmed criticals. ${work.length} ${work.length === 1 ? "module needs" : "modules need"} work.`;
  if (views.some((v) => v.status === "holding")) return "No confirmed criticals and nothing open in any covered module.";
  return "No coverage reported yet.";
}
