import * as React from "react";
import type { RouteId } from "./routeMeta";

type PageModule = { default: React.ComponentType };

/**
 * Lazy route modules, one per page. Each module default-exports its page component and owns
 * everything under `/<path>/*` (it can declare its own <Routes> for detail pages).
 */
export const routeModules: Record<RouteId, () => Promise<PageModule>> = {
  overview: () => import("../features/overview/OverviewPage"),
  findings: () => import("../features/findings/FindingsPage"),
  scans: () => import("../features/scans/ScansPage"),
  fixes: () => import("../features/fixes/FixesPage"),
  "live-tests": () => import("../features/livetests/LiveTestsPage"),
  disclosure: () => import("../features/disclosure/DisclosurePage"),
  reports: () => import("../features/reports/ReportsPage"),
  agents: () => import("../features/agents/AgentsPage"),
  approvals: () => import("../features/approvals/ApprovalsPage"),
  recovery: () => import("../features/recovery/RecoveryPage"),
  runtime: () => import("../features/runtime/RuntimePage"),
  assets: () => import("../features/assets/AssetsPage"),
  accounts: () => import("../features/posture/AccountsPage"),
  incidents: () => import("../features/incidents/IncidentsPage"),
  coverage: () => import("../features/coverage/CoveragePage"),
  "protection-tests": () => import("../features/protection-tests/ProtectionTestsPage"),
  threads: () => import("../features/missions/ThreadsPage"),
  memory: () => import("../features/missions/MemoryPage"),
  "fix-memory": () => import("../features/fixes/FixMemoryPage"),
  computers: () => import("../features/missions/ComputersPage"),
  "scheduled-jobs": () => import("../features/watchers/ScheduledJobsPage"),
  skills: () => import("../features/skills/SkillsPage"),
  extensions: () => import("../features/extensions/ExtensionsPage"),
  "model-tests": () => import("../features/evaluations/ModelTestsPage"),
  settings: () => import("../features/settings/SettingsPage"),
};

const cache = new Map<RouteId, React.LazyExoticComponent<React.ComponentType>>();

export function lazyPage(id: RouteId): React.LazyExoticComponent<React.ComponentType> {
  let c = cache.get(id);
  if (!c) {
    c = React.lazy(routeModules[id]);
    cache.set(id, c);
  }
  return c;
}

/** Start loading a page's code before it is opened (hover or focus on its nav link). */
export function preloadPage(id: RouteId) {
  void routeModules[id]().catch(() => {});
}
