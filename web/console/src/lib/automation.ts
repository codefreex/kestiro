import { autonomyModes } from "@kestiro/ui";
import type { AutomationLevel, Environment } from "../api/types";

/**
 * Automation levels in the words customers see (docs/analysis/prd-gap-analysis.md section 7).
 * The API sends the integer; the internal level codes are never shown.
 */
export interface AutomationLevelInfo {
  level: AutomationLevel;
  label: string;
  description: string;
}

/** The shared words from @kestiro/ui, indexed by the API's integer level. */
export const automationLevels: ReadonlyArray<AutomationLevelInfo> = autonomyModes.map((m, i) => ({
  level: i as AutomationLevel,
  label: m.label,
  description: m.description,
}));

export function levelInfo(level: AutomationLevel): AutomationLevelInfo {
  return automationLevels[level] ?? automationLevels[0]!;
}

export function levelLabel(level: AutomationLevel): string {
  return levelInfo(level).label;
}

/** Default maximum per environment (ADR 0001 D40: production stops at Ask first). */
export const defaultMaxLevel: Record<Environment, AutomationLevel> = { lab: 4, staging: 3, production: 2 };

export const environmentLabels: Record<Environment, string> = { lab: "Lab", staging: "Staging", production: "Production" };

export const environmentOrder: Environment[] = ["production", "staging", "lab"];

/** Raising a maximum above the environment's default needs a reason of at least this length. */
export const RAISE_REASON_MIN = 10;

export function isAboveDefault(env: Environment, maxLevel: AutomationLevel): boolean {
  return maxLevel > defaultMaxLevel[env];
}
