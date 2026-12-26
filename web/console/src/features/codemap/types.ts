// Types of the code-visual API (cli/internal/api/types_codemap.go). The Go test
// TestCodeMap_GoTypesMatchConsoleTypes keeps the two in step.
import type { DataFlowStep, ISODate } from "../../api";

/** GET /projects/{id}/codemap: the project's files with the open findings in each. */
export interface CodeMap {
  project_id: string;
  project_name: string;
  /** complete · truncated (over 50,000 files) · skipped (scope=findings) · unavailable (folder unreadable) */
  inventory: "complete" | "truncated" | "skipped" | "unavailable";
  files_total?: number;
  files_with_findings: number;
  open_findings: number;
  findings_without_file: number;
  files: CodeMapFile[];
  last_scan_at?: ISODate;
  generated_at: ISODate;
}

export interface CodeMapFile {
  path: string;
  bytes?: number;
  lang?: string;
  test?: boolean;
  /** Build output or a bundle. */
  generated?: boolean;
  /** Named by a finding but no longer in the project folder. */
  missing?: boolean;
  findings?: CodeMapCounts;
}

export interface CodeMapCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  verified: number;
  likely: number;
  lead: number;
  verified_critical: number;
  verified_high: number;
}

/** GET /findings/{id}/flow: how input reaches the finding, worked out from the current code. */
export interface FindingFlow {
  finding_uid: string;
  finding_id: string;
  status: "traced" | "single_place" | "not_found" | "unsupported" | "unreadable";
  steps: CodeFlowStep[];
  checked_at: ISODate;
}

export interface CodeFlowStep extends DataFlowStep {
  excerpt?: CodeExcerpt;
}

export interface CodeExcerpt {
  start_line: number;
  text: string;
}
