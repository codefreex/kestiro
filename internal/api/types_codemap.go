// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import "time"

// CodeMap is GET /projects/{id}/codemap: every file of the project folder
// (the same list a scan reads) with the open findings in each. Console type:
// web/console/src/features/codemap/types.ts.
type CodeMap struct {
	ProjectID   string `json:"project_id"`
	ProjectName string `json:"project_name"`
	// Inventory says whether files without findings are listed: complete,
	// truncated (more than MaxCodeMapFiles), skipped (scope=findings) or
	// unavailable (the folder could not be read).
	Inventory string `json:"inventory"`
	// FilesTotal is the number of files in the project folder, when it was read.
	FilesTotal          *int          `json:"files_total,omitempty"`
	FilesWithFindings   int           `json:"files_with_findings"`
	OpenFindings        int           `json:"open_findings"`
	FindingsWithoutFile int           `json:"findings_without_file"`
	Files               []CodeMapFile `json:"files"`
	LastScanAt          *time.Time    `json:"last_scan_at,omitempty"`
	GeneratedAt         time.Time     `json:"generated_at"`
}

// CodeMapFile is one file. Findings is absent when the file has none open.
type CodeMapFile struct {
	Path  string `json:"path"`
	Bytes *int64 `json:"bytes,omitempty"`
	Lang  string `json:"lang,omitempty"`
	Test  bool   `json:"test,omitempty"`
	// Generated marks build output and bundles.
	Generated bool `json:"generated,omitempty"`
	// Missing marks a file named by a finding that is no longer in the folder.
	Missing  bool           `json:"missing,omitempty"`
	Findings *CodeMapCounts `json:"findings,omitempty"`
}

// CodeMapCounts counts a file's open findings by severity and by proof label.
type CodeMapCounts struct {
	Critical         int `json:"critical"`
	High             int `json:"high"`
	Medium           int `json:"medium"`
	Low              int `json:"low"`
	Info             int `json:"info"`
	Verified         int `json:"verified"`
	Likely           int `json:"likely"`
	Lead             int `json:"lead"`
	VerifiedCritical int `json:"verified_critical"`
	VerifiedHigh     int `json:"verified_high"`
}

// FindingFlow is GET /findings/{id}/flow: how untrusted input reaches the
// finding's line, worked out now from the code in the project folder.
type FindingFlow struct {
	FindingUID string `json:"finding_uid"`
	FindingID  string `json:"finding_id"`
	// Status: traced (steps from source to sink), single_place (the problem is
	// at one line; steps holds that line), not_found (the current code no
	// longer has it), unsupported (this kind of finding has no data flow) or
	// unreadable (the file could not be read).
	Status    string         `json:"status"`
	Steps     []CodeFlowStep `json:"steps"`
	CheckedAt time.Time      `json:"checked_at"`
}

// CodeFlowStep is a data flow step with the lines around it.
type CodeFlowStep struct {
	DataFlowStep
	Excerpt *CodeExcerpt `json:"excerpt,omitempty"`
}

// CodeExcerpt is a few lines of a file starting at StartLine.
type CodeExcerpt struct {
	StartLine int    `json:"start_line"`
	Text      string `json:"text"`
}
