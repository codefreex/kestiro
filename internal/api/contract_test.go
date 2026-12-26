// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// tsInterfaces reads the console's hand-written API types
// (cli/web/console/src/api/types.ts): for each `export interface`, its own
// top-level fields (name -> optional) and what it extends.
func tsInterfaces(t *testing.T) (map[string]map[string]bool, map[string][]string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "web", "console", "src", "api", "types.ts"))
	if err != nil {
		t.Fatalf("read the console types: %v", err)
	}
	src := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(b), "")
	src = regexp.MustCompile(`//[^\n]*`).ReplaceAllString(src, "")
	head := regexp.MustCompile(`export interface (\w+)(?:<[^>]*>)?(?:\s+extends\s+([^{]+))?\s*\{`)
	fields := map[string]map[string]bool{}
	bases := map[string][]string{}
	field := regexp.MustCompile(`^\s*(\w+)(\?)?\s*:`)
	for _, m := range head.FindAllStringSubmatchIndex(src, -1) {
		name := src[m[2]:m[3]]
		if m[4] >= 0 {
			for _, base := range strings.Split(src[m[4]:m[5]], ",") {
				base = strings.TrimSpace(base)
				if i := strings.Index(base, "<"); i >= 0 {
					base = base[:i]
				}
				bases[name] = append(bases[name], base)
			}
		}
		// Walk the body at depth 1 only.
		depth, start := 1, m[1]
		var stmt strings.Builder
		fs := map[string]bool{}
		flush := func() {
			if sm := field.FindStringSubmatch(stmt.String()); sm != nil {
				fs[sm[1]] = sm[2] == "?"
			}
			stmt.Reset()
		}
		for i := start; i < len(src) && depth > 0; i++ {
			c := src[i]
			switch c {
			case '{', '(', '[':
				depth++
			case '}', ')', ']':
				depth--
			}
			if depth == 0 {
				flush()
				break
			}
			if depth == 1 && (c == ';' || c == '\n') {
				flush()
				continue
			}
			if depth == 1 || stmt.Len() > 0 {
				stmt.WriteByte(c)
			}
		}
		fields[name] = fs
	}
	return fields, bases
}

// tsFields resolves an interface with everything it extends.
func tsFields(name string, fields map[string]map[string]bool, bases map[string][]string) map[string]bool {
	out := map[string]bool{}
	for _, b := range bases[name] {
		for k, v := range tsFields(b, fields, bases) {
			out[k] = v
		}
	}
	for k, v := range fields[name] {
		out[k] = v
	}
	return out
}

// goFields lists the JSON fields of a Go struct (embedded structs
// flattened): name -> omitempty.
func goFields(t reflect.Type) map[string]bool {
	out := map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if f.Anonymous && tag == "" {
			for k, v := range goFields(f.Type) {
				out[k] = v
			}
			continue
		}
		if tag == "-" || !f.IsExported() {
			continue
		}
		parts := strings.Split(tag, ",")
		omit := false
		for _, p := range parts[1:] {
			if p == "omitempty" || p == "omitzero" {
				omit = true
			}
		}
		out[parts[0]] = omit
	}
	return out
}

// TestContract_GoTypesMatchConsoleTypes checks every response type the
// console reads: each field the console expects exists in Go with the same
// name, a field the console needs (not optional) is always sent, and Go
// sends nothing the console does not know.
func TestContract_GoTypesMatchConsoleTypes(t *testing.T) {
	fields, bases := tsInterfaces(t)
	pairs := map[string]any{
		"Problem": Problem{}, "Actor": Actor{}, "SubjectRef": SubjectRef{}, "Money": Money{}, "Job": Job{},
		"EngineStatus": EngineStatus{}, "Status": Status{}, "ProjectRef": ProjectRef{}, "Project": Project{},
		"SeverityCounts": SeverityCounts{}, "StartScanRequest": StartScanRequest{}, "Scan": Scan{}, "ScanStep": ScanStep{}, "ScanPlan": ScanPlan{},
		"Location": Location{}, "ContextFactors": ContextFactors{}, "FindingSummary": FindingSummary{}, "FindingPage": FindingPage{},
		"Acceptance": Acceptance{}, "FindingEvent": FindingEvent{}, "FindingDetail": FindingDetail{}, "FindingOccurrence": FindingOccurrence{}, "UpdateFindingRequest": UpdateFindingRequest{},
		"BulkStatusRequest": BulkStatusRequest{}, "BulkStatusResult": BulkStatusResult{}, "SavedView": SavedView{}, "SavedViewInput": SavedViewInput{},
		"TestSummary": TestSummary{}, "FixCandidate": FixCandidate{}, "PullRequest": PullRequest{}, "FixSummary": FixSummary{}, "Fix": Fix{}, "TestRun": TestRun{},
		"Agent": Agent{}, "PolicySummary": PolicySummary{}, "Policy": Policy{}, "PolicyLintIssue": PolicyLintIssue{}, "PolicyLintResult": PolicyLintResult{},
		"GuardSession": GuardSession{}, "ChainVerification": ChainVerification{}, "GuardSessionDetail": GuardSessionDetail{}, "GuardCall": GuardCall{},
		"ReplayResult": ReplayResult{}, "KillSwitchOn": KillSwitchOn{}, "KillState": KillState{}, "KillRequest": KillRequest{}, "KillResult": KillResult{},
		"ResumeRequest": ResumeRequest{}, "KillEvent": KillEvent{}, "SetAgentModeRequest": SetAgentModeRequest{}, "SignPolicyRequest": SignPolicyRequest{},
		"Approval": Approval{}, "DecideApprovalRequest": DecideApprovalRequest{}, "CaptureSource": CaptureSource{}, "RecoverySession": RecoverySession{},
		"Recovery": Recovery{}, "RecoveryOperation": RecoveryOperation{}, "RecoveryPreview": RecoveryPreview{}, "ApplyRecoveryRequest": ApplyRecoveryRequest{},
		"RecoveryCheckResult": RecoveryCheckResult{}, "RuntimeEvent": RuntimeEvent{}, "BlockRule": BlockRule{}, "Asset": Asset{},
		"AddAssetRequest": AddAssetRequest{}, "AssetVerifyResult": AssetVerifyResult{}, "GenerateReportRequest": GenerateReportRequest{}, "Report": Report{},
		"EvidenceVerification": EvidenceVerification{}, "ModelInfo": ModelInfo{}, "ProviderInfo": ProviderInfo{}, "ModelChoice": ModelChoice{},
		"ModelSettings": ModelSettings{}, "ModelTestResult": ModelTestResult{}, "BudgetLimits": BudgetLimits{}, "BudgetWindow": BudgetWindow{},
		"ModelUsage": ModelUsage{}, "BudgetSettings": BudgetSettings{}, "EnvironmentAutomation": EnvironmentAutomation{},
		"AutomationSettings": AutomationSettings{}, "NotificationEvents": NotificationEvents{}, "NotificationSettings": NotificationSettings{},
		"NotificationTestResult": NotificationTestResult{}, "Preferences": Preferences{}, "CoverageDomain": CoverageDomain{}, "Coverage": Coverage{},
		"Proof": Proof{}, "DataFlowStep": DataFlowStep{}, "Control": Control{}, "Playbook": Playbook{}, "Incident": Incident{}, "TimelineEntry": TimelineEntry{}, "Deadline": Deadline{},
	}
	// Request bodies the console sends may leave out optional fields; the
	// server decodes them, so "always sent" does not apply.
	requests := map[string]bool{"StartScanRequest": true, "UpdateFindingRequest": true, "BulkStatusRequest": true, "SavedViewInput": true,
		"KillRequest": true, "ResumeRequest": true, "SetAgentModeRequest": true, "SignPolicyRequest": true, "DecideApprovalRequest": true,
		"ApplyRecoveryRequest": true, "AddAssetRequest": true, "GenerateReportRequest": true, "ModelChoice": true}
	// The parser must see real interfaces, inherited fields included.
	fd := tsFields("FindingDetail", fields, bases)
	_, hasDF := fd["data_flow"]
	_, hasUID := fd["uid"]
	if !hasDF || !hasUID || len(fd) < 30 {
		t.Fatalf("types.ts was not read as expected: FindingDetail has %d fields", len(fd))
	}
	// The comparison must catch a wrong type: a missing needed field, an
	// optional-in-Go needed field, and an unknown field.
	type wrong struct {
		Kind  string `json:"kind,omitempty"`
		Extra string `json:"extra"`
	}
	if errs := compareShapes("Actor", tsFields("Actor", fields, bases), goFields(reflect.TypeOf(wrong{})), false); len(errs) != 3 {
		t.Fatalf("the shape check missed problems: %v", errs)
	}
	if st := fields["Status"]; len(st) < 15 {
		t.Fatalf("types.ts was not read as expected: Status has %d fields", len(st))
	}
	names := make([]string, 0, len(pairs))
	for n := range pairs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, ok := fields[name]; !ok {
			t.Errorf("types.ts has no interface %s", name)
			continue
		}
		for _, msg := range compareShapes(name, tsFields(name, fields, bases), goFields(reflect.TypeOf(pairs[name])), requests[name]) {
			t.Error(msg)
		}
	}
}

func compareShapes(name string, ts, gf map[string]bool, request bool) []string {
	var errs []string
	for f, optional := range ts {
		omit, ok := gf[f]
		if !ok {
			if !optional {
				errs = append(errs, name+"."+f+": the console needs it; the Go type has no such field")
			}
			continue
		}
		if !optional && omit && !request {
			errs = append(errs, name+"."+f+": the console needs it on every response; the Go type may leave it out (omitempty)")
		}
	}
	for f := range gf {
		if _, ok := ts[f]; !ok {
			errs = append(errs, name+"."+f+": Go sends it; the console's type does not have it")
		}
	}
	sort.Strings(errs)
	return errs
}
