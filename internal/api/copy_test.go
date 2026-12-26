// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// copyRules are the customer-word rules of docs/analysis/prd-gap-analysis.md
// section 7, as scripts/internal/rules applies them (the repository's
// check-copy does not read this package, so this test does).
var copyRules = []struct {
	name string
	re   *regexp.Regexp
}{
	{"tenant", regexp.MustCompile(`(?i)\btenants?\b`)},
	{"workspace", regexp.MustCompile(`(?i)\bworkspaces?\b`)},
	{"dome", regexp.MustCompile(`(?i)\bdomes?\b|\biron dome\b`)},
	{"sentinel", regexp.MustCompile(`(?i)\bsentinels?\b`)},
	{"mission", regexp.MustCompile(`(?i)\bmissions?\b`)},
	{"evaluations", regexp.MustCompile(`\bEvaluations\b`)},
	{"level-code", regexp.MustCompile(`\bL[0-4]\b`)},
	{"autonomy-level", regexp.MustCompile(`(?i)\bautonomy levels?\b`)},
	{"ceiling", regexp.MustCompile(`(?i)\bceilings?\b`)},
	{"false-positive", regexp.MustCompile(`(?i)\bfalse positives?\b`)},
	{"dsse", regexp.MustCompile(`\bDSSE\b|(?i)\bin-toto\b|\bpredicateType\b`)},
	{"cdc", regexp.MustCompile(`\bCDC\b|(?i)\blogical replication slots?\b`)},
	{"crown-jewel", regexp.MustCompile(`(?i)\bcrown jewels?\b`)},
	{"blast-radius", regexp.MustCompile(`(?i)\bblast radius\b`)},
	{"virtual-patch", regexp.MustCompile(`(?i)\bvirtual patch(es|ing)?\b`)},
	{"canary", regexp.MustCompile(`(?i)\bcanar(y|ies)\b`)},
	{"holding", regexp.MustCompile(`\bHolding\b`)},
	{"rewind", regexp.MustCompile(`(?i)\brewind\b|\brecovery center\b`)},
	{"shield", regexp.MustCompile(`\bShield\b`)},
	{"backend", regexp.MustCompile(`(?i)\bbackends?\b`)},
	{"byok", regexp.MustCompile(`\bBYOK\b`)},
	{"entitlement", regexp.MustCompile(`(?i)\bentitlements?\b`)},
	{"metering", regexp.MustCompile(`(?i)\bmetering\b`)},
	{"ep-id", regexp.MustCompile(`\bEP-\d+\b`)},
	{"requirement-id", regexp.MustCompile(`\b(GRD|DET|REC|INT|API|UI|MON|FIX|GAP|SEC|ENT|AUT)-\d{3}\b`)},
	{"internal-ids", regexp.MustCompile(`\bRLS\b|\bKMS\b|\borg_id\b|\btenant_id\b`)},
	{"placeholder", regexp.MustCompile(`\bTODO\b|(?i)\blorem\b|\bmock(s|ed)?\b|\bstubs?\b`)},
	{"bench-names", regexp.MustCompile(`\b(GuardBench|RewindBench|DomeBench)\b`)},
	{"claim-100", regexp.MustCompile(`\b100 ?%`)},
	// Technical wording the UI review found on screen (docs/CONVENTIONS.md section 4).
	{"microvm", regexp.MustCompile(`\bmicroVMs?\b`)},
	{"every-tool-call", regexp.MustCompile(`(?i)\bevery tool call\b`)},
	{"command-placeholder", regexp.MustCompile(`<provider>|<provider:model>`)},
	{"model-provider-key", regexp.MustCompile(`(?i)\bmodel provider keys?\b`)},
	{"level-jargon", regexp.MustCompile(`needs the level`)},
}

var commandRef = regexp.MustCompile(`\b(kestiro|kst) [a-z][a-z0-9-]*( [a-z][a-z0-9-]*)?`)

// TestCopy_NoInternalWordsInMessages reads every string literal in this
// package (titles, details, event titles) and fails on internal words.
// Import paths, struct tags and SQL are not text people read and are
// skipped; "kestiro <command>" references are allowed as command names.
func TestCopy_NoInternalWordsInMessages(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	fset := token.NewFileSet()
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		skip := map[*ast.BasicLit]bool{}
		for _, imp := range file.Imports {
			skip[imp.Path] = true
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Field:
				if x.Tag != nil {
					skip[x.Tag] = true
				}
			case *ast.CallExpr:
				// SQL handed to the database is not shown to anyone.
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
					switch sel.Sel.Name {
					case "ExecContext", "QueryContext", "QueryRowContext", "Register":
						for _, a := range x.Args {
							if bl, ok := a.(*ast.BasicLit); ok {
								skip[bl] = true
							}
						}
					}
				}
			case *ast.BasicLit:
				if x.Kind != token.STRING || skip[x] {
					return true
				}
				s, err := strconv.Unquote(x.Value)
				if err != nil {
					return true
				}
				checked++
				text := commandRef.ReplaceAllString(s, "")
				for _, rule := range copyRules {
					if rule.re.MatchString(text) {
						t.Errorf("%s: %q uses an internal word (%s)", fset.Position(x.Pos()), s, rule.name)
					}
				}
			}
			return true
		})
	}
	if checked < 200 {
		t.Fatalf("only %d strings were checked", checked)
	}
}
