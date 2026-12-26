// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

func TestREQ_DET005_OldGoVersionIsOneFinding(t *testing.T) {
	mod := "module example.org/shop\n\ngo 1.21.0\n"
	hs := scanFiles(t, map[string]string{"go.mod": mod, "main.go": "package main\n\nimport (\n\t\"html/template\"\n\t\"net/http\"\n)\n\nfunc main() {\n\thttp.ListenAndServe(\":80\", nil)\n\t_ = template.HTML(\"\")\n}\n"}, KindDeps)
	if len(hs) != 2 {
		t.Fatalf("%d findings: %+v", len(hs), hs)
	}
	var called, group Hit
	for _, h := range hs {
		if h.RuleID == ruleOldGo.ID {
			group = h
		} else {
			called = h
		}
	}
	if called.RuleID != "CVE-2026-0006" || !strings.Contains(called.Description, "net/http.ListenAndServe is called at main.go:9") {
		t.Errorf("called: %s: %s", called.RuleID, called.Description)
	}
	for _, want := range []string{"2 known vulnerabilities", "CVE-2026-0007", "CVE-2026-0008", "(html/template)"} {
		if !strings.Contains(group.Description, want) {
			t.Errorf("no %q in %s", want, group.Description)
		}
	}
	if !strings.Contains(group.Remediation, "Go 1.21.11 or later") || group.Severity != core.SevHigh || group.Title != "Go 1.21.0 has 2 known vulnerabilities in its standard library" {
		t.Errorf("%s | %s | %s", group.Title, group.Severity, group.Remediation)
	}
}

func TestREQ_DET005_GuavaFixKeepsItsLine(t *testing.T) {
	a := deps.Advisory{Fixed: []string{"33.7.2-android"}}
	if v := a.FixFor("33.7.1-jre"); v != "33.7.2-jre" {
		t.Error(v)
	}
	if v := a.FixFor("33.7.1-android"); v != "33.7.2-android" {
		t.Error(v)
	}
}
