// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// TestREQ_UI012_ReportFormatFollowsTheFileName: "-o report.html" writes HTML,
// and --format still decides when it is given.
func TestREQ_UI012_ReportFormatFollowsTheFileName(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	project, dir := t.TempDir(), t.TempDir()
	looksLike := map[string]func(string) bool{
		"html":  func(s string) bool { return strings.HasPrefix(strings.ToLower(s), "<!doctype html") },
		"md":    func(s string) bool { return strings.HasPrefix(s, "# ") },
		"json":  func(s string) bool { return json.Valid([]byte(s)) && !strings.Contains(s, "sarif") },
		"sarif": func(s string) bool { return json.Valid([]byte(s)) && strings.Contains(s, "sarif") },
		"csv": func(s string) bool {
			return strings.Contains(strings.SplitN(s, "\n", 2)[0], ",") && !strings.HasPrefix(s, "{")
		},
		"pdf":  func(s string) bool { return strings.HasPrefix(s, "%PDF-") },
		"docx": func(s string) bool { return strings.HasPrefix(s, "PK") },
	}
	for _, c := range []struct {
		file string
		args []string
		want string
	}{
		{"report.html", nil, "html"}, {"Report.HTM", nil, "html"}, {"report.md", nil, "md"}, {"report.json", nil, "json"},
		{"report.sarif", nil, "sarif"}, {"report.sarif.json", nil, "sarif"}, {"report.csv", nil, "csv"},
		{"report.pdf", nil, "pdf"}, {"report.docx", nil, "docx"}, {"report.txt", nil, "md"},
		{"report", nil, "md"}, {"page.html", []string{"--format", "md"}, "md"}, {"a.html", []string{"--json"}, "html"}, {"b.txt", []string{"--json"}, "json"},
	} {
		p := filepath.Join(dir, c.file)
		_, errs, code := runCLI(t, append([]string{"--project", project, "report", "-o", p}, c.args...)...)
		if code != 0 {
			t.Errorf("%s: %d %s", c.file, code, errs)
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil || !looksLike[c.want](string(b)) {
			t.Errorf("%s %v is not %s: %.80q %v", c.file, c.args, c.want, b, err)
		}
	}
	out, _, code := runCLI(t, "--project", project, "report")
	if code != 0 || !looksLike["md"](out) {
		t.Errorf("without a file: %d %.80q", code, out)
	}
	if _, _, code := runCLI(t, "--project", project, "report", "--format", "xyz", "-o", filepath.Join(dir, "x.html")); code != core.ExitUsage {
		t.Errorf("an unknown format: %d", code)
	}
}
