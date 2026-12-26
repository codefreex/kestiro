// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestREQ_CLI003_WholeDocumentsMatchTheirSchema runs the commands that write a
// report or a parts list to standard output. Scripts use these the most, and
// they write the document themselves instead of through App.Print.
func TestREQ_CLI003_WholeDocumentsMatchTheirSchema(t *testing.T) {
	relSetup(t)
	project := t.TempDir()
	for name, text := range map[string]string{
		"app.js":       "const cp = require('child_process');\napp.get('/x', (req, res) => { cp.exec('ls ' + req.query.dir); res.send('ok'); });\n",
		"package.json": `{"name":"shop","dependencies":{"express":"4.18.0"}}`,
	} {
		if err := os.WriteFile(filepath.Join(project, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(project)
	for _, line := range []string{
		"scan --no-review", "scan --no-review -o scan.json", "report", "report -o report.json", "findings export", "findings export -o findings.json",
		"findings export --format sarif", "sbom generate", "sbom generate --format spdx", "sbom generate -o parts.json",
		"sbom cbom", "sbom cbom -o crypto.json", "threat-model --no-model --stdout", "threat-model --no-model",
	} {
		out, errOut, code := relRun(t, append(strings.Fields(line), "--json", "--offline")...)
		if code != 0 {
			t.Errorf("kestiro %s: exit %d: %s", line, code, errOut)
			continue
		}
		command, _, _ := strings.Cut(line, " -")
		if err := matchSchema(command, []byte(out)); err != nil {
			t.Errorf("kestiro %s --json does not match its schema: %v\n%.400s", line, err, out)
		}
	}
}
