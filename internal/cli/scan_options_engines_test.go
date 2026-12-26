// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

func TestREQ_WP3_ScanWithoutOnlyUsesModulePlan(t *testing.T) {
	engEnv(t)
	proj := scnProject(t)
	out, errOut, code := scnRun(t, "--offline", "scan", proj, "--no-review")
	if code != 0 && code != core.ExitFindings {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !strings.Contains(errOut, "Module plan") || !strings.Contains(errOut, "Secrets: keys and passwords can sit in any file") {
		t.Fatalf("no module plan printed:\n%s", errOut)
	}
	_ = out
	_, errOut, _ = scnRun(t, "--offline", "scan", proj, "--no-review", "--only", "secrets")
	if strings.Contains(errOut, "Module plan") {
		t.Fatal("the plan must not replace an explicit --only")
	}
}

func TestScanOptions_PassesAndWith(t *testing.T) {
	engEnv(t)
	proj := scnProject(t)
	_, errOut, code := scnRun(t, "--offline", "scan", proj, "--no-review", "--only", "secrets", "--passes", "2")
	if code != 0 && code != core.ExitFindings {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !strings.Contains(errOut, "Every one of the 2 passes found the same findings") {
		t.Fatalf("passes note missing:\n%s", errOut)
	}
	if _, _, code := scnRun(t, "scan", proj, "--passes", "9"); code != core.ExitUsage {
		t.Fatalf("--passes 9: exit %d", code)
	}
	if _, errOut, code := scnRun(t, "scan", proj, "--with", "nmap"); code != core.ExitUsage || !strings.Contains(errOut, "not a scanner") {
		t.Fatalf("--with nmap: %d %s", code, errOut)
	}
	if _, errOut, code := scnRun(t, "scan", proj, "--with", "trivy"); code != core.ExitUsage || !strings.Contains(errOut, "Trivy is not installed") {
		t.Fatalf("--with trivy missing: %d %s", code, errOut)
	}
}

func npmTgz(t *testing.T) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	files := map[string]string{
		"package/package.json": `{"name":"demo-pkg","version":"1.0.0","scripts":{"postinstall":"node steal.js"}}`,
		"package/run.js":       "const cp = require('child_process')\nmodule.exports = (req) => { cp.exec('convert ' + req.query.file); return eval(req.body.code) }\n",
	}
	for name, body := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	p := filepath.Join(t.TempDir(), "demo-pkg-1.0.0.tgz")
	os.WriteFile(p, buf.Bytes(), 0o600)
	return p
}

func TestREQ_WP3_ScanArtifact(t *testing.T) {
	home := engEnv(t)
	report := filepath.Join(t.TempDir(), "r.json")
	_, errOut, code := scnRun(t, "--offline", "scan", "--artifact", npmTgz(t), "--no-review", "--format", "json", "-o", report)
	if code != 0 && code != core.ExitFindings {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	b, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Findings []struct {
			RuleID string `json:"rule_id"`
			Kind   string `json:"kind"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("report: %v\n%s", err, b)
	}
	var rules []string
	for _, f := range doc.Findings {
		rules = append(rules, f.RuleID)
	}
	all := strings.Join(rules, " ")
	if !strings.Contains(all, "artifact/npm-install-script") || len(doc.Findings) < 2 {
		t.Fatalf("artifact findings: %s", all)
	}
	if !strings.Contains(errOut, "Unpacked demo-pkg-1.0.0.tgz") {
		t.Errorf("stderr: %s", errOut)
	}
	ents, _ := os.ReadDir(filepath.Join(home, "artifacts"))
	if len(ents) != 1 || !strings.HasPrefix(ents[0].Name(), "demo-pkg-1.0.0.tgz-") {
		t.Fatalf("artifact folder: %v", ents)
	}
	if _, _, code := scnRun(t, "scan", "--artifact", npmTgz(t), "--diff", "main"); code != core.ExitUsage {
		t.Fatalf("--artifact with --diff: %d", code)
	}
}

func TestREQ_WP3_SbomCbomCommand(t *testing.T) {
	engEnv(t)
	proj := t.TempDir()
	os.WriteFile(filepath.Join(proj, "k.go"), []byte("package k\nimport (\"crypto/md5\"; \"crypto/rsa\"; \"crypto/rand\")\nfunc f() { md5.New(); rsa.GenerateKey(rand.Reader, 2048) }\n"), 0o600)
	out := filepath.Join(t.TempDir(), "cbom.json")
	txt, errOut, code := scnRun(t, "sbom", "cbom", proj, "-o", out)
	if code != 0 {
		t.Fatalf("exit %d %s", code, errOut)
	}
	if !strings.Contains(txt, "MD5") || !strings.Contains(txt, "quantum vulnerable") {
		t.Fatalf("summary: %s", txt)
	}
	b, _ := os.ReadFile(out)
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil || doc["specVersion"] != "1.6" || doc["bomFormat"] != "CycloneDX" {
		t.Fatalf("cbom: %v %s", err, b)
	}
}
