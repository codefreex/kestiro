// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package toolchain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
)

// Scanners are the tools `kestiro scan --with` accepts.
var Scanners = []string{"gitleaks", "trivy", "osv-scanner", "checkov", "semgrep", "opengrep"}

// IsScanner reports whether id can run as an extra scan.
func IsScanner(id string) bool {
	for _, s := range Scanners {
		if s == id {
			return true
		}
	}
	return false
}

// RunFunc runs a program in dir and returns its combined output.
type RunFunc func(ctx context.Context, dir, name string, args ...string) ([]byte, error)

// ScannerTimeout bounds one extra scanner.
const ScannerTimeout = 15 * time.Minute

// ScanOptions tune RunScanner.
type ScanOptions struct {
	// Rules is the rules file or folder for semgrep and opengrep.
	Rules string
	// Run replaces the process runner (tests).
	Run RunFunc
}

func systemRun(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = ScrubbedEnv(nil)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	b := out.Bytes()
	if len(b) > 256<<10 {
		b = b[len(b)-(256<<10):]
	}
	return b, err
}

// ScannerArgs returns the command line for a scanner writing SARIF to out
// (a file, or a folder for checkov).
func ScannerArgs(st Status, root, out, rules string) ([]string, error) {
	switch st.ID {
	case "gitleaks":
		return []string{"detect", "--source", root, "--no-git", "--redact", "--no-banner", "--report-format", "sarif", "--report-path", out, "--exit-code", "0"}, nil
	case "trivy":
		return []string{"fs", "--quiet", "--format", "sarif", "--output", out, "--skip-dirs", "node_modules", root}, nil
	case "osv-scanner":
		if CompareVersions(st.Version, "2.0") >= 0 {
			return []string{"scan", "source", "--recursive", "--format", "sarif", "--output-file", out, root}, nil
		}
		return []string{"--recursive", "--format", "sarif", "--output", out, root}, nil
	case "checkov":
		return []string{"-d", root, "-o", "sarif", "--output-file-path", out, "--quiet", "--soft-fail", "--compact"}, nil
	case "semgrep", "opengrep":
		if strings.TrimSpace(rules) == "" {
			return nil, fmt.Errorf("%s needs your own rules: pass --rules <file or folder>", st.Name)
		}
		return []string{"scan", "--config", rules, "--sarif", "--output", out, "--metrics", "off", "--quiet", "--disable-version-check", root}, nil
	}
	return nil, fmt.Errorf("%s cannot run as an extra scan (use %s)", st.ID, strings.Join(Scanners, ", "))
}

// RunScanner runs an installed scanner over root as a separate process
// and returns its SARIF output. The scanner reads the person's own project
// on their own machine, like running it by hand; its environment carries
// no credentials.
func RunScanner(ctx context.Context, st Status, root string, o ScanOptions) ([]byte, error) {
	if !st.Usable() {
		return nil, &MissingError{Status: st}
	}
	run := o.Run
	if run == nil {
		run = systemRun
	}
	work, err := os.MkdirTemp("", "kestiro-"+st.ID+"-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	out := filepath.Join(work, "results.sarif")
	target := out
	if st.ID == "checkov" {
		target = work
		out = filepath.Join(work, "results_sarif.sarif")
	}
	args, err := ScannerArgs(st, root, target, o.Rules)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, ScannerTimeout)
	defer cancel()
	logs, runErr := run(cctx, root, st.Path, args...)
	b, err := os.ReadFile(out)
	if err != nil || len(bytes.TrimSpace(b)) == 0 {
		msg := strings.TrimSpace(redact.String(string(logs)))
		if len(msg) > 500 {
			msg = "…" + msg[len(msg)-500:]
		}
		if runErr == nil {
			runErr = errors.New("it wrote no results")
		}
		return nil, fmt.Errorf("%s did not finish: %v. %s", st.Name, runErr, msg)
	}
	return b, nil
}
