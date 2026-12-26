// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package toolchain knows the external programs Kestiro can use for deeper
// analysis (binary analysis, fuzzing, emulation and extra scanners), finds
// them at run time and runs them as separate processes.
//
// Every tool here is optional. None is bundled, vendored or linked: the
// person installs it, and Kestiro detects it on PATH, in a folder named by
// an environment variable, or at a path saved with `kestiro tools setup`.
// GPL and LGPL tools (rizin, QEMU, Semgrep CE, OpenGrep) are only ever run as
// programs the person installed themselves (ADR 0003 R2).
package toolchain

import "regexp"

// Purpose groups tools by what Kestiro uses them for.
type Purpose string

const (
	PurposeBinary    Purpose = "binary_analysis"
	PurposeFuzzing   Purpose = "fuzzing"
	PurposeEmulation Purpose = "emulation"
	PurposeScanning  Purpose = "scanning"
)

// RunsAs is how every external tool runs. It is never linked.
const RunsAs = "separate_process"

// Tool describes one external program.
type Tool struct {
	ID      string
	Name    string
	Purpose Purpose
	// Licence is an SPDX identifier.
	Licence string
	// Copyleft is true for GPL and LGPL tools: they are only ever run as
	// programs the person installed, never shipped with Kestiro.
	Copyleft bool
	// Uses says in plain words what Kestiro does with the tool.
	Uses string
	// Commands are executable names looked up on PATH, first found wins.
	Commands []string
	// HomeEnv names an environment variable that points at an install
	// folder; HomeRel are paths of the executable under that folder.
	HomeEnv string
	HomeRel []string
	// VersionArgs are passed to the executable to print its version, and
	// VersionRe's first group is the version. Empty VersionArgs means the
	// version is read from VersionFile (relative to the install folder).
	VersionArgs []string
	VersionRe   *regexp.Regexp
	VersionFile string
	// PythonModule, when set, means the tool is a Python package: it is
	// found when a Python interpreter can import the module.
	PythonModule string
	// MinVersion is the oldest version Kestiro is tested with ("" = any).
	MinVersion string
	// Install holds install steps per GOOS ("linux", "darwin", "windows")
	// plus "any" as the fallback.
	Install map[string]string
}

var (
	reDotted = regexp.MustCompile(`(\d+\.\d+(?:\.\d+)?[a-z]?)`)
)

// Registry returns every tool Kestiro knows, in display order.
func Registry() []Tool {
	return []Tool{
		{
			ID: "ghidra", Name: "Ghidra (headless)", Purpose: PurposeBinary, Licence: "Apache-2.0",
			Uses:     "Decompiles programs and exports their functions and call graph for kestiro binary analyze.",
			Commands: []string{"analyzeHeadless"}, HomeEnv: "GHIDRA_INSTALL_DIR",
			HomeRel:     []string{"support/analyzeHeadless", "support/analyzeHeadless.bat"},
			VersionFile: "Ghidra/application.properties", VersionRe: regexp.MustCompile(`(?m)^application\.version=(\S+)`),
			MinVersion: "10.3",
			Install: map[string]string{
				"any": "Download a release from https://ghidra-sre.org, unpack it, install a Java 21 runtime, then set GHIDRA_INSTALL_DIR to the unpacked folder (or run kestiro tools setup ghidra --path <folder>).",
			},
		},
		{
			ID: "angr", Name: "angr", Purpose: PurposeBinary, Licence: "BSD-2-Clause",
			Uses:         "Second choice for kestiro binary analyze: builds the call graph when Ghidra is not installed.",
			Commands:     []string{"python3", "python"},
			PythonModule: "angr", MinVersion: "9.2",
			Install: map[string]string{"any": "pip install angr (in a virtual environment is best), then make sure that python is on PATH."},
		},
		{
			ID: "rizin", Name: "rizin", Purpose: PurposeBinary, Licence: "LGPL-3.0-only", Copyleft: true,
			Uses:        "Third choice for kestiro binary analyze. Run only as a program you installed.",
			Commands:    []string{"rizin"},
			VersionArgs: []string{"-v"}, VersionRe: regexp.MustCompile(`rizin (\d+\.\d+\.\d+)`),
			MinVersion: "0.6",
			Install: map[string]string{
				"linux":   "Install rizin from your package manager (for example apt install rizin) or from https://rizin.re.",
				"darwin":  "brew install rizin",
				"windows": "Download the Windows installer from https://rizin.re and add its bin folder to PATH.",
			},
		},
		{
			ID: "aflplusplus", Name: "AFL++", Purpose: PurposeFuzzing, Licence: "Apache-2.0",
			Uses:     "Fuzzes native programs. Runs inside the sandbox image aflplusplus/aflplusplus, or uses a local install when found.",
			Commands: []string{"afl-fuzz"}, VersionArgs: []string{"-h"},
			VersionRe:  regexp.MustCompile(`afl-fuzz\+\+(\d+\.\d+\w*)`),
			MinVersion: "4.0",
			Install: map[string]string{
				"linux":   "Install AFL++ from your package manager (apt install afl++) or build it from https://github.com/AFLplusplus/AFLplusplus.",
				"darwin":  "brew install afl++",
				"windows": "AFL++ runs on Linux. Use Docker (image aflplusplus/aflplusplus), which kestiro fuzz run uses on its own.",
			},
		},
		{
			ID: "libfuzzer", Name: "libFuzzer (clang)", Purpose: PurposeFuzzing, Licence: "Apache-2.0 WITH LLVM-exception",
			Uses:        "Fuzzes C and C++ harnesses (clang -fsanitize=fuzzer,address).",
			Commands:    []string{"clang"},
			VersionArgs: []string{"--version"}, VersionRe: regexp.MustCompile(`clang version (\d+\.\d+\.\d+)`),
			MinVersion: "14.0",
			Install: map[string]string{
				"linux":   "Install clang from your package manager (apt install clang). libFuzzer comes with it.",
				"darwin":  "Apple's clang has no libFuzzer; brew install llvm and put its bin folder first on PATH.",
				"windows": "Install LLVM from https://llvm.org, or let kestiro fuzz run use the Docker image aflplusplus/aflplusplus, which includes clang.",
			},
		},
		{
			ID: "go", Name: "Go native fuzzing", Purpose: PurposeFuzzing, Licence: "BSD-3-Clause",
			Uses:        "Fuzzes Go code with go test -fuzz.",
			Commands:    []string{"go"},
			VersionArgs: []string{"version"}, VersionRe: regexp.MustCompile(`go(\d+\.\d+(?:\.\d+)?)`),
			MinVersion: "1.18",
			Install:    map[string]string{"any": "Install Go from https://go.dev/dl."},
		},
		{
			ID: "syzkaller", Name: "syzkaller", Purpose: PurposeFuzzing, Licence: "Apache-2.0",
			Uses:     "Kernel fuzzing in a lab only (kestiro fuzz kernel). Needs QEMU.",
			Commands: []string{"syz-manager"},
			Install:  map[string]string{"any": "Build syzkaller from https://github.com/google/syzkaller (make), then add its bin folder to PATH. It runs on Linux only."},
		},
		{
			ID: "qemu", Name: "QEMU", Purpose: PurposeEmulation, Licence: "GPL-2.0-only", Copyleft: true,
			Uses:        "Runs the virtual machines syzkaller fuzzes. Run only as a program you installed.",
			Commands:    []string{"qemu-system-x86_64"},
			VersionArgs: []string{"--version"}, VersionRe: regexp.MustCompile(`version (\d+\.\d+\.\d+)`),
			Install: map[string]string{
				"linux":   "Install QEMU from your package manager (apt install qemu-system-x86).",
				"darwin":  "brew install qemu",
				"windows": "Kernel fuzzing runs on Linux; install QEMU there.",
			},
		},
		{
			ID: "gitleaks", Name: "Gitleaks", Purpose: PurposeScanning, Licence: "MIT",
			Uses:        "Extra secret scan with kestiro scan --with gitleaks. Its results arrive unconfirmed.",
			Commands:    []string{"gitleaks"},
			VersionArgs: []string{"version"}, VersionRe: reDotted,
			Install: map[string]string{"any": "Install from https://github.com/gitleaks/gitleaks/releases or with your package manager (brew install gitleaks)."},
		},
		{
			ID: "trivy", Name: "Trivy", Purpose: PurposeScanning, Licence: "Apache-2.0",
			Uses:        "Extra dependency and configuration scan with kestiro scan --with trivy.",
			Commands:    []string{"trivy"},
			VersionArgs: []string{"--version"}, VersionRe: reDotted,
			Install: map[string]string{"any": "Install from https://trivy.dev (brew install trivy, or the release archives)."},
		},
		{
			ID: "osv-scanner", Name: "OSV-Scanner", Purpose: PurposeScanning, Licence: "Apache-2.0",
			Uses:        "Extra dependency advisory scan with kestiro scan --with osv-scanner.",
			Commands:    []string{"osv-scanner"},
			VersionArgs: []string{"--version"}, VersionRe: reDotted,
			Install: map[string]string{"any": "Install from https://github.com/google/osv-scanner/releases or with go install github.com/google/osv-scanner/cmd/osv-scanner@latest."},
		},
		{
			ID: "checkov", Name: "Checkov", Purpose: PurposeScanning, Licence: "Apache-2.0",
			Uses:        "Extra infrastructure configuration scan with kestiro scan --with checkov.",
			Commands:    []string{"checkov"},
			VersionArgs: []string{"--version"}, VersionRe: reDotted,
			Install: map[string]string{"any": "pip install checkov"},
		},
		{
			ID: "semgrep", Name: "Semgrep CE", Purpose: PurposeScanning, Licence: "LGPL-2.1-only", Copyleft: true,
			Uses:        "Runs your own Semgrep rules with kestiro scan --with semgrep --rules <file>. Run only as a program you installed.",
			Commands:    []string{"semgrep"},
			VersionArgs: []string{"--version"}, VersionRe: reDotted,
			Install: map[string]string{"any": "pip install semgrep (or brew install semgrep)."},
		},
		{
			ID: "opengrep", Name: "OpenGrep", Purpose: PurposeScanning, Licence: "LGPL-2.1-only", Copyleft: true,
			Uses:        "Runs your own rules with kestiro scan --with opengrep --rules <file>. Run only as a program you installed.",
			Commands:    []string{"opengrep"},
			VersionArgs: []string{"--version"}, VersionRe: reDotted,
			Install: map[string]string{"any": "Install from https://github.com/opengrep/opengrep/releases."},
		},
		{
			ID: "nuclei", Name: "Nuclei", Purpose: PurposeScanning, Licence: "MIT",
			Uses:        "Its JSON results can be brought in with kestiro findings import.",
			Commands:    []string{"nuclei"},
			VersionArgs: []string{"-version"}, VersionRe: reDotted,
			Install: map[string]string{"any": "Install from https://github.com/projectdiscovery/nuclei/releases."},
		},
	}
}

// Lookup returns the tool with this id.
func Lookup(id string) (Tool, bool) {
	for _, t := range Registry() {
		if t.ID == id {
			return t, true
		}
	}
	return Tool{}, false
}

// IDs lists every tool id.
func IDs() []string {
	var out []string
	for _, t := range Registry() {
		out = append(out, t.ID)
	}
	return out
}
