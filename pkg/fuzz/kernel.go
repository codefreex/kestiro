// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/binary/crash"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/toolchain"
)

// KernelConfig is the part of a syzkaller manager configuration Kestiro
// checks before it starts anything.
type KernelConfig struct {
	Target  string `json:"target"`
	HTTP    string `json:"http"`
	Workdir string `json:"workdir"`
	Type    string `json:"type"`
	Kernel  string `json:"kernel_obj"`
	Image   string `json:"image"`
}

// KernelSpec is one kernel fuzzing session.
type KernelSpec struct {
	// Config is the syzkaller manager configuration file.
	Config string
	// Environment must be "lab". Kernel fuzzing crashes the machines it
	// runs on, so it is never allowed for staging or production.
	Environment string
	Duration    time.Duration
	Env         toolchain.Env
	// Start runs syz-manager until ctx ends (tests replace it).
	Start func(ctx context.Context, exe string, args ...string) error
}

// KernelCrash is one crash syzkaller saved, or one imported report.
type KernelCrash struct {
	Title  string        `json:"title"`
	Report *crash.Report `json:"report"`
	Source string        `json:"source"`
}

// CheckKernel validates a kernel fuzzing session without starting it.
func CheckKernel(ctx context.Context, s KernelSpec) (*KernelConfig, []toolchain.Status, error) {
	if autonomy.NormalizeEnv(s.Environment) != assets.EnvLab {
		return nil, nil, core.Refused("kernel fuzzing crashes the machines it runs on, so it runs only in a lab; pass --environment lab for lab virtual machines")
	}
	goos := s.Env.GOOS
	if goos == "" {
		goos = "linux"
	}
	if goos != "linux" {
		return nil, nil, core.Refused("syzkaller runs on Linux only")
	}
	b, err := os.ReadFile(s.Config)
	if err != nil {
		return nil, nil, core.Usage("read the syzkaller configuration: %v", err)
	}
	var cfg KernelConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, nil, core.Usage("the syzkaller configuration is not valid JSON: %v", err)
	}
	if cfg.Type != "qemu" {
		return nil, nil, core.Refused("Kestiro runs syzkaller only on QEMU virtual machines it starts itself; this configuration uses %q, which reaches other machines", cfg.Type)
	}
	if cfg.HTTP != "" {
		host, _, err := net.SplitHostPort(cfg.HTTP)
		ip := net.ParseIP(host)
		if err != nil || !(host == "localhost" || (ip != nil && ip.IsLoopback())) {
			return nil, nil, core.Refused("the syzkaller dashboard must listen on 127.0.0.1, not %q", cfg.HTTP)
		}
	}
	if cfg.Workdir == "" {
		return nil, nil, core.Usage("the syzkaller configuration has no workdir")
	}
	if !filepath.IsAbs(cfg.Workdir) {
		cfg.Workdir = filepath.Join(filepath.Dir(s.Config), cfg.Workdir)
	}
	var tools []toolchain.Status
	for _, id := range []string{"syzkaller", "qemu"} {
		st, err := toolchain.Require(ctx, s.Env, id)
		if err != nil {
			return nil, nil, err
		}
		tools = append(tools, st)
	}
	return &cfg, tools, nil
}

// RunKernel starts syz-manager for the session's duration, stops it, and
// reads the crashes it saved. They are leads: syzkaller's own reproducer
// (syz-repro) has to confirm them before Kestiro would.
func RunKernel(ctx context.Context, s KernelSpec) ([]KernelCrash, error) {
	cfg, tools, err := CheckKernel(ctx, s)
	if err != nil {
		return nil, err
	}
	if s.Duration <= 0 {
		s.Duration = time.Hour
	}
	if s.Duration > MaxDuration {
		return nil, core.Usage("a kernel fuzzing session lasts at most 24 hours")
	}
	start := s.Start
	if start == nil {
		start = func(ctx context.Context, exe string, args ...string) error {
			cmd := exec.CommandContext(ctx, exe, args...)
			cmd.Env = toolchain.ScrubbedEnv(nil)
			cmd.Stdout, cmd.Stderr = nil, nil
			return cmd.Run()
		}
	}
	cctx, cancel := context.WithTimeout(ctx, s.Duration)
	defer cancel()
	err = start(cctx, tools[0].Path, "-config", s.Config)
	if err != nil && cctx.Err() == nil {
		return nil, fmt.Errorf("syz-manager stopped early: %w", err)
	}
	return ReadKernelCrashes(filepath.Join(cfg.Workdir, "crashes"))
}

// ReadKernelCrashes reads syzkaller's crashes folder: one folder per crash
// with a description and report files.
func ReadKernelCrashes(dir string) ([]KernelCrash, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return []KernelCrash{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []KernelCrash{}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		d := filepath.Join(dir, e.Name())
		title := strings.TrimSpace(readSmall(filepath.Join(d, "description")))
		text := ""
		for _, n := range []string{"report0", "repro.report", "log0"} {
			if text = readSmall(filepath.Join(d, n)); text != "" {
				break
			}
		}
		if text == "" {
			text = title
		}
		if c, ok := kernelCrash(text, title, d); ok {
			out = append(out, c)
		}
	}
	return out, nil
}

// ParseKernelReports reads KASAN or syzbot report files (or folders of
// them) given by the person.
func ParseKernelReports(paths []string) ([]KernelCrash, error) {
	out := []KernelCrash{}
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, core.Usage("%s does not exist", p)
		}
		if fi.IsDir() {
			cs, err := ReadKernelCrashes(p)
			if err != nil {
				return nil, err
			}
			if len(cs) > 0 {
				out = append(out, cs...)
				continue
			}
			ents, _ := os.ReadDir(p)
			for _, e := range ents {
				if !e.IsDir() {
					if c, ok := kernelCrash(readSmall(filepath.Join(p, e.Name())), "", filepath.Join(p, e.Name())); ok {
						out = append(out, c)
					}
				}
			}
			continue
		}
		if c, ok := kernelCrash(readSmall(p), "", p); ok {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Report.Severity.Rank() > out[j].Report.Severity.Rank() })
	return out, nil
}

func kernelCrash(text, title, source string) (KernelCrash, bool) {
	rep, ok := crash.Parse(text)
	if !ok || rep.Detector != "kernel" {
		return KernelCrash{}, false
	}
	if title == "" {
		title = rep.Title
	}
	return KernelCrash{Title: redact.String(title), Report: rep, Source: source}, true
}

func readSmall(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	b := make([]byte, 256<<10)
	n, _ := f.Read(b)
	return string(b[:n])
}

// KernelInputs turns kernel crashes into lead findings. Source paths in
// the report are kept when they exist under root (a kernel tree).
func KernelInputs(root string, cs []KernelCrash) []findings.Input {
	var out []findings.Input
	for _, c := range cs {
		rep := c.Report
		file, line := "", 0
		if f := rep.TopFrame(); f != nil && f.File != "" {
			if rel, ok := projectPath(root, f.File); ok {
				file, line = rel, f.Line
			} else {
				file, line = filepath.ToSlash(f.File), f.Line
			}
		}
		if file == "" {
			file = "kernel"
		}
		var flow []string
		for i, f := range rep.OwnFrames() {
			if i == 6 {
				break
			}
			flow = append(flow, f.Function)
		}
		desc := "Kernel crash: " + rep.Summary + "\n\nIt is unconfirmed until it is reproduced; run syzkaller's syz-repro on it in the lab."
		if len(flow) > 0 {
			desc += "\n\nCall stack: " + strings.Join(flow, " ← ")
		}
		out = append(out, findings.Input{
			Finding: core.Finding{Kind: "code", RuleID: "kernel-crash/" + rep.Kind, CWE: rep.CWE, Title: "Kernel: " + c.Title,
				Description: desc, Severity: rep.Severity, Label: core.LabelLead, Status: core.StatusOpen, Confidence: 0.4,
				Location: core.Location{File: file, StartLine: line, Snippet: rep.Signature}},
			DataFlow: flow,
			Source:   "kestiro fuzz kernel",
		})
	}
	return out
}
