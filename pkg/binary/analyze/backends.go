// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package analyze

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/toolchain"
)

//go:embed scripts/KestiroExport.java
var ghidraScript []byte

//go:embed scripts/kestiro_angr_export.py
var angrScript []byte

// Exec runs an external program and returns its combined output. Tests
// replace it; the default runs the program as a separate process with a
// scrubbed environment.
type Exec func(ctx context.Context, dir, name string, args ...string) ([]byte, error)

// DefaultTimeout bounds one analysis.
const DefaultTimeout = 20 * time.Minute

// SystemExec runs a program for real.
func SystemExec(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = toolchain.ScrubbedEnv(nil)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	b := out.Bytes()
	if len(b) > 1<<20 {
		b = b[len(b)-(1<<20):]
	}
	return b, err
}

// Backends returns the three tool backends using run (SystemExec when nil).
func Backends(run Exec) map[string]Backend {
	if run == nil {
		run = SystemExec
	}
	return map[string]Backend{"ghidra": &Ghidra{Run: run}, "angr": &Angr{Run: run}, "rizin": &Rizin{Run: run}}
}

func toolFailed(name string, out []byte, err error) error {
	tail := strings.TrimSpace(string(out))
	if len(tail) > 600 {
		tail = "…" + tail[len(tail)-600:]
	}
	return fmt.Errorf("%s could not analyse the program: %v. Last output: %s", name, err, redact.String(tail))
}

// Ghidra runs analyzeHeadless with Kestiro's own export script.
type Ghidra struct {
	Run Exec
	// Timeout per program (DefaultTimeout when zero).
	Timeout time.Duration
}

func (g *Ghidra) ID() string { return "ghidra" }

// Command is the analyzeHeadless argument list, exposed for tests.
func (g *Ghidra) Command(projDir, file, scriptDir, out string, timeout time.Duration) []string {
	return []string{projDir, "kestiro", "-import", file, "-scriptPath", scriptDir, "-postScript", "KestiroExport.java", out,
		"-deleteProject", "-analysisTimeoutPerFile", strconv.Itoa(int(timeout.Seconds())), "-max-cpu", "2"}
}

func (g *Ghidra) Export(ctx context.Context, tool toolchain.Status, file string) (*Export, error) {
	work, err := os.MkdirTemp("", "kestiro-ghidra-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	scripts := filepath.Join(work, "scripts")
	proj := filepath.Join(work, "project")
	for _, d := range []string{scripts, proj} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(filepath.Join(scripts, "KestiroExport.java"), ghidraScript, 0o600); err != nil {
		return nil, err
	}
	out := filepath.Join(work, "export.json")
	timeout := g.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout+2*time.Minute)
	defer cancel()
	b, err := g.Run(cctx, work, tool.Path, g.Command(proj, file, scripts, out, timeout)...)
	data, rerr := os.ReadFile(out)
	if rerr != nil {
		if err == nil {
			err = errors.New("it wrote no export")
		}
		return nil, toolFailed("Ghidra", b, err)
	}
	return ParseExport(data)
}

// Angr runs Kestiro's own angr export script with Python in isolated mode.
type Angr struct{ Run Exec }

func (a *Angr) ID() string { return "angr" }

func (a *Angr) Export(ctx context.Context, tool toolchain.Status, file string) (*Export, error) {
	work, err := os.MkdirTemp("", "kestiro-angr-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	script := filepath.Join(work, "kestiro_angr_export.py")
	if err := os.WriteFile(script, angrScript, 0o600); err != nil {
		return nil, err
	}
	out := filepath.Join(work, "export.json")
	cctx, cancel := context.WithTimeout(ctx, DefaultTimeout)
	defer cancel()
	b, err := a.Run(cctx, work, tool.Path, "-I", script, file, out)
	data, rerr := os.ReadFile(out)
	if rerr != nil {
		if err == nil {
			err = errors.New("it wrote no export")
		}
		return nil, toolFailed("angr", b, err)
	}
	return ParseExport(data)
}

// Rizin runs rizin's analysis and reads its function list as JSON.
type Rizin struct{ Run Exec }

func (r *Rizin) ID() string { return "rizin" }

// rizinFunc is one entry of rizin's aflj output.
type rizinFunc struct {
	Name     string `json:"name"`
	Offset   uint64 `json:"offset"`
	CallRefs []struct {
		Addr uint64 `json:"addr"`
		Type string `json:"type"`
	} `json:"callrefs"`
}

func (r *Rizin) Export(ctx context.Context, tool toolchain.Status, file string) (*Export, error) {
	cctx, cancel := context.WithTimeout(ctx, DefaultTimeout)
	defer cancel()
	b, err := r.Run(cctx, filepath.Dir(file), tool.Path, "-q", "-e", "scr.color=0", "-c", "aaa;aflj", file)
	ex, perr := ParseRizin(b)
	if perr != nil {
		if err == nil {
			err = perr
		}
		return nil, toolFailed("rizin", b, err)
	}
	ex.ToolVersion = tool.Version
	return ex, nil
}

// ParseRizin reads rizin's aflj output (the last JSON array in out).
func ParseRizin(out []byte) (*Export, error) {
	i := bytes.LastIndex(out, []byte("\n["))
	start := i + 1
	if i < 0 {
		start = bytes.IndexByte(out, '[')
	}
	if start < 0 {
		return nil, errors.New("rizin printed no function list")
	}
	var fs []rizinFunc
	if err := json.Unmarshal(bytes.TrimSpace(out[start:]), &fs); err != nil {
		return nil, fmt.Errorf("read rizin's function list: %w", err)
	}
	byAddr := map[uint64]string{}
	for _, f := range fs {
		byAddr[f.Offset] = f.Name
	}
	ex := &Export{Tool: "rizin"}
	for _, f := range fs {
		fn := Function{Name: f.Name, Entry: fmt.Sprintf("0x%x", f.Offset), Calls: []string{},
			External: strings.HasPrefix(f.Name, "sym.imp.") || strings.HasPrefix(f.Name, "imp.")}
		for _, c := range f.CallRefs {
			if c.Type != "" && !strings.EqualFold(c.Type, "CALL") {
				continue
			}
			if n, ok := byAddr[c.Addr]; ok {
				fn.Calls = append(fn.Calls, n)
			}
		}
		ex.Functions = append(ex.Functions, fn)
	}
	if len(ex.Functions) == 0 {
		return nil, errors.New("the analysis tool found no functions in this program")
	}
	return ex, nil
}
