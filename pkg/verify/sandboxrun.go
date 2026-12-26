// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/sandbox/runlog"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/toolchain/project"
)

// Lang is what Kestiro needs to know to run a project's tests in a
// container. DetectLang fills it from the project's own files.
type Lang struct {
	Name       string   `json:"name"`
	Image      string   `json:"image"`
	Registries []string `json:"registries,omitempty"`
	// Setup installs dependencies in the same run as the test. It is used
	// only by a sandbox that cannot install packages in a step of its own.
	Setup string `json:"setup,omitempty"`
	// NeedsNet is true when the project declares dependencies.
	NeedsNet bool `json:"needs_network"`
	// Dir is the package's folder inside the project ("" is the project
	// folder). Proof tests run there.
	Dir string `json:"dir,omitempty"`
	// Plan says how to install packages and run tests.
	Plan project.Plan `json:"-"`

	root string
}

// DetectLang works out the language, package manager and tool versions for
// the package that file belongs to. Monorepos and version files count.
func DetectLang(root, file string) Lang {
	p := project.Detect(root, file)
	l := Lang{Name: p.Name, Image: p.Image, NeedsNet: p.NeedsPackages && p.Fetch != "", Dir: p.Dir, Plan: p, root: root}
	for _, h := range p.Hosts {
		l.Registries = append(l.Registries, h.Name)
	}
	if l.NeedsNet {
		l.Setup = singleRunSetup(p)
	}
	return l
}

// singleRunSetup is the plain install command for a sandbox with one step.
// It writes only to the project folder and the usual places in the image.
func singleRunSetup(p project.Plan) string {
	cmd := ""
	switch p.Manager {
	case "npm":
		cmd = "npm install --ignore-scripts --no-audit --no-fund"
		if p.Locked {
			cmd = "npm ci --ignore-scripts --no-audit --no-fund"
		}
	case "pip":
		cmd = "pip install -q pytest"
		for _, f := range p.Files {
			switch path.Base(f) {
			case "requirements.txt":
				cmd = "pip install -q -r requirements.txt pytest"
			case "pyproject.toml", "setup.py":
				if !strings.Contains(cmd, "-r ") {
					cmd = "pip install -q -e . pytest"
				}
			}
		}
	case "composer":
		cmd = "composer install --no-interaction --no-scripts --no-progress -q"
	case "bundler":
		cmd = "bundle install --quiet"
	}
	if cmd != "" && p.Root != "" {
		cmd = "( cd " + ShellJoin([]string{p.Root}) + " && " + cmd + " )"
	}
	return cmd
}

// InDir makes a command for the package folder start from the project folder.
func (l Lang) InDir(cmd []string) []string {
	if l.Dir == "" || len(cmd) == 0 {
		return cmd
	}
	return []string{"sh", "-c", "cd " + ShellJoin([]string{l.Dir}) + " && exec " + ShellJoin(cmd)}
}

// hints tell the model where and how tests run in this project.
func (l Lang) hints() string {
	var b strings.Builder
	if l.Plan.Manager != "" {
		b.WriteString("Project: " + l.Plan.Describe() + "\n")
	}
	if l.Dir != "" {
		b.WriteString("Package folder: " + l.Dir + ". The command runs from this folder. The path of the test file is still relative to the project folder.\n")
	}
	if len(l.Plan.Test) > 0 {
		b.WriteString("The project's own tests run with: " + ShellJoin(l.Plan.Test) + "\n")
	}
	if l.Plan.Manager == "cmake" {
		b.WriteString("The CMake build folder is " + project.BuildDir + " and is already built.\n")
	}
	return b.String()
}

func read(root, name string) string {
	b, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		return ""
	}
	if len(b) > 256<<10 {
		b = b[:256<<10]
	}
	return string(b)
}

// Sandbox runs commands for verify and fix. It selects the strongest
// available backend once and records every run (backend, limits, output
// digests) in the local database.
type Sandbox struct {
	Runners    []sandbox.Runner
	Preference string
	Image      string
	DB         *store.DB
	Timeout    time.Duration
	Memory     int64
	// Home is Kestiro's folder, for the user's settings and registries
	// (default: the usual one).
	Home string
	// Log reports slow steps, such as installing packages.
	Log func(string)

	chosen sandbox.Runner
	lang   *Lang
	note   string
	cfg    *packageConfig
}

// ForLang returns a copy for one job: the image defaults to the language's
// image when none was chosen. The caller's Sandbox is never changed, so a
// run over several findings picks the right image for each.
func (s *Sandbox) ForLang(l Lang) *Sandbox {
	c := *s
	c.chosen, c.lang, c.note, c.cfg = nil, &l, "", nil
	if set, err := LoadSettings(c.home(), l.root); err == nil && c.Image == "" && l.root != "" {
		c.Image = set.Image
	}
	if c.Image == "" {
		c.Image = l.Image
	}
	return &c
}

// Select picks the backend for purpose (refusing with exit 3 when no
// isolating sandbox exists) and returns it.
func (s *Sandbox) Select(ctx context.Context, purpose sandbox.Purpose) (sandbox.Runner, error) {
	if s.chosen != nil {
		return s.chosen, nil
	}
	runners := s.Runners
	if runners == nil {
		runners = sandbox.DefaultRunners()
	}
	r, err := sandbox.SelectSpec(ctx, runners, sandbox.Spec{Purpose: purpose, Image: s.Image, Cmd: []string{"true"}}, s.Preference)
	if err != nil {
		return nil, err
	}
	auto := s.Preference == "" || s.Preference == sandbox.PreferAuto
	if _, err := sandbox.AsPreparer(ctx, r); err != nil && auto && s.lang != nil && s.lang.NeedsNet {
		// The strongest one cannot install packages apart from the test. Use
		// the strongest that can, and say so.
		var can []sandbox.Runner
		for _, x := range runners {
			if _, err := sandbox.AsPreparer(ctx, x); err == nil {
				can = append(can, x)
			}
		}
		if alt, err := sandbox.SelectSpec(ctx, can, sandbox.Spec{Purpose: purpose, Image: s.Image, Cmd: []string{"true"}}, s.Preference); len(can) > 0 && err == nil {
			s.note = "stronger isolation (" + r.Isolation().String() + ") is available, but it cannot install this project's packages in a step of its own, so " +
				alt.Isolation().String() + " was used"
			r = alt
		}
	}
	s.chosen = r
	return r, nil
}

// Note says why a weaker sandbox than the strongest available one was used.
// It is empty when the strongest was used.
func (s *Sandbox) Note() string { return s.note }

// NeedsNetwork says whether something has to be downloaded before the
// project's tests can run: its packages, system packages, or what the user's
// own install command asks for.
func (s *Sandbox) NeedsNetwork(l Lang) bool {
	set, err := LoadSettings(s.home(), l.root)
	if err == nil && set.PackagesInImage {
		return false
	}
	if l.NeedsNet || len(l.Plan.SystemPackages) > 0 {
		return true
	}
	return err == nil && (set.Install != "" || len(set.SystemPackages) > 0)
}

// RunSpec describes one command.
type RunSpec struct {
	Purpose sandbox.Purpose
	Dir     string
	Cmd     []string
	Lang    Lang
	// Network allows installing the project's packages first. The command
	// itself then runs with the network off. Without it, only packages
	// installed earlier are used.
	Network bool
	// Online lets the command itself reach the package registries. It is for
	// commands that prove nothing, such as writing a new lock file.
	Online bool
	Env    map[string]string
	// OutputLimit raises the captured output per stream (bytes).
	OutputLimit int
}

// Run executes one command in the sandbox and records it.
func (s *Sandbox) Run(ctx context.Context, rs RunSpec) (sandbox.Result, error) {
	r, err := s.Select(ctx, rs.Purpose)
	if err != nil {
		return sandbox.Result{}, err
	}
	spec := sandbox.Spec{
		Purpose: rs.Purpose, Image: s.Image, Cmd: rs.Cmd,
		WorkDir: sandbox.Mount{HostPath: rs.Dir, Mode: sandbox.MountCopy},
		Env:     rs.Env, Timeout: s.Timeout, MemoryBytes: s.Memory, OutputLimit: rs.OutputLimit,
	}
	online := rs.Online || rs.Network && refreshesLock(rs.Cmd)
	pr, apart := sandbox.AsPreparer(ctx, r)
	switch {
	case apart == nil && !online && rs.Lang.Name != "" && rs.Lang.Name != "unknown":
		if err := s.prepare(ctx, pr, rs, &spec); err != nil {
			return sandbox.Result{}, err
		}
	case (rs.Network || online) && len(rs.Lang.Registries) > 0:
		if rs.Lang.Setup != "" && !online {
			spec.Cmd = []string{"sh", "-c", rs.Lang.Setup + " && exec " + ShellJoin(rs.Cmd)}
		}
		spec.Network = sandbox.NetworkEgressAllowlist
		spec.Egress = rs.Lang.Registries
	}
	res, err := r.Run(ctx, spec)
	if err != nil {
		return res, err
	}
	if s.DB != nil {
		_, _ = runlog.Record(ctx, s.DB, rs.Purpose, res)
	}
	return res, nil
}

// Output joins stdout and stderr, masks secrets and keeps at most n bytes
// (the end, where test failures are reported).
func Output(res sandbox.Result, n int) string {
	s := string(res.Stdout)
	if len(res.Stderr) > 0 {
		if s != "" && !strings.HasSuffix(s, "\n") {
			s += "\n"
		}
		s += string(res.Stderr)
	}
	s = redact.String(s)
	if n > 0 && len(s) > n {
		s = "...\n" + s[len(s)-n:]
	}
	return s
}

// ShellJoin quotes argv for sh -c.
func ShellJoin(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		if a != "" && strings.Trim(a, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./=:@,+") == "" {
			q[i] = a
			continue
		}
		q[i] = "'" + strings.ReplaceAll(a, "'", `'"'"'`) + "'"
	}
	return strings.Join(q, " ")
}

// SplitCommand turns a --test-cmd string into argv. A plain command is split
// on spaces; anything using shell syntax runs through sh -c.
func SplitCommand(cmd string) []string {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return nil
	}
	if strings.ContainsAny(cmd, "|&;<>()$`'\"\\*?[]#~%!{}\n") {
		return []string{"sh", "-c", cmd}
	}
	return strings.Fields(cmd)
}
