// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/keys"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
)

// PackagesError says why a project's packages are missing, and what to do.
type PackagesError struct {
	Project string // for example "Python 3.12 with Poetry"
	Err     error
	Hint    string
	// Output is the end of what the package manager printed.
	Output string
}

func (e *PackagesError) Error() string {
	s := e.Err.Error()
	if e.Hint != "" {
		s += ". " + e.Hint
	}
	return s
}

func (e *PackagesError) Unwrap() error { return e.Err }

// packageConfig is the user's settings, read once per job.
type packageConfig struct {
	set   Settings
	hosts []sandbox.DownloadHost
	env   map[string]string
}

func (s *Sandbox) home() string {
	if s.Home != "" {
		return s.Home
	}
	h, err := store.Home()
	if err != nil {
		return ""
	}
	return h
}

func (s *Sandbox) logf(format string, a ...any) {
	if s.Log != nil {
		s.Log(fmt.Sprintf(format, a...))
	}
}

func (s *Sandbox) packageConfig(ctx context.Context, root string) (*packageConfig, error) {
	if s.cfg != nil {
		return s.cfg, nil
	}
	c := &packageConfig{env: map[string]string{}}
	home := s.home()
	if home == "" || root == "" {
		s.cfg = c
		return c, nil
	}
	var err error
	if c.set, err = LoadSettings(home, root); err != nil {
		return nil, err
	}
	regs, err := Registries(home)
	if err != nil {
		return nil, err
	}
	var ks *keys.Store
	for _, r := range regs {
		if !r.applies(root) {
			continue
		}
		if r.Stored && ks == nil {
			ks = openKeys(ctx, home)
		}
		h, env, err := r.download(ks)
		if err != nil {
			return nil, err
		}
		c.hosts = append(c.hosts, h)
		for k, v := range env {
			c.env[k] = v
		}
	}
	s.cfg = c
	return c, nil
}

// branchOf is the branch a project is on, or the commit when it is on none.
// Kept packages are not shared between branches: installing and building can
// run the project's own code (a build script, a test's init), so a branch
// someone else wrote could otherwise leave changed packages behind that a
// later proof on the main branch would use.
func branchOf(ctx context.Context, root string) string {
	if b, err := Git(ctx, root, "symbolic-ref", "-q", "HEAD"); err == nil && b != "" {
		return b
	}
	c, _ := Git(ctx, root, "rev-parse", "HEAD") // no Git: the folder and the lock file decide
	return c
}

// prepareSpec is the package step for a project copy in dir.
func (s *Sandbox) prepareSpec(ctx context.Context, rs RunSpec) (sandbox.PrepareSpec, error) {
	l := rs.Lang
	p := l.Plan
	cfg, err := s.packageConfig(ctx, l.root)
	if err != nil {
		return sandbox.PrepareSpec{}, err
	}
	abs, err := filepath.Abs(l.root)
	if err != nil {
		abs = l.root
	}
	ps := sandbox.PrepareSpec{
		Purpose: rs.Purpose, Image: s.Image, WorkDir: rs.Dir, Key: p.Key(rs.Dir) + "|" + abs + "|" + branchOf(ctx, l.root), Fetch: p.Fetch, Build: p.Build, Dir: p.Root,
		Env: p.Env, FetchEnv: cfg.env, Path: p.Path, SystemPackages: append(append([]string(nil), p.SystemPackages...), cfg.set.SystemPackages...),
		StoredOnly: !rs.Network, Log: s.Log, Pids: 1024, CPUs: 2,
	}
	for _, h := range p.Hosts {
		ps.Hosts = append(ps.Hosts, sandbox.DownloadHost{Host: h.Name, Paths: h.Paths, Git: h.Git})
	}
	// The user's own entry wins: it can carry a credential.
	for _, h := range cfg.hosts {
		out := []sandbox.DownloadHost{h}
		for _, x := range ps.Hosts {
			if x.Host != h.Host {
				out = append(out, x)
			}
		}
		ps.Hosts = out
	}
	if cfg.set.Install != "" {
		ps.Fetch = cfg.set.Install
	}
	if cfg.set.Build != "" {
		ps.Build = cfg.set.Build
	}
	if cfg.set.PackagesInImage {
		ps.Fetch, ps.SystemPackages = "", nil
	}
	if ps.Fetch == "" {
		ps.Hosts = nil
	}
	ps.MemoryBytes = s.memory(l, cfg.set)
	if cfg.set.InstallMinute > 0 {
		ps.Timeout = time.Duration(cfg.set.InstallMinute) * time.Minute
	}
	return ps, nil
}

func (s *Sandbox) memory(l Lang, set Settings) int64 {
	switch {
	case set.MemoryMB > 0:
		return int64(set.MemoryMB) << 20
	case s.Memory > 0:
		return s.Memory
	}
	return int64(l.Plan.MemoryMB) << 20
}

// prepare installs the project's packages (or finds them installed) and
// points spec at the result.
func (s *Sandbox) prepare(ctx context.Context, pr sandbox.Preparer, rs RunSpec, spec *sandbox.Spec) error {
	ps, err := s.prepareSpec(ctx, rs)
	if err != nil {
		return err
	}
	prep, err := pr.Prepare(ctx, ps)
	if err != nil {
		return packagesError(rs.Lang, err)
	}
	if !prep.Info.Reused && prep.Info.Bytes > 0 {
		s.logf("Packages installed in %.0f seconds and kept for next time", prep.Info.Seconds)
	}
	spec.Prepared, spec.MemoryBytes, spec.Pids, spec.CPUs = prep, ps.MemoryBytes, ps.Pids, ps.CPUs
	env := map[string]string{}
	for k, v := range rs.Lang.Plan.OfflineEnv {
		env[k] = v
	}
	for k, v := range rs.Env {
		env[k] = v
	}
	spec.Env = env
	if cfg, err := s.packageConfig(ctx, rs.Lang.root); err == nil && cfg.set.Build != "" && len(spec.Cmd) > 0 {
		// The user's own build command may build the project itself. What it
		// built during the install can be older than the code to test.
		spec.Cmd = []string{"sh", "-c", "(cd " + ShellJoin([]string{"./" + rs.Lang.Plan.Root}) + " && " + cfg.set.Build + "\n) && exec " + ShellJoin(spec.Cmd)}
	}
	return nil
}

// Install makes sure the project's packages are installed, without running
// anything else. It does nothing when the sandbox has no step for that.
func (s *Sandbox) Install(ctx context.Context, rs RunSpec) error {
	r, err := s.Select(ctx, rs.Purpose)
	if err != nil {
		return err
	}
	pr, err := sandbox.AsPreparer(ctx, r)
	if err != nil || rs.Lang.Name == "" || rs.Lang.Name == "unknown" {
		return ctx.Err()
	}
	var spec sandbox.Spec
	return s.prepare(ctx, pr, rs, &spec)
}

var missingHeader = regexp.MustCompile(`fatal error: \S+\.h: No such file|pg_config|mysql_config|cannot find -l\S+|Package .{1,60} was not found in the pkg-config|(?:gcc|g\+\+|cc|make|cmake|pkg-config): (?:command )?not found`)

func packagesError(l Lang, err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	pe := &PackagesError{Project: l.Plan.Describe(), Err: err}
	var e *sandbox.PrepareError
	switch {
	case errors.Is(err, sandbox.ErrNotStored):
		pe.Hint = "Network access is off, so they cannot be downloaded. Run once without --offline, or use an image that has them: kestiro verify settings --image NAME --packages-in-image"
	case errors.As(err, &e):
		pe.Output = e.Output
		switch {
		case len(e.BlockedHosts()) > 0:
			pe.Hint = blockedHint(e.BlockedHosts())
		case e.TimedOut:
			pe.Hint = "Give it more time with: kestiro verify settings --install-minutes 60"
		case e.Limit == "memory":
			pe.Hint = "Give it more memory with: kestiro verify settings --memory 4096"
		case e.Stage == sandbox.StageSystemPackages:
			pe.Hint = "Check the names with: kestiro verify settings"
		case missingHeader.MatchString(e.Output):
			pe.Hint = "It needs a system package. Add it with, for example: kestiro verify settings --system-package libpq-dev"
		default:
			pe.Hint = "See the package manager's own message with: kestiro verify check"
		}
	default:
		return err
	}
	return &core.ExitError{Code: core.ExitPartial, Err: pe}
}

// blockedHint says what to do about hosts a project asked for. The names come
// from inside the container, so only a plain host name becomes part of a
// command that people copy.
func blockedHint(hosts []string) string {
	for _, h := range hosts {
		if sandbox.NeverARegistry(h) {
			return h + " is never a package registry, and Kestiro does not let a project reach it. Find out what in the project asks for it before you go on"
		}
	}
	for _, h := range hosts {
		if hostName.MatchString(h) && !strings.Contains(h, "..") {
			return "If you know it and your project really uses it, allow it with: kestiro verify registry add " + h
		}
	}
	return "Check the registry addresses in the project"
}

// refreshesLock recognises the lock file refresh of kestiro fix: it prints
// the files it wrote between separators, so it cannot run offline.
func refreshesLock(cmd []string) bool {
	return len(cmd) == 3 && cmd[0] == "sh" && strings.Contains(cmd[2], "-----KESTIRO-FILE-")
}

// CheckResult is what `kestiro verify check` found.
type CheckResult struct {
	Project   string                `json:"project"`
	Language  string                `json:"language"`
	Manager   string                `json:"manager,omitempty"`
	Dir       string                `json:"dir,omitempty"`
	Version   string                `json:"version,omitempty"`
	From      string                `json:"version_from,omitempty"`
	Image     string                `json:"image"`
	Isolation string                `json:"isolation"`
	Runner    string                `json:"runner"`
	Note      string                `json:"note,omitempty"`
	Notes     []string              `json:"notes,omitempty"`
	Command   []string              `json:"command,omitempty"`
	Packages  *sandbox.PackagesInfo `json:"packages,omitempty"`
	ExitCode  int                   `json:"exit_code"`
	TimedOut  bool                  `json:"timed_out,omitempty"`
	Limit     string                `json:"limit,omitempty"`
	Passed    bool                  `json:"passed"`
	NoTests   bool                  `json:"no_tests,omitempty"` // the command ended well but ran no test
	Network   string                `json:"network"`
	Seconds   float64               `json:"seconds"`
	Output    string                `json:"output,omitempty"`
}

// Check installs the project's packages and runs its own tests offline, the
// way a proof would run. It needs no model.
func (s *Sandbox) Check(ctx context.Context, root, file string, cmd []string, offline bool, tempDir string) (*CheckResult, error) {
	l := DetectLang(root, file)
	c := &CheckResult{Project: l.Plan.Describe(), Language: l.Name, Manager: l.Plan.Manager, Dir: l.Dir, Version: l.Plan.Version, From: l.Plan.VersionFrom, Notes: l.Plan.Notes}
	if l.Name == "unknown" {
		return c, core.Usage("Kestiro found no package file it knows in %s, so it does not know how to run this project's tests", root)
	}
	sb := s.ForLang(l)
	r, err := sb.Select(ctx, sandbox.PurposeVerify)
	if err != nil {
		return c, err
	}
	c.Image, c.Isolation, c.Runner, c.Note = sb.Image, r.Isolation().String(), r.Name(), sb.Note()
	if len(cmd) == 0 {
		cmd = l.InDir(l.Plan.Test)
	}
	if len(cmd) == 0 {
		cmd = []string{"true"} // no tests of its own: installing is the check
	} else {
		c.Command = cmd
	}
	ws, err := NewWorkspace(ctx, root, tempDir, false)
	if err != nil {
		return c, err
	}
	defer ws.Close()
	res, err := sb.Run(ctx, RunSpec{Purpose: sandbox.PurposeVerify, Dir: ws.Dir, Cmd: cmd, Lang: l, Network: !offline})
	if err != nil {
		return c, err
	}
	c.Packages, c.ExitCode, c.TimedOut, c.Limit, c.Network = res.Packages, res.ExitCode, res.TimedOut, res.LimitHit, string(res.Network)
	c.NoTests = c.Command != nil && NoTestsRan(cmd, res)
	c.Passed = res.ExitCode == 0 && !res.TimedOut && res.LimitHit == "" && !c.NoTests
	c.Seconds = res.Duration.Round(10 * time.Millisecond).Seconds()
	c.Output = Output(res, 16<<10)
	if res.Image != "" {
		c.Image = res.Image
	}
	return c, nil
}

// PackageStores are the runners that keep installed packages.
func (s *Sandbox) packageStores() []*sandbox.Docker {
	runners := s.Runners
	if runners == nil {
		runners = sandbox.DefaultRunners()
	}
	var out []*sandbox.Docker
	for _, r := range runners {
		if d, ok := r.(*sandbox.Docker); ok {
			out = append(out, d)
		}
	}
	return out
}

// Packages lists the installed package sets kept on this computer.
func (s *Sandbox) Packages(ctx context.Context) ([]sandbox.PackageSet, error) {
	var last error
	for _, d := range s.packageStores() {
		sets, err := d.PackageSets(ctx)
		if err == nil {
			return sets, nil
		}
		last = err
	}
	return nil, last
}

// ClearPackages removes them and returns how many went.
func (s *Sandbox) ClearPackages(ctx context.Context) (int, error) {
	var last error
	for _, d := range s.packageStores() {
		n, err := d.RemovePackageSets(ctx)
		if err == nil {
			return n, nil
		}
		last = err
	}
	return 0, last
}
