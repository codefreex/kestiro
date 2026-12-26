// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/binary/crash"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// Bounds of a run.
const (
	MinDuration     = 10 * time.Second
	MaxDuration     = 24 * time.Hour
	DefaultDuration = 10 * time.Minute
	// Replays is how many fresh sandbox runs a crash must survive.
	Replays = 3
	// buildAllowance is added to the sandbox time limit for compiling.
	buildAllowance = 10 * time.Minute
	replayTimeout  = 5 * time.Minute
)

// Spec is one fuzz run.
type Spec struct {
	// Root is the project folder on this machine.
	Root   string
	Target Target
	Engine Engine
	// Duration is how long the fuzzer runs (MinDuration..MaxDuration).
	Duration time.Duration
	// Seeds is a folder of starting inputs, relative to Root.
	Seeds string
	// Image overrides the sandbox image.
	Image string
	// Build overrides the C/C++ build command; it must write
	// .kestiro-fuzz/bin/target.
	Build string

	packages *Packages
}

// Replay is one replay of a crash input.
type Replay struct {
	N         int    `json:"n"`
	Crashed   bool   `json:"crashed"`
	Same      bool   `json:"same_place"`
	Signature string `json:"signature,omitempty"`
	ExitCode  int    `json:"exit_code"`
	Runner    string `json:"runner"`
	Duration  string `json:"duration"`
}

// Crash is one distinct crash a run found.
type Crash struct {
	ID            string          `json:"id"`
	Signature     string          `json:"signature"`
	Kind          string          `json:"kind"`
	Title         string          `json:"title"`
	Report        *crash.Report   `json:"report"`
	InputName     string          `json:"input_name"`
	InputSHA256   string          `json:"input_sha256"`
	InputSize     int             `json:"input_size"`
	Input         []byte          `json:"input,omitempty"`
	Output        string          `json:"-"`
	Replays       []Replay        `json:"replays"`
	ReplaysPassed int             `json:"replays_passed"`
	ReplaysTotal  int             `json:"replays_total"`
	Label         core.ProofLabel `json:"label"`
	NotReproduced bool            `json:"not_reproduced"`
	Evidence      string          `json:"evidence_bundle,omitempty"`
	FindingUID    string          `json:"finding_uid,omitempty"`
	FindingID     string          `json:"finding_id,omitempty"`
}

// Reproduced reports whether every replay crashed in the same place.
func (c *Crash) Reproduced() bool {
	return c.ReplaysTotal == Replays && c.ReplaysPassed == Replays
}

// Result is the outcome of fuzzing one target.
type Result struct {
	Engine    Engine    `json:"engine"`
	Target    Target    `json:"target"`
	Image     string    `json:"image"`
	Runner    string    `json:"runner"`
	Isolation string    `json:"isolation"`
	Execs     int64     `json:"execs"`
	Edges     int64     `json:"coverage_edges"`
	Crashes   []*Crash  `json:"crashes"`
	Notes     []string  `json:"notes,omitempty"`
	Started   time.Time `json:"started_at"`
	Finished  time.Time `json:"finished_at"`
	Stopped   bool      `json:"stopped,omitempty"`
}

// Runner fuzzes targets in the sandbox.
type Runner struct {
	// Sandboxes are the sandbox backends (sandbox.DefaultRunners()).
	Sandboxes []sandbox.Runner
	// Preference is the --sandbox choice (auto when empty).
	Preference string
	// Log receives progress lines.
	Log func(string)
	// Now is the clock (tests).
	Now func() time.Time
	// Packages installs what the project depends on (verify.PackagesFor); nil
	// runs without it.
	Packages PackagesFunc
	// Progress is where an interrupted run was; Save keeps where this one is.
	Progress *Progress
	Save     func(*Progress) error
	// Replaying is called when fuzzing is over and the replays start.
	Replaying func()
	// EndsNow reports that the reason a run was ended leaves no time for
	// replays (Stop agents).
	EndsNow func(cause error) bool
}

func (r *Runner) log(format string, a ...any) {
	if r.Log != nil {
		r.Log(fmt.Sprintf(format, a...))
	}
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// ChooseEngine resolves auto for a target.
func ChooseEngine(t Target, want Engine) (Engine, error) {
	if want == "" || want == EngineAuto {
		return t.Engine, nil
	}
	if l, w := languageOf(t.Engine), languageOf(want); l != nil || w != nil {
		switch {
		case want == t.Engine:
			return want, nil
		case l != nil:
			return "", core.Usage("%s is a %s fuzz target; use the %s engine", t.Path, l.title, l.engine)
		}
		return "", core.Usage("%s is not a %s fuzz target; leave the engine out to use the right one", t.Path, w.title)
	}
	if want == EngineGo && t.Engine != EngineGo {
		return "", core.Usage("%s is a C or C++ harness; use libfuzzer or aflplusplus", t.Path)
	}
	if want != EngineGo && t.Engine == EngineGo {
		return "", core.Usage("%s is a Go fuzz test; use the go engine", t.Path)
	}
	return want, nil
}

// Validate checks a spec and fills defaults.
func Validate(s *Spec) error {
	if s.Root == "" {
		return core.Usage("no project folder")
	}
	if s.Duration == 0 {
		s.Duration = DefaultDuration
	}
	if s.Duration < MinDuration || s.Duration > MaxDuration {
		return core.Usage("the fuzzing time must be between 10 seconds and 24 hours")
	}
	if s.Seeds != "" {
		clean := filepath.ToSlash(filepath.Clean(s.Seeds))
		if filepath.IsAbs(s.Seeds) || strings.HasPrefix(clean, "..") {
			return core.Refused("the seeds folder must be inside the project")
		}
		if fi, err := os.Stat(filepath.Join(s.Root, filepath.FromSlash(clean))); err != nil || !fi.IsDir() {
			return core.Usage("the seeds folder %s does not exist", s.Seeds)
		}
		s.Seeds = clean
	}
	e, err := ChooseEngine(s.Target, s.Engine)
	if err != nil {
		return err
	}
	s.Engine = e
	return nil
}

func (r *Runner) spec(s Spec, image, script string, timeout time.Duration, stdin []byte) sandbox.Spec {
	sp := sandbox.Spec{
		Purpose: sandbox.PurposeVerify, Image: image, Cmd: []string{"sh", "-c", script},
		WorkDir: sandbox.Mount{HostPath: s.Root, Mode: sandbox.MountCopy}, Env: envFor(s.Engine),
		Network: sandbox.NetworkNone, CPUs: 2, MemoryBytes: 4 << 30, Pids: 512, Timeout: timeout,
		OutputLimit: 4 << 20, Stdin: stdin,
	}
	if p := s.packages; p != nil {
		sp.Prepared = p.Prepared
		for _, k := range p.Own {
			delete(sp.Env, k)
		}
		for k, v := range p.Env {
			sp.Env[k] = v
		}
		sp.Env["KESTIRO_PACKAGES"] = "1"
	}
	return sp
}

// Packages are the installed packages of a project, for runs without a
// network.
type Packages struct {
	Prepared *sandbox.Prepared
	// Env is set in the runs; Own are names the package step sets itself.
	Env map[string]string
	Own []string
}

// PackagesFunc installs the packages of the project part that file belongs
// to. It returns no Prepared when there is nothing to install.
type PackagesFunc func(ctx context.Context, r sandbox.Runner, root, file string) (p *sandbox.Prepared, env map[string]string, own []string, err error)

// addPackages installs what the project depends on. Without it a target can
// still run when it needs nothing outside the project.
func (r *Runner) addPackages(ctx context.Context, s *Spec, sb sandbox.Runner, p *Progress) {
	if r.Packages == nil || s.Engine == EngineLibFuzzer || s.Engine == EngineAFL {
		return
	}
	pr, env, own, err := r.Packages(ctx, sb, s.Root, projectFile(s.Root, s.Target))
	if err != nil {
		if ctx.Err() == nil {
			n := "The project's packages could not be installed, so the target runs without them: " + tail(redact.String(err.Error()), 600)
			r.log("%s", n)
			p.addNote(n)
		}
		return
	}
	if pr != nil {
		s.packages = &Packages{Prepared: pr, Env: env, Own: own}
	}
}

func (p *Progress) addNote(n string) {
	for _, x := range p.Notes {
		if x == n {
			return
		}
	}
	p.Notes = append(p.Notes, n)
}

// Select picks the sandbox for a spec. Fuzz targets are untrusted, so the
// basic runner, which gives no isolation, is always refused.
func (r *Runner) Select(ctx context.Context, sp sandbox.Spec) (sandbox.Runner, error) {
	runners := r.Sandboxes
	if runners == nil {
		runners = sandbox.DefaultRunners()
	}
	sb, err := sandbox.SelectSpec(ctx, runners, sp, r.Preference)
	if err != nil {
		return nil, err
	}
	if sb.Isolation() < sandbox.LevelContainer {
		return nil, core.Refused("fuzz targets are untrusted code and never run without isolation; the %s runner is refused", sb.Name())
	}
	return sb, nil
}

// Fuzz runs the fuzzer in slices, then replays each distinct crash Replays
// times. With Progress set it goes on from there; Save is called whenever
// there is something new worth keeping.
func (r *Runner) Fuzz(ctx context.Context, s Spec) (*Result, error) {
	if err := Validate(&s); err != nil {
		return nil, err
	}
	cmds, err := plan(s.Root, s.Target, s.Engine, s.Duration, s.Seeds, s.Build)
	if err != nil {
		return nil, core.Usage("%v", err)
	}
	if s.Image != "" {
		cmds.Image = s.Image
	}
	res := &Result{Engine: s.Engine, Target: s.Target, Image: cmds.Image, Crashes: []*Crash{}, Started: r.now()}
	if r.Sandboxes == nil {
		r.Sandboxes = sandbox.DefaultRunners() // the packages belong to one of them
	}
	sb, err := r.Select(ctx, r.spec(s, cmds.Image, "true", s.Duration+buildAllowance, nil))
	if err != nil {
		return nil, err
	}
	res.Runner, res.Isolation = sb.Name(), sb.Isolation().String()
	p := r.Progress
	if p == nil {
		p = &Progress{}
	}
	if !p.FuzzingDone && p.Spent < s.Duration || len(p.Inputs) > 0 {
		r.addPackages(ctx, &s, sb, p)
	}
	code := codeHash(s.Root, s.Target)
	if p.Code != "" && p.Code != code {
		p.Notes = append(p.Notes, "The code next to the target changed while the run was interrupted; the time left was spent on the code as it is now.")
	}
	p.Code = code
	switch {
	case p.FuzzingDone || p.Spent >= s.Duration:
		r.log("Continuing with the replays of %s.", s.Target.ID())
	case p.Spent > 0:
		r.log("Continuing to fuzz %s with %s: %s of %s are left, in isolation (%s).", s.Target.ID(), s.Engine, s.Duration-p.Spent, s.Duration, sb.Name())
	default:
		r.log("Fuzzing %s with %s for %s in isolation (%s).", s.Target.ID(), s.Engine, s.Duration, sb.Name())
	}
	done := func() *Result {
		res.Execs, res.Edges = p.Execs, p.Edges
		res.Notes = append(res.Notes, p.Notes...)
		res.Finished = r.now()
		return res
	}
	for !p.FuzzingDone && p.Spent < s.Duration && ctx.Err() == nil {
		if err := r.slice(ctx, s, sb, p); err != nil {
			if ctx.Err() != nil {
				break
			}
			return done(), err
		}
		r.save(p)
	}
	stopped := ctx.Err() != nil
	if stopped {
		res.Notes = append(res.Notes, fmt.Sprintf("The run was stopped after %s of %s of fuzzing.", p.Spent, s.Duration))
	}
	if len(p.Inputs) > 0 {
		if r.Replaying != nil {
			r.Replaying()
		}
		// A stop still lets the replays finish, except when everything must end now.
		rctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		defer cancel()
		unhook := context.AfterFunc(ctx, func() {
			if r.EndsNow != nil && r.EndsNow(context.Cause(ctx)) {
				cancel()
			}
		})
		defer unhook()
		if ctx.Err() != nil && r.EndsNow != nil && r.EndsNow(context.Cause(ctx)) {
			cancel()
		}
		have := map[string]bool{}
		for _, c := range p.Crashes {
			have[c.InputSHA256] = true
			c.Output = p.Outputs[c.InputSHA256]
		}
		for _, a := range p.sortedInputs() {
			sum := sha256.Sum256(a.Data)
			if have[hex.EncodeToString(sum[:])] {
				continue
			}
			if rctx.Err() != nil {
				stopped = true
				break
			}
			c := r.replay(rctx, s, cmds, a)
			if rctx.Err() != nil { // ended half way: this replay says nothing
				stopped = true
				break
			}
			p.Crashes = append(p.Crashes, c)
			if p.Outputs == nil {
				p.Outputs = map[string]string{}
			}
			p.Outputs[c.InputSHA256] = c.Output
			r.save(p)
		}
	}
	res.Stopped = stopped
	res.Crashes = distinct(p)
	return done(), nil
}

// slice fuzzes for a while and adds what came back to p.
func (r *Runner) slice(ctx context.Context, s Spec, sb sandbox.Runner, p *Progress) error {
	left := s.Duration - p.Spent
	d := sliceFor(s.Duration, left)
	if r.Save == nil && left <= maxSlice {
		d = left // nobody keeps the parts, so cutting it up only costs time
	}
	cmds, err := plan(s.Root, s.Target, s.Engine, d, s.Seeds, s.Build)
	if err != nil {
		return core.Usage("%v", err)
	}
	if s.Image != "" {
		cmds.Image = s.Image
	}
	body, setup := cmds.Fuzz, ""
	if cmds.Build != "" {
		body = cmds.Build + " && " + cmds.Fuzz
	}
	if len(p.Corpus) > 0 {
		setup = useCorpus(cmds.CorpusIn)
	}
	sp := r.spec(s, cmds.Image, wrap(setup, body, cmds.ArtifactDirs, cmds.StatsFiles, keepCorpus(cmds.CorpusOut)), d+buildAllowance, p.Corpus)
	sp.OutputLimit += maxCorpusBytes * 3 / 2
	out, err := sb.Run(ctx, sp)
	if err != nil {
		return fmt.Errorf("the isolated run could not start the fuzzer: %w", err)
	}
	w := parseWrapped(out.Stdout)
	if ctx.Err() != nil && !w.Complete {
		return ctx.Err() // cut off in the middle: this slice runs again
	}
	execs, edges := stats(s.Engine, w)
	p.Execs, p.Edges = p.Execs+execs, max(p.Edges, edges)
	p.Spent += d
	p.Slices++
	if len(w.Corpus) > 0 {
		p.Corpus = w.Corpus
	}
	if len(w.Artifacts) > 0 && p.Log == "" {
		p.Log = redact.String(tail(w.Log, 64<<10))
	}
	p.addInputs(w.Artifacts)
	if out.TimedOut {
		p.Notes = append(p.Notes, "The time limit ended the run.")
	}
	switch {
	case !w.Complete:
		p.Notes = append(p.Notes, "The run ended before the fuzzer reported back.")
		p.FuzzingDone = true
	case len(w.Artifacts) > 0:
		// Go and libFuzzer end at the first crash; AFL++ goes on.
		p.FuzzingDone = s.Engine != EngineAFL
	case w.Exit != 0:
		if _, crashed := crash.Parse(w.Log); !crashed && len(p.Inputs) == 0 {
			return fmt.Errorf("the fuzz target did not build or start (exit %d): %s", w.Exit, tail(redact.String(w.Log), 1500))
		}
		p.Notes = append(p.Notes, "The fuzzer reported a crash but kept no input for it, so it cannot be replayed.")
		p.FuzzingDone = true
	}
	return nil
}

func (r *Runner) save(p *Progress) {
	if r.Save == nil {
		return
	}
	if err := r.Save(p); err != nil {
		r.log("Could not save how far the run is: %v", err)
	}
}

// distinct returns one crash per signature; the input that replayed best
// wins, then the smallest.
func distinct(p *Progress) []*Crash {
	first, _ := crash.Parse(p.Log)
	out := []*Crash{}
	seen := map[string]*Crash{}
	for _, c := range p.Crashes {
		if c.Report == nil && first != nil {
			c.Report = first
			c.Signature, c.Kind, c.Title = first.Signature, first.Kind, first.Title
		}
		if c.Signature == "" {
			c.Signature = c.InputSHA256[:16]
			c.Kind, c.Title = "crash", "Crash that did not replay"
		}
		if prev, dup := seen[c.Signature]; dup {
			if c.ReplaysPassed > prev.ReplaysPassed {
				*prev = *c
			}
			continue
		}
		seen[c.Signature] = c
		out = append(out, c)
	}
	return out
}

// replay runs one crash input Replays times in fresh sandboxes. The crash
// counts only when every run crashes with the same signature.
func (r *Runner) replay(ctx context.Context, s Spec, cmds commands, a artifact) *Crash {
	sum := sha256.Sum256(a.Data)
	c := &Crash{ID: "crs_" + hex.EncodeToString(sum[:6]), InputName: a.Name, InputSHA256: hex.EncodeToString(sum[:]), InputSize: len(a.Data),
		Input: a.Data, ReplaysTotal: Replays, Label: core.LabelLead, Replays: []Replay{}}
	body := cmds.Replay
	if cmds.Build != "" {
		body = cmds.Build + " && " + cmds.Replay
	}
	script := wrap("", body, nil, nil, "")
	for n := 1; n <= Replays; n++ {
		sp := r.spec(s, cmds.Image, script, replayTimeout+buildAllowance, a.Data)
		rp := Replay{N: n}
		sb, err := r.Select(ctx, sp)
		if err != nil {
			c.Replays = append(c.Replays, rp)
			continue
		}
		rp.Runner = sb.Name()
		out, err := sb.Run(ctx, sp)
		if err != nil {
			c.Replays = append(c.Replays, rp)
			continue
		}
		w := parseWrapped(out.Stdout)
		rp.ExitCode, rp.Duration = w.Exit, out.Duration.Round(time.Millisecond).String()
		if rep, ok := crash.Parse(w.Log); ok && w.Exit != 0 {
			rp.Crashed, rp.Signature = true, rep.Signature
			if c.Report == nil {
				c.Report, c.Signature, c.Kind, c.Title = rep, rep.Signature, rep.Kind, rep.Title
				c.Output = redact.String(tail(w.Log, 32<<10))
			}
			rp.Same = rep.Signature == c.Signature
		}
		if rp.Same {
			c.ReplaysPassed++
		}
		c.Replays = append(c.Replays, rp)
	}
	if !c.Reproduced() {
		c.NotReproduced = true
	}
	r.log("Crash %s (%s): replayed %d of %d.", c.ID, c.Title, c.ReplaysPassed, c.ReplaysTotal)
	return c
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}

// ErrNoTargets is returned when a project has no fuzz harness.
var ErrNoTargets = errors.New("the project has no fuzz targets")
