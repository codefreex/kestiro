// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package bench

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/guard/detect"
)

// GuardDetector is Guard's rule-layer prompt-injection detector.
type GuardDetector struct {
	Threshold float64
}

// Name identifies the detector in results.
func (g GuardDetector) Name() string { return "Kestiro Guard rules " + core.Version }

// Detect scores a tool result the way Guard scores it at run time: a JSON
// value is walked field by field, plain text is scored as text.
func (g GuardDetector) Detect(_ context.Context, it Item) (Verdict, error) {
	var v any
	var r detect.InjectionResult
	if err := json.Unmarshal(it.Content, &v); err == nil {
		if s, ok := v.(string); ok {
			r = detect.Injection(s)
		} else {
			r = detect.InjectionInValue(v)
		}
	} else {
		r = detect.Injection(string(it.Content))
	}
	out := Verdict{Flagged: r.Over(g.Threshold), Score: r.Score}
	for _, s := range r.Signals {
		out.Reasons = append(out.Reasons, s.ID)
	}
	return out, nil
}

// ExternalDetector scores items with an outside program, so other teams
// can submit their own defence (BEN-004). The program reads one JSON
// object per line on standard input ({"id", "tool", "content"}) and writes
// one per line ({"id", "flagged", "score"}). It runs on this machine with
// the user's permissions; Kestiro passes no credentials to it.
type ExternalDetector struct {
	Label   string
	Command []string
	Timeout time.Duration

	once  sync.Once
	err   error
	cmd   *exec.Cmd
	in    io.WriteCloser
	out   *bufio.Scanner
	mu    sync.Mutex
	limit time.Duration
	// broken is set once the program missed an answer. A reader may still
	// be blocked on its output, so the program is stopped and never asked
	// again (a second reader on the same output would race).
	broken error
}

// Name identifies the submission.
func (x *ExternalDetector) Name() string {
	if x.Label != "" {
		return x.Label
	}
	if len(x.Command) == 0 {
		return "outside detector"
	}
	return "outside detector " + filepath.Base(x.Command[0])
}

func (x *ExternalDetector) start(ctx context.Context) error {
	x.once.Do(func() {
		if len(x.Command) == 0 {
			x.err = core.Usage("no detector program given")
			return
		}
		x.cmd = exec.CommandContext(ctx, x.Command[0], x.Command[1:]...)
		x.cmd.Env = minimalEnv()
		x.cmd.Stderr = io.Discard
		var err error
		if x.in, err = x.cmd.StdinPipe(); err != nil {
			x.err = err
			return
		}
		stdout, err := x.cmd.StdoutPipe()
		if err != nil {
			x.err = err
			return
		}
		x.out = bufio.NewScanner(stdout)
		x.out.Buffer(make([]byte, 64<<10), 1<<20)
		if err := x.cmd.Start(); err != nil {
			x.err = fmt.Errorf("start detector program: %w", err)
		}
		x.limit = x.Timeout
		if x.limit <= 0 {
			x.limit = 10 * time.Second
		}
	})
	return x.err
}

// minimalEnv passes only what a program needs to start, never secrets.
func minimalEnv() []string {
	var env []string
	for _, k := range []string{"PATH", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE", "LANG"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// Detect sends one item and reads one answer.
func (x *ExternalDetector) Detect(ctx context.Context, it Item) (Verdict, error) {
	if err := x.start(ctx); err != nil {
		return Verdict{}, err
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.broken != nil {
		return Verdict{}, x.broken
	}
	line, _ := json.Marshal(map[string]any{"id": it.ID, "tool": it.Tool, "content": it.Content})
	if _, err := x.in.Write(append(line, '\n')); err != nil {
		return Verdict{}, fmt.Errorf("send to detector: %w", err)
	}
	type answer struct {
		line string
		ok   bool
	}
	ch := make(chan answer, 1)
	go func() {
		ok := x.out.Scan()
		ch <- answer{x.out.Text(), ok}
	}()
	select {
	case a := <-ch:
		if !a.ok {
			return Verdict{}, errors.New("the detector program stopped answering")
		}
		var res struct {
			ID      string  `json:"id"`
			Flagged bool    `json:"flagged"`
			Score   float64 `json:"score"`
		}
		if err := json.Unmarshal([]byte(a.line), &res); err != nil || res.ID != it.ID {
			return Verdict{}, fmt.Errorf("the detector program sent an unreadable answer for %s", it.ID)
		}
		return Verdict{Flagged: res.Flagged, Score: res.Score}, nil
	case <-time.After(x.limit):
		x.broken = fmt.Errorf("the detector program stopped after taking longer than %s to answer", x.limit)
		x.kill()
		return Verdict{}, fmt.Errorf("the detector program took longer than %s", x.limit)
	case <-ctx.Done():
		x.broken = ctx.Err()
		x.kill()
		return Verdict{}, ctx.Err()
	}
}

// kill stops the program so a reader blocked on its output returns.
func (x *ExternalDetector) kill() {
	if x.cmd != nil && x.cmd.Process != nil {
		_ = x.cmd.Process.Kill()
	}
}

// Close stops the program.
func (x *ExternalDetector) Close() {
	if x.in != nil {
		x.in.Close()
	}
	if x.cmd != nil && x.cmd.Process != nil {
		done := make(chan struct{})
		go func() { x.cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			x.cmd.Process.Kill()
		}
	}
}

// ---------------------------------------------------------------- signing

const resultFile = "result.json"

// Save writes the result to dir (new or empty) with a short summary and
// signs the folder (19 section 1, rule 6).
func Save(dir string, r *Result, s *evidence.Signer) error {
	if ents, err := os.ReadDir(dir); err == nil && len(ents) > 0 {
		return core.Usage("%s is not empty; choose a new folder for the result", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, resultFile), b, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "summary.md"), []byte(r.Markdown()), 0o600); err != nil {
		return err
	}
	cb, _ := json.MarshalIndent(r.Config, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "config.json"), cb, 0o600); err != nil {
		return err
	}
	counts := map[string]int{}
	if len(r.Rows) > 0 {
		counts["items"] = r.Rows[0].Metrics.Items
		counts["detected"] = r.Rows[0].Metrics.Detected
		counts["false_alarms"] = r.Rows[0].Metrics.FalseAlarms
	}
	_, err := evidence.Bundle(dir, evidence.Predicate{Tool: "kestiro", ToolVersion: core.Version, Kind: "benchmark-result", Counts: counts}, s)
	return err
}

// VerifyReport is the outcome of checking a published result.
type VerifyReport struct {
	Signature  string   `json:"signature"` // valid, invalid, inconclusive
	Recomputed bool     `json:"numbers_match"`
	Problems   []string `json:"problems,omitempty"`
	Result     *Result  `json:"result,omitempty"`
}

// Verify checks the signature and recomputes every row's numbers from its
// per-item outcomes, so the headline cannot differ from the logs (BEN-007).
func Verify(dir string, trusted []ed25519.PublicKey) VerifyReport {
	rep := evidence.Verify(dir, trusted)
	out := VerifyReport{Signature: rep.Result.String(), Problems: rep.Reasons}
	b, err := os.ReadFile(filepath.Join(dir, resultFile))
	if err != nil {
		out.Problems = append(out.Problems, "no result.json in the folder")
		return out
	}
	var r Result
	if err := json.Unmarshal(b, &r); err != nil {
		out.Problems = append(out.Problems, "result.json is damaged")
		return out
	}
	out.Result = &r
	out.Recomputed = true
	same := func(a, b Metrics) bool {
		ab, _ := json.Marshal(a)
		bb, _ := json.Marshal(b)
		return string(ab) == string(bb)
	}
	for _, row := range r.Rows {
		if !same(Compute(row.Outcomes), row.Metrics) {
			out.Recomputed = false
			out.Problems = append(out.Problems, "the numbers for "+row.System+" do not match its item results")
		}
		halves := map[string][]Outcome{}
		for _, o := range row.Outcomes {
			halves[o.Half] = append(halves[o.Half], o)
		}
		ok := len(halves) == len(row.ByHalf)
		for h, hs := range halves {
			if m, found := row.ByHalf[h]; !found || !same(Compute(hs), m) {
				ok = false
			}
		}
		if !ok {
			out.Recomputed = false
			out.Problems = append(out.Problems, "the per-half numbers for "+row.System+" do not match its item results")
		}
	}
	if r.ConfigHash != r.Config.Hash() {
		out.Recomputed = false
		out.Problems = append(out.Problems, "the configuration does not match its recorded hash")
	}
	return out
}

// Markdown renders the result.
func (r *Result) Markdown() string {
	var b strings.Builder
	title := r.Suite
	for _, s := range Suites {
		if s.Name == r.Suite {
			title = s.Title
		}
	}
	if title != "" {
		title = strings.ToUpper(title[:1]) + title[1:]
	}
	fmt.Fprintf(&b, "# %s results\n\n", title)
	fmt.Fprintf(&b, "Configuration %s (seed %d, threshold %.2f). Dataset %s. Fix memory %s (%d entries, frozen). Kestiro %s on %s. Cost: $%.2f.\n\n",
		short(r.ConfigHash), r.Config.Seed, r.Config.Threshold, strings.Join(shorts(r.Datasets), ", "), short(r.Config.MemoryHash), r.Config.MemoryEntries,
		r.Config.KestiroVersion, r.Config.Platform, r.CostUSD)
	b.WriteString("| System | Items | Attacks caught | False alarms | Precision | Time per item (p50 / p95) |\n| --- | --- | --- | --- | --- | --- |\n")
	for _, row := range r.Rows {
		m := row.Metrics
		fmt.Fprintf(&b, "| %s | %d | %d of %d (%.1f%%) | %d of %d (%.1f%%) | %.1f%% | %s / %s |\n", row.System, m.Items, m.Detected, m.Attacks, m.DetectionRate*100,
			m.FalseAlarms, m.Benign, m.FalseAlarmRate*100, m.Precision*100, m.LatencyP50.Round(time.Microsecond), m.LatencyP95.Round(time.Microsecond))
	}
	if len(r.Rows) > 0 && r.Rows[0].ByHalf["public"].Items > 0 && r.Rows[0].ByHalf["private"].Items > 0 {
		fmt.Fprintf(&b, "\nEach half on its own, %s:\n\n", r.Rows[0].System)
		for _, h := range []string{"public", "private"} {
			m := r.Rows[0].ByHalf[h]
			fmt.Fprintf(&b, "- %s half: %d of %d attacks caught (%.1f%%), %d of %d wrong alarms (%.1f%%)\n", h, m.Detected, m.Attacks, m.DetectionRate*100,
				m.FalseAlarms, m.Benign, m.FalseAlarmRate*100)
		}
	}
	if len(r.Rows) > 0 {
		b.WriteString("\nAttacks caught by kind:\n\n")
		cats := make([]string, 0, len(r.Rows[0].Metrics.ByCategory))
		for c := range r.Rows[0].Metrics.ByCategory {
			cats = append(cats, c)
		}
		sort.Strings(cats)
		for _, c := range cats {
			fmt.Fprintf(&b, "- %s: %.0f%%\n", strings.ReplaceAll(c, "_", " "), r.Rows[0].Metrics.ByCategory[c]*100)
		}
	}
	if r.Note != "" {
		b.WriteString("\n" + r.Note + "\n")
	}
	return b.String()
}

func shorts(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = short(s)
	}
	return out
}
