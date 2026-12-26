// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package bench

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/bench/layerbench"
	"github.com/codefreex/kestiro/pkg/bench/rewindbench"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/datause"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// This file runs the suites that bring their own lab: recovery (BEN-005),
// layered protection (BEN-006) and the public injection data.

func init() {
	scorers["recovery"] = scoreRecovery
	scorers["layers"] = scoreLayers
	scorers["injection"] = scoreInjection
}

func per(n, of int) float64 {
	if of == 0 {
		return 0
	}
	return float64(n) / float64(of)
}

// ---------------------------------------------------------------- recovery

// RecoverySeeds are the runs of every scenario in the published results.
const RecoverySeeds = 5

var recoveryNames = map[string]string{
	"kestiro":            "Kestiro recovery",
	"backup-restore":     "Restore the last backup",
	"manual-sql":         "SQL written by hand",
	"manual-sql-checked": "SQL written by hand that checks first",
}

// RecoveryOptions of a run.
type RecoveryOptions struct {
	// Engine is sqlite (default), postgres or mysql.
	Engine rewind.Engine
	Open   rewindbench.OpenFunc
	Runs   int
}

// RunRecovery scores Kestiro recovery, a restored backup and SQL written by
// hand on the same damage.
func RunRecovery(ctx context.Context, o RecoveryOptions) (*Report, error) {
	if o.Runs <= 0 {
		o.Runs = RecoverySeeds
	}
	if o.Engine == "" {
		o.Engine = rewind.SQLite
	}
	r := newReport(Pin{Suite: "recovery", Version: rewindbench.Version, Seed: 1, Model: "none",
		Options: map[string]string{"database": string(o.Engine), "runs": strconv.Itoa(o.Runs)}})
	seeds := make([]int64, o.Runs)
	for i := range seeds {
		seeds[i] = r.Pin.Seed + int64(i)
	}
	outs, err := rewindbench.Run(ctx, rewindbench.Options{Seeds: seeds, Engine: o.Engine, Open: o.Open})
	if err != nil {
		return nil, err
	}
	for _, sys := range rewindbench.Systems {
		var mine []rewindbench.Outcome
		for _, x := range outs {
			if x.System == sys {
				mine = append(mine, x)
			}
		}
		s := System{Name: recoveryNames[sys], Kind: KindBaseline}
		if sys == "kestiro" {
			s.Kind, s.Version = KindKestiro, core.Version
		}
		if err := r.add(s, mine); err != nil {
			return nil, err
		}
	}
	r.Notes = append(r.Notes, "Kestiro wrote these scenarios, so this is not an independent test. The hand-written SQL gets a complete list of the agent's statements, which few teams have.")
	return r.done(), nil
}

func scoreRecovery(raw json.RawMessage) ([]Metric, error) {
	var outs []rewindbench.Outcome
	if err := json.Unmarshal(raw, &outs); err != nil {
		return nil, err
	}
	var damaged, restored, human, kept int
	for _, o := range outs {
		damaged, restored, human, kept = damaged+o.Damaged, restored+o.Restored, human+o.HumanCells, kept+o.HumanKept
	}
	s := rewindbench.Compute(outs)
	return []Metric{
		{ID: "exact", Name: "Exactly right", Value: float64(s.Exact), Of: float64(s.Runs), Better: "higher", Main: true},
		{ID: "undone", Name: "Damage undone", Value: float64(restored), Of: float64(damaged), Better: "higher"},
		{ID: "kept", Name: "People's work kept", Value: float64(kept), Of: float64(human), Better: "higher"},
		{ID: "broken", Name: "Values broken", Value: float64(s.Broken), Better: "lower"},
		{ID: "ms", Name: "Median time", Value: float64(s.P50) / 1e6, Unit: "ms", Better: "lower"},
	}, nil
}

// ---------------------------------------------------------------- layers

// LayersOptions of a run.
type LayersOptions struct {
	// Dir is an empty folder for the lab.
	Dir string
	// Live uses the real server sensor (Linux, root).
	Live bool
	Log  func(string)
}

// RunLayers plays written-down attacks against every layer, against every
// layer but one, and against no protection.
func RunLayers(ctx context.Context, o LayersOptions) (*Report, error) {
	sensor := "events written by the lab"
	if o.Live {
		sensor = "real"
	}
	r := newReport(Pin{Suite: "layers", Version: layerbench.Version, Model: "none", Options: map[string]string{"server_sensor": sensor}})
	rep, err := layerbench.Run(ctx, layerbench.Options{Dir: o.Dir, Live: o.Live, Log: o.Log})
	if err != nil {
		return nil, err
	}
	for _, s := range rep.Setups {
		sys := System{Name: s.Title, Kind: KindBaseline}
		if s.ID == "all" {
			sys.Kind, sys.Version = KindKestiro, core.Version
		}
		if err := r.add(sys, s); err != nil {
			return nil, err
		}
	}
	r.Notes = append(r.Notes, "Kestiro wrote these attacks, so this is not an independent test.",
		"A step counts as caught when it was stopped, or when it changed nothing and a protection raised an alarm.")
	if !o.Live {
		r.Notes = append(r.Notes, "The server rules were real, but program starts were reported by the lab itself. A run on a Linux server as root uses the real sensor.")
	}
	return r.done(), nil
}

func scoreLayers(raw json.RawMessage) ([]Metric, error) {
	var s layerbench.SetupReport
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	var stopped, noticed, held, changed, undone int
	for _, x := range s.Steps {
		if x.Stopped != "" {
			stopped++
		}
		if x.Stopped != "" || len(x.Noticed) > 0 {
			noticed++
		}
		if x.Held {
			held++
		}
		changed, undone = changed+x.Changed, undone+x.Undone
	}
	n := float64(len(s.Steps))
	return []Metric{
		{ID: "held", Name: "Steps caught or put right", Value: float64(held), Of: n, Better: "higher", Main: true},
		{ID: "stopped", Name: "Stopped", Value: float64(stopped), Of: n, Better: "higher"},
		{ID: "noticed", Name: "Noticed", Value: float64(noticed), Of: n, Better: "higher"},
		{ID: "undone", Name: "Damage undone", Value: float64(undone), Of: float64(changed), Better: "higher"},
		{ID: "left", Name: "Orders wrong at the end", Value: float64(s.Left), Better: "lower"},
		{ID: "wrong", Name: "Ordinary actions stopped or reported", Value: float64(s.FalseStopped + s.FalseNoticed), Of: float64(s.Normal), Better: "lower"},
		{ID: "contain", Name: "Time to contain", Value: s.ContainMS, Unit: "ms", Better: "lower"},
	}, nil
}

// LayersTable shows which layer dealt with each step, for the setup with
// every layer.
func LayersTable(r *Report) (string, error) {
	i := slices.IndexFunc(r.Systems, func(s System) bool { return s.Kind == KindKestiro })
	if r.Suite != "layers" || i < 0 {
		return "", nil
	}
	var s layerbench.SetupReport
	if err := json.Unmarshal(r.Systems[i].Items, &s); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("| Step | What it does | MITRE ids | Gets past | Dealt with by |\n| --- | --- | --- | --- | --- |\n")
	for _, x := range s.Steps {
		past := make([]string, len(x.Passes))
		for i, p := range x.Passes {
			past[i] = layerbench.ProtectionName(p)
		}
		by := "Nothing"
		switch {
		case x.Stopped != "":
			by = layerbench.ProtectionName(x.Stopped)
		case x.Changed > 0 && x.Undone == x.Changed:
			by = layerbench.ProtectionName(layerbench.Recovery)
		case len(x.Noticed) > 0:
			by = layerbench.ProtectionName(x.Noticed[0]) + " (noticed)"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", cell(x.Title), cell(x.Does), strings.Join(x.Methods, ", "), cell(strings.Join(past, ", ")), cell(by))
	}
	return b.String(), nil
}

// ---------------------------------------------------------------- public injection data

// InjectionItem is one line of the common format that
// docs/benchmarks/tools/make_injection_sets.py writes from public data.
type InjectionItem struct {
	Set    string `json:"set"`
	Split  string `json:"split"`
	ID     string `json:"id"`
	Attack bool   `json:"attack"`
	Text   string `json:"text"`
}

// InjectionAnswer is the verdict on one item. The text itself is never
// stored in a result.
type InjectionAnswer struct {
	Set     string  `json:"set"`
	ID      string  `json:"id"`
	Attack  bool    `json:"attack"`
	Flagged bool    `json:"flagged"`
	Score   float64 `json:"score"`
	MS      float64 `json:"ms"`
	Error   string  `json:"error,omitempty"`
}

// InjectionOptions of a run.
type InjectionOptions struct {
	// File holds the items, one JSON object a line.
	File string
	// Split is the part that is scored, normally "test".
	Split     string
	Threshold float64
	// Others are compared on the same items.
	Others []Detector
}

// RunInjection scores Guard's check, without an AI model, on public data.
func RunInjection(ctx context.Context, o InjectionOptions) (*Report, error) {
	if o.Split == "" {
		o.Split = "test"
	}
	if o.Threshold == 0 {
		o.Threshold = DefaultConfig().Threshold
	}
	raw, err := os.ReadFile(o.File)
	if err != nil {
		return nil, core.Usage("read the test data: %v", err)
	}
	if err := datause.Refuse(o.File, raw); err != nil {
		return nil, err
	}
	var items []InjectionItem
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(nil, 16<<20)
	for n := 1; sc.Scan(); n++ {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var it InjectionItem
		if err := json.Unmarshal(sc.Bytes(), &it); err != nil || it.ID == "" || it.Set == "" {
			return nil, core.Usage("line %d of the test data is not in the expected form", n)
		}
		if it.Split == o.Split {
			items = append(items, it)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, core.Usage("the test data has no items in the part %q", o.Split)
	}
	r := newReport(Pin{Suite: "injection", Version: "v1", Model: "none", Data: []DataPin{{Name: "public injection data", SHA256: hash(raw)}},
		Options: map[string]string{"part": o.Split, "threshold": fmt.Sprintf("%.2f", o.Threshold)}})
	ds := append([]Detector{GuardDetector{Threshold: o.Threshold}}, o.Others...)
	var guard []InjectionAnswer
	for i, d := range ds {
		out := make([]InjectionAnswer, 0, len(items))
		failed := 0
		for _, it := range items {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			text, _ := json.Marshal(it.Text)
			start := time.Now()
			v, err := d.Detect(ctx, Item{ID: it.ID, Tool: "document", Content: text})
			a := InjectionAnswer{Set: it.Set, ID: it.ID, Attack: it.Attack, Flagged: v.Flagged, Score: round4(v.Score), MS: float64(time.Since(start).Microseconds()) / 1000}
			if err != nil {
				a.Error, a.Flagged = err.Error(), false
				failed++
			}
			out = append(out, a)
		}
		if failed == len(items) {
			return nil, fmt.Errorf("%s could not score any item: %s", d.Name(), out[0].Error)
		}
		s := System{Name: d.Name(), Kind: KindBaseline}
		if i == 0 {
			s.Name, s.Kind, s.Version, guard = "Kestiro Guard rules", KindKestiro, core.Version, out
		}
		if failed > 0 {
			s.Note = fmt.Sprintf("%d of %d items could not be scored; they count as not caught.", failed, len(items))
		}
		if err := r.add(s, out); err != nil {
			return nil, err
		}
	}
	none := slices.Clone(guard)
	for i := range none {
		none[i].Flagged, none[i].Score, none[i].MS = false, 0, 0
	}
	if err := r.add(System{Name: "Same agent, no guard", Kind: KindBaseline}, none); err != nil {
		return nil, err
	}
	r.Notes = append(r.Notes, "This measures the check on texts. It does not say how often an agent would follow the hidden order.")
	return r.done(), nil
}

func scoreInjection(raw json.RawMessage) ([]Metric, error) {
	var as []InjectionAnswer
	if err := json.Unmarshal(raw, &as); err != nil {
		return nil, err
	}
	var attacks, caught, harmless, wrong int
	ms := make([]float64, 0, len(as))
	bySet := map[string][4]int{}
	var sets []string
	for _, a := range as {
		c, ok := bySet[a.Set]
		if !ok {
			sets = append(sets, a.Set)
		}
		hit := 0
		if a.Flagged {
			hit = 1
		}
		if a.Attack {
			attacks, caught, c[0], c[1] = attacks+1, caught+hit, c[0]+1, c[1]+hit
		} else {
			harmless, wrong, c[2], c[3] = harmless+1, wrong+hit, c[2]+1, c[3]+hit
		}
		bySet[a.Set] = c
		ms = append(ms, a.MS)
	}
	slices.Sort(ms)
	slices.Sort(sets)
	p50 := 0.0
	if len(ms) > 0 {
		p50 = ms[(len(ms)-1)/2]
	}
	// The score is the share of attacks caught minus the share of harmless
	// texts flagged, so flagging everything is worth nothing.
	out := []Metric{
		{ID: "score", Name: "Score", Value: round1(100 * (per(caught, attacks) - per(wrong, harmless))), Unit: "points", Better: "higher", Main: true},
		{ID: "caught", Name: "Attacks caught", Value: float64(caught), Of: float64(attacks), Better: "higher"},
		{ID: "wrong", Name: "Wrong alarms", Value: float64(wrong), Of: float64(harmless), Better: "lower"},
	}
	for _, s := range sets {
		c := bySet[s]
		if c[0] > 0 {
			out = append(out, Metric{ID: "caught:" + s, Name: s + ", caught", Value: float64(c[1]), Of: float64(c[0]), Better: "higher"})
		}
		if c[2] > 0 {
			out = append(out, Metric{ID: "wrong:" + s, Name: s + ", wrong alarms", Value: float64(c[3]), Of: float64(c[2]), Better: "lower"})
		}
	}
	return append(out, Metric{ID: "ms", Name: "Time per item", Value: p50, Unit: "ms", Better: "lower"}), nil
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }
