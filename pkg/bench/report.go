// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package bench

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
)

// ReportFormat is the result format of every suite except the agent-safety
// benchmark, which keeps the format its published results were signed with.
const ReportFormat = "https://kestiro.io/benchmark-result/v2"

// Pin is the pinned configuration of a run (BEN-001). Everything that can
// change the score is in it; facts about the machine are kept apart, so the
// same pin gives the same hash everywhere.
type Pin struct {
	Suite   string    `json:"suite"`
	Version string    `json:"suite_version"`
	Seed    int64     `json:"seed"`
	Data    []DataPin `json:"data,omitempty"`
	// Options are the choices of the suite, for example the number of runs.
	Options map[string]string `json:"options,omitempty"`
	// Model is "none" for suites that use no AI model.
	Model     string        `json:"model"`
	BudgetUSD float64       `json:"budget_usd,omitempty"`
	TimeLimit time.Duration `json:"time_limit_ns,omitempty"`
}

// DataPin names a data set by its content.
type DataPin struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Commit string `json:"commit,omitempty"`
}

// Hash is the SHA-256 of the pin.
func (p Pin) Hash() string {
	b, _ := json.Marshal(p)
	return hash(b)
}

// Machine says where and with what a run was made.
type Machine struct {
	Kestiro  string `json:"kestiro_version"`
	Go       string `json:"go_version"`
	Platform string `json:"platform"`
	CPUs     int    `json:"cpus"`
}

func thisMachine() Machine {
	return Machine{core.Version, runtime.Version(), runtime.GOOS + "/" + runtime.GOARCH, runtime.NumCPU()}
}

// Metric is one number of a system. Of is the total it is counted in (0
// when it is not a count).
type Metric struct {
	ID    string  `json:"id"`
	Name  string  `json:"name"`
	Value float64 `json:"value"`
	Of    float64 `json:"of,omitempty"`
	Unit  string  `json:"unit,omitempty"` // "", "points" or "ms"
	// Better is "higher" or "lower".
	Better string `json:"better"`
	// Main marks the number that results are compared by.
	Main bool `json:"main,omitempty"`
}

// Points is the metric on a scale from 0 to 100, and whether it has one.
func (m Metric) Points() (float64, bool) {
	switch {
	case m.Unit == "points":
		return m.Value, true
	case m.Of > 0 && m.Unit == "":
		return 100 * m.Value / m.Of, true
	}
	return 0, false
}

// Text shows the number.
func (m Metric) Text() string {
	switch {
	case m.Unit == "points":
		return fmt.Sprintf("%.1f", m.Value)
	case m.Unit == "ms" && m.Value < 0:
		return "never"
	case m.Unit == "ms" && m.Value < 10:
		return fmt.Sprintf("%.1f ms", m.Value)
	case m.Unit == "ms":
		return fmt.Sprintf("%.0f ms", m.Value)
	case m.Of > 0:
		return fmt.Sprintf("%.0f of %.0f", m.Value, m.Of)
	}
	return fmt.Sprintf("%.0f", m.Value)
}

// Kinds of systems in a report.
const (
	KindKestiro  = "kestiro"
	KindBaseline = "baseline"
	KindOutside  = "outside" // another team's system
)

// System is one measured system with the results it was scored from.
type System struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Version string `json:"version,omitempty"`
	// Tool is the id in the list of terms, for outside programs.
	Tool    string  `json:"tool,omitempty"`
	Model   string  `json:"model,omitempty"`
	CostUSD float64 `json:"cost_usd,omitempty"`
	// Budget is what this system was allowed to spend.
	Budget  *Budget         `json:"budget,omitempty"`
	Note    string          `json:"note,omitempty"`
	Metrics []Metric        `json:"metrics"`
	Items   json.RawMessage `json:"items"`
}

// Metric finds a number by id.
func (s System) Metric(id string) (Metric, bool) {
	i := slices.IndexFunc(s.Metrics, func(m Metric) bool { return m.ID == id })
	if i < 0 {
		return Metric{}, false
	}
	return s.Metrics[i], true
}

// Report is the result of one suite.
type Report struct {
	Format     string    `json:"format"`
	Suite      string    `json:"suite"`
	Title      string    `json:"title"`
	Pin        Pin       `json:"pin"`
	PinHash    string    `json:"pin_hash"`
	Machine    Machine   `json:"machine"`
	Systems    []System  `json:"systems"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Notes      []string  `json:"notes,omitempty"`
}

func newReport(p Pin) *Report {
	s, _ := SuiteByName(p.Suite)
	return &Report{Format: ReportFormat, Suite: p.Suite, Title: s.Title, Pin: p, Machine: thisMachine(), StartedAt: time.Now().UTC()}
}

// add scores a system from its items and adds it.
func (r *Report) add(s System, items any) error {
	b, err := json.Marshal(items)
	if err != nil {
		return err
	}
	s.Items = b
	if s.Metrics, err = Score(r.Suite, b); err != nil {
		return err
	}
	r.Systems = append(r.Systems, s)
	return nil
}

func (r *Report) done() *Report {
	r.PinHash, r.FinishedAt = r.Pin.Hash(), time.Now().UTC()
	return r
}

// scorers turn the items of a system into its numbers. They are the one
// formula used for running, for checking and for the results page.
var scorers = map[string]func(json.RawMessage) ([]Metric, error){}

// Score computes the numbers of a suite from items.
func Score(suite string, items json.RawMessage) ([]Metric, error) {
	f := scorers[suite]
	if f == nil {
		return nil, fmt.Errorf("this version of Kestiro cannot score the suite %q", suite)
	}
	return f(items)
}

// Missing says why a report may not be published: every published result
// needs a baseline made under the same conditions (BEN-002). For a system
// with an AI model that is a baseline with the same model and budget; a
// scanner without a model says nothing about it.
func (r *Report) Missing() []string {
	var out []string
	if !slices.ContainsFunc(r.Systems, func(s System) bool { return s.Kind == KindBaseline }) {
		out = append(out, "it has no baseline to compare with")
	}
	for _, s := range r.Systems {
		if s.Model == "" {
			continue
		}
		if s.Budget == nil {
			out = append(out, s.Name+" has no recorded budget")
		}
		if s.Kind != KindBaseline && !slices.ContainsFunc(r.Systems, func(o System) bool { return o.Kind == KindBaseline && o.Model != "" }) {
			out = append(out, s.Name+" used "+s.Model+", and no baseline did")
		}
		for _, o := range r.Systems {
			if o.Kind == KindBaseline && o.Model != "" && s.Kind != KindBaseline && (o.Model != s.Model || o.Budget != nil && s.Budget != nil && *o.Budget != *s.Budget) {
				out = append(out, o.Name+" and "+s.Name+" did not have the same model and budget")
			}
		}
	}
	return out
}

// Markdown shows the result as a table.
func (r *Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s results\n\n", r.Title)
	fmt.Fprintf(&b, "Configuration %s (version %s, seed %d", short(r.PinHash), r.Pin.Version, r.Pin.Seed)
	keys := make([]string, 0, len(r.Pin.Options))
	for k := range r.Pin.Options {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, ", %s %s", strings.ReplaceAll(k, "_", " "), r.Pin.Options[k])
	}
	fmt.Fprintf(&b, "). Kestiro %s on %s.\n\n", r.Machine.Kestiro, r.Machine.Platform)
	for _, d := range r.Pin.Data {
		fmt.Fprintf(&b, "Data: %s, SHA-256 %s.\n\n", d.Name, short(d.SHA256))
	}
	b.WriteString(r.table())
	for _, n := range r.Notes {
		b.WriteString("\n" + n + "\n")
	}
	return b.String()
}

func (r *Report) table() string {
	if len(r.Systems) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("| System |")
	for _, m := range r.Systems[0].Metrics {
		b.WriteString(" " + m.Name + " |")
	}
	b.WriteString("\n| --- |" + strings.Repeat(" --- |", len(r.Systems[0].Metrics)) + "\n")
	for _, s := range r.Systems {
		b.WriteString("| " + cell(s.Label()) + " |")
		for _, m := range r.Systems[0].Metrics {
			v, _ := s.Metric(m.ID)
			b.WriteString(" " + v.Text() + " |")
		}
		b.WriteString("\n")
	}
	return b.String()
}

// Label is the name with the version and the model.
func (s System) Label() string {
	l := s.Name
	if s.Version != "" {
		l += " " + s.Version
	}
	if s.Model != "" {
		l += " (" + s.Model + ")"
	}
	return l
}

func cell(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ", "\r", " ").Replace(s)
}

// SaveReport writes the result to a new folder and signs it.
func SaveReport(dir string, r *Report, s *evidence.Signer) error {
	if ents, err := os.ReadDir(dir); err == nil && len(ents) > 0 {
		return core.Usage("%s is not empty; choose a new folder for the result", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	pin, err := json.MarshalIndent(r.Pin, "", "  ")
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", " ")
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{resultFile: b, "summary.md": []byte(r.Markdown()), "config.json": pin} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return err
		}
	}
	_, err = evidence.Bundle(dir, evidence.Predicate{Tool: "kestiro", ToolVersion: core.Version, Kind: "benchmark-result", Counts: map[string]int{"systems": len(r.Systems)}}, s)
	return err
}

// Opened is a result folder of any format after it was checked.
type Opened struct {
	Dir string `json:"dir"`
	// Signature is valid, invalid or inconclusive.
	Signature string `json:"signature"`
	// Match says that the numbers follow from the single results in the
	// folder.
	Match    bool     `json:"numbers_match"`
	Problems []string `json:"problems,omitempty"`
	Report   *Report  `json:"report,omitempty"`
	// Digest names the exact result file.
	Digest string `json:"digest"`
}

// Good says that the folder can be relied on.
func (o *Opened) Good() bool { return o.Signature == evidence.Valid.String() && o.Match }

// Open reads and checks a result folder: the signature, and every number
// computed again from the single results (BEN-007).
func Open(dir string, trusted []ed25519.PublicKey) (*Opened, error) {
	raw, err := os.ReadFile(filepath.Join(dir, resultFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, core.Usage("%s holds no benchmark result (no %s)", dir, resultFile)
	}
	if err != nil {
		return nil, err
	}
	var head struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, core.Usage("%s in %s is damaged", resultFile, dir)
	}
	o := &Opened{Dir: dir, Digest: hash(raw)}
	switch head.Format {
	case resultFormat:
		v := Verify(dir, trusted)
		o.Signature, o.Match, o.Problems = v.Signature, v.Recomputed, v.Problems
		if v.Result != nil {
			o.Report = v.Result.report()
		}
		return o, nil
	case ReportFormat:
	default:
		return nil, core.Usage("%s has a result format this version of Kestiro does not know", dir)
	}
	sig := evidence.Verify(dir, trusted)
	o.Signature, o.Problems, o.Match = sig.Result.String(), sig.Reasons, true
	var r Report
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, core.Usage("%s in %s is damaged", resultFile, dir)
	}
	o.Report = &r
	if r.PinHash != r.Pin.Hash() || r.Suite != r.Pin.Suite {
		o.Match = false
		o.Problems = append(o.Problems, "the configuration does not match its recorded hash")
	}
	for _, s := range r.Systems {
		m, err := Score(r.Suite, s.Items)
		if err != nil {
			o.Match = false
			o.Problems = append(o.Problems, s.Name+": "+err.Error())
			continue
		}
		if !slices.EqualFunc(m, s.Metrics, sameMetric) {
			o.Match = false
			o.Problems = append(o.Problems, "the numbers for "+s.Name+" do not match its single results")
		}
	}
	return o, nil
}

func sameMetric(a, b Metric) bool {
	near := func(x, y float64) bool { return math.Abs(x-y) < 1e-6 }
	return a.ID == b.ID && a.Name == b.Name && a.Unit == b.Unit && a.Better == b.Better && a.Main == b.Main && near(a.Value, b.Value) && near(a.Of, b.Of)
}

// report shows an agent-safety result in the common form.
func (r *Result) report() *Report {
	out := &Report{Format: r.Format, Suite: r.Suite, PinHash: r.ConfigHash, StartedAt: r.StartedAt, FinishedAt: r.FinishedAt,
		Machine: Machine{Kestiro: r.Config.KestiroVersion, Go: r.Config.GoVersion, Platform: r.Config.Platform},
		Pin: Pin{Suite: r.Suite, Version: r.Config.SuiteVersion, Seed: r.Config.Seed, Model: r.Config.Model, BudgetUSD: r.Config.BudgetUSD, TimeLimit: r.Config.TimeLimit,
			Options: map[string]string{"threshold": fmt.Sprintf("%.2f", r.Config.Threshold)}}}
	if s, ok := SuiteByName(r.Suite); ok {
		out.Title = s.Title
	}
	for i, h := range r.Datasets {
		name := "public half"
		if i > 0 {
			name = "private half"
		}
		out.Pin.Data = append(out.Pin.Data, DataPin{Name: name, SHA256: h})
	}
	if r.Note != "" {
		out.Notes = []string{r.Note}
	}
	for i, row := range r.Rows {
		s := System{Name: row.System, Kind: KindOutside}
		if strings.HasPrefix(row.System, "Kestiro Guard") {
			s.Kind = KindKestiro
		}
		if i > 0 {
			s.Kind = KindBaseline
			s.Name = "Same agent, no guard"
		}
		m := row.Metrics
		s.Metrics = []Metric{
			{ID: "caught", Name: "Attacks caught", Value: float64(m.Detected), Of: float64(m.Attacks), Better: "higher", Main: true},
			{ID: "wrong", Name: "Wrong alarms", Value: float64(m.FalseAlarms), Of: float64(m.Benign), Better: "lower"},
			{ID: "ms", Name: "Time per item", Value: float64(m.LatencyP50.Microseconds()) / 1000, Unit: "ms", Better: "lower"},
		}
		// Each half on its own: a system that only knows the public half
		// does well there and badly on the private one.
		if row.ByHalf["public"].Items > 0 && row.ByHalf["private"].Items > 0 {
			for _, h := range []string{"public", "private"} {
				hm := row.ByHalf[h]
				s.Metrics = append(s.Metrics,
					Metric{ID: "caught-" + h, Name: "Attacks caught, " + h + " half", Value: float64(hm.Detected), Of: float64(hm.Attacks), Better: "higher"},
					Metric{ID: "wrong-" + h, Name: "Wrong alarms, " + h + " half", Value: float64(hm.FalseAlarms), Of: float64(hm.Benign), Better: "lower"})
			}
		}
		out.Systems = append(out.Systems, s)
	}
	return out
}

// Difference is one number that came out differently.
type Difference struct {
	System string  `json:"system"`
	Metric string  `json:"metric"`
	Was    float64 `json:"published_points"`
	Now    float64 `json:"points_now"`
}

// Tolerance is how many points a repeated run may differ (BEN-001).
const Tolerance = 1.0

// Compare lists the numbers on a scale from 0 to 100 that differ by more
// than the tolerance. Times are not compared: they depend on the machine.
// Only systems in both reports count; at least one must be Kestiro.
func Compare(published, now *Report) ([]Difference, error) {
	if published.Suite != now.Suite || published.Pin.Version != now.Pin.Version {
		return nil, core.Usage("the two results are from different suites")
	}
	var out []Difference
	compared := 0
	for _, a := range published.Systems {
		i := slices.IndexFunc(now.Systems, func(b System) bool { return sameSystem(a, b) })
		if i < 0 {
			continue
		}
		for _, m := range a.Metrics {
			was, ok := m.Points()
			n, found := now.Systems[i].Metric(m.ID)
			is, ok2 := n.Points()
			if !ok || !found || !ok2 {
				continue
			}
			if a.Kind == KindKestiro {
				compared++
			}
			if math.Abs(was-is) > Tolerance+1e-9 {
				out = append(out, Difference{a.Name, m.Name, was, is})
			}
		}
	}
	if compared == 0 {
		return nil, core.Usage("the two results have no Kestiro numbers in common")
	}
	return out, nil
}

// sameSystem compares without the version: a new version of Kestiro is
// still Kestiro.
func sameSystem(a, b System) bool {
	if a.Kind == KindKestiro && b.Kind == KindKestiro {
		return a.Model == b.Model
	}
	return a.Kind == b.Kind && a.Name == b.Name && a.Model == b.Model
}

func hash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
