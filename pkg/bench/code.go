// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package bench

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/datause"
	"github.com/codefreex/kestiro/pkg/scan"
)

// This file scores code scanners on labelled code: the OWASP Benchmark, or
// any folder with a labels.json. The rule is the one of
// docs/benchmarks/tools/score_owasp.py: a case counts as flagged when a tool
// reports the expected weakness class in the file of that case.

func init() {
	scorers["owasp"] = scoreCode
	scorers["corpus"] = scoreCode
}

// CodeCase is one labelled file.
type CodeCase struct {
	ID       string `json:"id"`
	File     string `json:"file,omitempty"`
	Category string `json:"category"`
	CWE      int    `json:"cwe"`
	// Vulnerable says whether the flaw is real or only looks like one.
	Vulnerable bool `json:"vulnerable"`
}

// Labels is the content of labels.json.
type Labels struct {
	Name    string     `json:"name"`
	Version string     `json:"version"`
	Licence string     `json:"licence"`
	Cases   []CodeCase `json:"cases"`
}

// CodeAnswer is the verdict on one case.
type CodeAnswer struct {
	ID         string `json:"id"`
	Category   string `json:"category"`
	CWE        int    `json:"cwe"`
	Vulnerable bool   `json:"vulnerable"`
	Flagged    bool   `json:"flagged"`
	Error      string `json:"error,omitempty"`
}

// CodeOptions of a run.
type CodeOptions struct {
	// Suite is owasp or corpus.
	Suite string
	// Path is the checkout of the suite.
	Path string
	// Half keeps a fixed half of the cases, "dev" or "test" (default all).
	// Improve on dev, publish test.
	Half string
	// Sample keeps this many cases, chosen by the seed. 0 keeps all.
	Sample int
	Seed   int64
	// Tools are outside scanners to run, Reports saved results of others.
	Tools   []OutsideTool
	Reports []ToolReport
	// Agents are plain coding agents, compared with Kestiro using the same
	// model and budget.
	Agents []PlainAgent
	Budget Budget
	Model  string
	// Review lets Kestiro use the model as well. It returns the flaws found
	// and what it cost.
	Review func(ctx context.Context, root string, files []string, res *scan.Result, model string, b Budget) ([]scan.Hit, float64, error)
	// Work is a folder for temporary files.
	Work string
	Log  func(string, ...any)
}

func (o CodeOptions) log(f string, a ...any) {
	if o.Log != nil {
		o.Log(f, a...)
	}
}

// flags maps a case id or a file to the weakness classes reported there.
type flags map[string]map[int]bool

func (f flags) add(key string, cwe int) {
	if cwe == 0 {
		return
	}
	if f[key] == nil {
		f[key] = map[int]bool{}
	}
	f[key][cwe] = true
}

var owaspCase = regexp.MustCompile(`(BenchmarkTest\d+)\.`)

// key is how a reported file is matched to a case.
func (o CodeOptions) key(file string) string {
	file = filepath.ToSlash(file)
	if o.Suite == "owasp" {
		if m := owaspCase.FindStringSubmatch(file); m != nil {
			return m[1]
		}
		return ""
	}
	if root := filepath.ToSlash(o.Path); path.IsAbs(file) || filepath.IsAbs(file) {
		if rest, ok := strings.CutPrefix(file, strings.TrimSuffix(root, "/")+"/"); ok {
			file = rest
		}
	}
	return path.Clean(strings.TrimPrefix(file, "./"))
}

func (c CodeCase) key(suite string) string {
	if suite == "owasp" {
		return c.ID
	}
	return path.Clean(c.File)
}

func half(id string) string {
	if h := sha256.Sum256([]byte(id)); h[0]%2 == 0 {
		return "dev"
	}
	return "test"
}

// loadCases reads the labels and returns the cases with the hash of the
// label file.
func (o CodeOptions) loadCases() ([]CodeCase, DataPin, error) {
	if st, err := os.Stat(o.Path); err != nil || !st.IsDir() {
		return nil, DataPin{}, core.Usage("%s is not a folder; name the folder of the test suite with --path", o.Path)
	}
	var cases []CodeCase
	var pin DataPin
	if o.Suite == "owasp" {
		ms, _ := filepath.Glob(filepath.Join(o.Path, "expectedresults-*.csv"))
		if len(ms) != 1 {
			return nil, pin, core.Usage("%s holds no expectedresults file; get the OWASP Benchmark from github.com/OWASP-Benchmark and name its folder", o.Path)
		}
		b, err := os.ReadFile(ms[0])
		if err != nil {
			return nil, pin, err
		}
		pin = DataPin{Name: filepath.Base(ms[0]), SHA256: hash(b)}
		cr := csv.NewReader(bytes.NewReader(b))
		cr.FieldsPerRecord, cr.LazyQuotes = -1, true
		rows, err := cr.ReadAll()
		if err != nil {
			return nil, pin, core.Usage("%s cannot be read: %v", ms[0], err)
		}
		for _, r := range rows {
			if len(r) < 4 || strings.HasPrefix(r[0], "#") {
				continue
			}
			cwe, err := strconv.Atoi(strings.TrimSpace(r[3]))
			if err != nil {
				return nil, pin, core.Usage("%s: case %s has no weakness number", ms[0], r[0])
			}
			cases = append(cases, CodeCase{ID: r[0], Category: r[1], Vulnerable: strings.TrimSpace(r[2]) == "true", CWE: cwe})
		}
	} else {
		b, err := os.ReadFile(filepath.Join(o.Path, "labels.json"))
		if err != nil {
			return nil, pin, core.Usage("%s holds no labels.json (see docs/benchmarks/corpus.md for its form)", o.Path)
		}
		if err := datause.Refuse("labels.json", b); err != nil {
			return nil, pin, err
		}
		var l Labels
		if err := json.Unmarshal(b, &l); err != nil {
			return nil, pin, core.Usage("labels.json cannot be read: %v", err)
		}
		seen := map[string]bool{}
		for _, c := range l.Cases {
			if c.ID == "" || c.File == "" || c.CWE == 0 || seen[c.ID] || !filepath.IsLocal(filepath.FromSlash(c.File)) {
				return nil, pin, core.Usage("labels.json: case %q needs its own id, a file inside the folder and a weakness number", c.ID)
			}
			if _, err := os.Stat(filepath.Join(o.Path, filepath.FromSlash(c.File))); err != nil {
				return nil, pin, core.Usage("labels.json: the file of case %s does not exist", c.ID)
			}
			if err := datause.RefuseFile(filepath.Join(o.Path, filepath.FromSlash(c.File))); err != nil {
				return nil, pin, err
			}
			seen[c.ID] = true
		}
		cases, pin = l.Cases, DataPin{Name: strings.TrimSpace(l.Name + " " + l.Version), SHA256: hash(b)}
	}
	if out, err := exec.Command("git", "-C", o.Path, "rev-parse", "HEAD").Output(); err == nil {
		pin.Commit = strings.TrimSpace(string(out))
	}
	switch o.Half {
	case "", "all":
	case "dev", "test":
		cases = slices.DeleteFunc(cases, func(c CodeCase) bool { return half(c.ID) != o.Half })
	default:
		return nil, pin, core.Usage("the part must be dev, test or all")
	}
	if o.Sample > 0 && o.Sample < len(cases) {
		// The seed orders the cases by a hash, so the choice does not
		// depend on their order in the file.
		rank := func(c CodeCase) string { return hash(fmt.Appendf(nil, "%d:%s", o.Seed, c.ID)) }
		slices.SortFunc(cases, func(a, b CodeCase) int { return strings.Compare(rank(a), rank(b)) })
		cases = cases[:o.Sample]
	}
	if len(cases) == 0 {
		return nil, pin, core.Usage("the suite has no cases in this part")
	}
	slices.SortFunc(cases, func(a, b CodeCase) int { return strings.Compare(a.ID, b.ID) })
	return cases, pin, nil
}

// root is the folder that scanners read. For the OWASP Java suite it is
// src/main, as in the published results: the rest is not part of the test.
func (o CodeOptions) root() string {
	if o.Suite == "owasp" {
		if p := filepath.Join(o.Path, "src", "main"); isDir(p) {
			return p
		}
	}
	return o.Path
}

func isDir(p string) bool { st, err := os.Stat(p); return err == nil && st.IsDir() }

// RunCode scores Kestiro and the chosen baselines on labelled code.
func RunCode(ctx context.Context, o CodeOptions) (*Report, error) {
	if o.Half == "" {
		o.Half = "all"
	}
	var err error
	if o.Path, err = filepath.Abs(o.Path); err != nil {
		return nil, err
	}
	cases, pin, err := o.loadCases()
	if err != nil {
		return nil, err
	}
	p := Pin{Suite: o.Suite, Version: "v1", Seed: o.Seed, Data: []DataPin{pin}, Model: "none", Options: map[string]string{"part": o.Half, "cases": strconv.Itoa(len(cases))}}
	if o.Model != "" {
		p.Model, p.BudgetUSD, p.TimeLimit = o.Model, o.Budget.USD, o.Budget.PerCase
	}
	if len(o.Agents) > 0 && o.Model == "" {
		return nil, core.Usage("a comparison with a plain agent needs --model, so that both use the same one")
	}
	r := newReport(p)
	if o.Suite == "corpus" {
		r.Title = strings.TrimSpace(pin.Name)
	}

	o.log("Kestiro: scanning")
	start := time.Now()
	res, err := scan.Run(ctx, scan.Options{Root: o.root(), Kinds: []scan.Kind{scan.KindCode}, Offline: true})
	if err != nil {
		return nil, err
	}
	found := flags{}
	for _, h := range res.Hits {
		found.add(o.hitKey(h.File), cweNumber(h.CWE))
		if h.Rule != nil {
			found.add(o.hitKey(h.File), cweNumber(h.Rule.CWE))
		}
	}
	if err := r.add(System{Name: "Kestiro", Kind: KindKestiro, Version: core.Version, Note: "Built-in checks, no AI model. " + time.Since(start).Round(time.Second).String()}, o.answers(cases, found)); err != nil {
		return nil, err
	}
	if o.Model != "" {
		if err := o.withModel(ctx, r, cases, res, found); err != nil {
			return nil, err
		}
	}
	for _, t := range o.Tools {
		o.log("%s: scanning", t.Terms().Title)
		f, version, err := o.runTool(ctx, t)
		if err != nil {
			return nil, err
		}
		if err := r.add(System{Name: t.Terms().Title, Kind: KindBaseline, Tool: t.Name, Version: version, Note: t.note()}, o.answers(cases, f)); err != nil {
			return nil, err
		}
	}
	for _, t := range o.Reports {
		b, err := os.ReadFile(t.File)
		if err != nil {
			return nil, core.Usage("read the report of %s: %v", t.Tool, err)
		}
		f, err := o.readReport(b)
		if err != nil {
			return nil, core.Usage("the report of %s: %v", t.Tool, err)
		}
		if err := r.add(System{Name: TermsFor(t.Tool).Title, Kind: KindBaseline, Tool: strings.ToLower(t.Tool), Version: t.Version, Note: "Scored from a saved report, SHA-256 " + short(hash(b)) + "."}, o.answers(cases, f)); err != nil {
			return nil, err
		}
	}
	return r.done(), nil
}

// hitKey maps a file named relative to the scanned folder.
func (o CodeOptions) hitKey(file string) string {
	if o.Suite != "owasp" {
		return path.Clean(filepath.ToSlash(file))
	}
	return o.key(file)
}

func (o CodeOptions) answers(cases []CodeCase, f flags) []CodeAnswer {
	out := make([]CodeAnswer, len(cases))
	for i, c := range cases {
		out[i] = CodeAnswer{ID: c.ID, Category: c.Category, CWE: c.CWE, Vulnerable: c.Vulnerable, Flagged: f[c.key(o.Suite)][c.CWE]}
	}
	return out
}

var cweRe = regexp.MustCompile(`(?i)cwe[-/ _:]*0*(\d+)`)

func cweNumber(s string) int {
	if m := cweRe.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// scoreCode computes the numbers of one scanner.
func scoreCode(raw json.RawMessage) ([]Metric, error) {
	var as []CodeAnswer
	if err := json.Unmarshal(raw, &as); err != nil {
		return nil, err
	}
	type count struct{ tp, fn, fp, tn int }
	var all count
	byCat := map[string]count{}
	for _, a := range as {
		c := byCat[a.Category]
		for _, x := range []*count{&all, &c} {
			switch {
			case a.Vulnerable && a.Flagged:
				x.tp++
			case a.Vulnerable:
				x.fn++
			case a.Flagged:
				x.fp++
			default:
				x.tn++
			}
		}
		byCat[a.Category] = c
	}
	score := func(c count) float64 { return 100 * (per(c.tp, c.tp+c.fn) - per(c.fp, c.fp+c.tn)) }
	avg := 0.0
	for _, c := range byCat {
		avg += score(c)
	}
	if len(byCat) > 0 {
		avg /= float64(len(byCat))
	}
	return []Metric{
		{ID: "score", Name: "Score", Value: round1(score(all)), Unit: "points", Better: "higher", Main: true},
		{ID: "found", Name: "Found", Value: float64(all.tp), Of: float64(all.tp + all.fn), Better: "higher"},
		{ID: "wrong", Name: "Wrong alarms", Value: float64(all.fp), Of: float64(all.fp + all.tn), Better: "lower"},
		{ID: "average", Name: "Average by category", Value: round1(avg), Unit: "points", Better: "higher"},
	}, nil
}

// ---------------------------------------------------------------- outside scanners

// OutsideTool is a scanner that the person installed. Kestiro starts it as
// its own process and never ships it.
type OutsideTool struct {
	// Name is the id in ToolTerms.
	Name string
	// Args are added to the command, for example rule sets.
	Args []string
	// Program replaces the name of the program.
	Program string
}

// Terms of the tool.
func (t OutsideTool) Terms() Terms { return TermsFor(t.Name) }

func (t OutsideTool) note() string {
	if len(t.Args) == 0 {
		return ""
	}
	return "Run with " + strings.Join(t.Args, " ") + "."
}

// ToolReport is a saved result of a scanner.
type ToolReport struct{ Tool, Version, File string }

type toolSpec struct {
	program string
	version []string
	args    func(root, out string) []string
	// here starts the program in the scanned folder.
	here bool
}

var toolSpecs = map[string]toolSpec{
	"bandit": {program: "bandit", version: []string{"--version"}, args: func(root, out string) []string { return []string{"-r", root, "-f", "json", "-o", out, "-q"} }},
	"gosec":  {program: "gosec", version: []string{"-version"}, here: true, args: func(_, out string) []string { return []string{"-fmt", "sarif", "-out", out, "-quiet", "./..."} }},
	"semgrep": {program: "semgrep", version: []string{"--version"}, args: func(root, out string) []string {
		return []string{"scan", "--metrics=off", "--sarif", "--output", out, root}
	}},
	"opengrep": {program: "opengrep", version: []string{"--version"}, args: func(root, out string) []string {
		return []string{"scan", "--sarif", "--output", out, root}
	}},
}

// RunnableTools are the scanners Kestiro can start.
func RunnableTools() []string {
	out := make([]string, 0, len(toolSpecs))
	for n := range toolSpecs {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

func (o CodeOptions) runTool(ctx context.Context, t OutsideTool) (flags, string, error) {
	sp, ok := toolSpecs[t.Name]
	if !ok {
		return nil, "", core.Usage("Kestiro cannot start %q; it can start %s. Score a saved report of another tool with --tool-report", t.Name, strings.Join(RunnableTools(), ", "))
	}
	prog := t.Program
	if prog == "" {
		prog = sp.program
	}
	bin, err := exec.LookPath(prog)
	if err != nil {
		return nil, "", core.Usage("%s is not installed on this computer; install it, or score a saved report with --tool-report", t.Terms().Title)
	}
	version := ""
	if b, err := exec.CommandContext(ctx, bin, sp.version...).CombinedOutput(); err == nil {
		version = versionRe.FindString(string(b))
	}
	dir, err := os.MkdirTemp(o.Work, "kestiro-bench-tool-")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "report.json")
	cmd := exec.CommandContext(ctx, bin, append(sp.args(o.root(), out), t.Args...)...)
	cmd.Env = append(minimalEnv(), "SEMGREP_SEND_METRICS=off")
	if sp.here {
		cmd.Dir = o.root()
	}
	var msg bytes.Buffer
	cmd.Stderr = &limited{b: &msg, left: 4096}
	runErr := cmd.Run()
	if ctx.Err() != nil {
		return nil, "", ctx.Err()
	}
	// Scanners end with an error code when they found something, so only a
	// missing report is a failure.
	b, err := os.ReadFile(out)
	if err != nil {
		if runErr == nil {
			runErr = errors.New("it wrote no report")
		}
		return nil, "", fmt.Errorf("%s did not finish: %v: %s", t.Terms().Title, runErr, strings.TrimSpace(msg.String()))
	}
	f, err := o.readReport(b)
	return f, version, err
}

var versionRe = regexp.MustCompile(`\d+\.\d+(?:\.\d+)?`)

// limited keeps the first bytes of a program's messages.
type limited struct {
	b    *bytes.Buffer
	left int
}

func (l *limited) Write(p []byte) (int, error) {
	n := min(l.left, len(p))
	l.b.Write(p[:n])
	l.left -= n
	return len(p), nil
}

// readReport reads a SARIF report, or the JSON report of Bandit.
func (o CodeOptions) readReport(b []byte) (flags, error) {
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver     sarifPart   `json:"driver"`
				Extensions []sarifPart `json:"extensions"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Rule   struct {
					ID string `json:"id"`
				} `json:"rule"`
				sarifTags
				Locations []struct {
					Physical struct {
						Artifact struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
		// Bandit
		Results []struct {
			File string `json:"filename"`
			CWE  struct {
				ID int `json:"id"`
			} `json:"issue_cwe"`
		} `json:"results"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("it is not SARIF or JSON: %w", err)
	}
	if doc.Runs == nil && doc.Results == nil {
		return nil, errors.New("it holds no results in a known form")
	}
	f := flags{}
	for _, r := range doc.Results {
		f.add(o.key(r.File), r.CWE.ID)
	}
	for _, run := range doc.Runs {
		rules := map[string][]int{}
		for _, p := range append([]sarifPart{run.Tool.Driver}, run.Tool.Extensions...) {
			for _, r := range p.Rules {
				rules[r.ID] = r.cwes()
			}
		}
		for _, r := range run.Results {
			id := r.RuleID
			if id == "" {
				id = r.Rule.ID
			}
			for _, l := range r.Locations {
				k := o.key(strings.TrimPrefix(l.Physical.Artifact.URI, "file://"))
				for _, c := range append(r.cwes(), rules[id]...) {
					f.add(k, c)
				}
			}
		}
	}
	return f, nil
}

type sarifPart struct {
	Rules []struct {
		ID string `json:"id"`
		sarifTags
	} `json:"rules"`
}

type sarifTags struct {
	Properties    map[string]any `json:"properties"`
	Relationships []struct {
		Target struct {
			ID string `json:"id"`
		} `json:"target"`
	} `json:"relationships"`
}

func (t sarifTags) cwes() []int {
	var out []int
	take := func(v any) {
		for _, m := range cweRe.FindAllStringSubmatch(fmt.Sprint(v), -1) {
			n, _ := strconv.Atoi(m[1])
			out = append(out, n)
		}
	}
	take(t.Properties["tags"])
	for _, k := range []string{"cwe", "kestiro/cwe"} {
		take("cwe-" + fmt.Sprint(t.Properties[k]))
		take(t.Properties[k])
	}
	for _, r := range t.Relationships {
		if s := strings.TrimPrefix(strings.ToUpper(r.Target.ID), "CWE-"); s != "" {
			if n, err := strconv.Atoi(s); err == nil {
				out = append(out, n)
			}
		}
	}
	return out
}

// caseFiles finds the file of every case.
func (o CodeOptions) caseFiles(cases []CodeCase) (map[string]string, error) {
	out := map[string]string{}
	if o.Suite != "owasp" {
		for _, c := range cases {
			out[c.ID] = filepath.Join(o.Path, filepath.FromSlash(c.File))
		}
		return out, nil
	}
	want := map[string]bool{}
	for _, c := range cases {
		want[c.ID] = true
	}
	err := filepath.WalkDir(o.root(), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch filepath.Ext(p) {
		case ".java", ".py":
			if id := strings.TrimSuffix(d.Name(), filepath.Ext(p)); !d.IsDir() && want[id] {
				out[id] = p
			}
		}
		return nil
	})
	if err == nil && len(out) < len(cases) {
		err = core.Usage("the code of %d of %d cases is missing in %s", len(cases)-len(out), len(cases), o.root())
	}
	return out, err
}
