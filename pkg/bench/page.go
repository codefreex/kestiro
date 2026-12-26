// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package bench

import (
	"bytes"
	"crypto/ed25519"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
)

// The results page (BEN-007) is made from signed result folders and nothing
// else. Anybody with the folders and the public key can make it again and
// gets the same bytes, so no number on it can be typed in by hand. Every
// version keeps what the version before it showed: a result that got worse
// stays visible, and a result can only be withdrawn with a reason.

// PageFormat names the form of page.json.
const PageFormat = "https://kestiro.io/benchmark-page/v1"

const pageFile = "page.json"

// Page is one version of the results page.
type Page struct {
	Format  string    `json:"format"`
	Version int       `json:"version"`
	MadeAt  time.Time `json:"made_at"`
	// Before is the digest of the page.json this version replaces.
	Before string `json:"replaces,omitempty"`
	// Results is the way from the page to the folder with the results.
	Results   string      `json:"results"`
	Suites    []PageSuite `json:"suites"`
	Withdrawn []Withdrawn `json:"withdrawn,omitempty"`
	NotRun    []Suite     `json:"not_run"`
}

// PageSuite is one suite with one configuration.
type PageSuite struct {
	Suite string `json:"suite"`
	Title string `json:"title"`
	// Setup are the options in words, for example "database postgres".
	Setup   string       `json:"setup,omitempty"`
	PinHash string       `json:"pin_hash"`
	Systems []PageSystem `json:"systems"`
	// Withheld are measured systems whose terms do not allow publishing.
	Withheld []Withheld `json:"withheld,omitempty"`
	// History has every result of Kestiro, oldest first.
	History []PagePoint `json:"history"`
	Notes   []string    `json:"notes,omitempty"`
}

// PageSystem is one row.
type PageSystem struct {
	Label   string   `json:"label"`
	Kind    string   `json:"kind"`
	Folder  string   `json:"folder"`
	Digest  string   `json:"digest"`
	Metrics []Metric `json:"metrics"`
	Note    string   `json:"note,omitempty"`
	model   string
}

// Withheld is a system that is not shown, and why.
type Withheld struct {
	Name string `json:"name"`
	Why  string `json:"why"`
}

// PagePoint is one result in the history.
type PagePoint struct {
	Date    time.Time `json:"date"`
	Kestiro string    `json:"kestiro_version"`
	Folder  string    `json:"folder"`
	Digest  string    `json:"digest"`
	Main    Metric    `json:"main"`
	// Worse names every number that got worse than in the result before.
	Worse []string `json:"worse,omitempty"`
}

// Withdrawn is a result that an earlier version showed and this one does
// not.
type Withdrawn struct {
	Digest string `json:"digest"`
	Reason string `json:"reason"`
	Date   string `json:"date"`
}

// PageOptions are the inputs of a page.
type PageOptions struct {
	// Results is searched for result folders.
	Results string
	// Link is the way from the page to that folder, for its links.
	Link        string
	Trusted     []ed25519.PublicKey
	Permissions []Permission
	Withdrawn   []Withdrawn
	// Before is the last version, nil for the first.
	Before *Page
	// BeforeDigest is the digest of its file.
	BeforeDigest string
	Now          time.Time
	// made is set for the check of a finished page: results that did not
	// exist when it was made are not part of it.
	made time.Time
}

// digests are all results a page shows.
func (p *Page) digests() []string {
	var out []string
	for _, s := range p.Suites {
		for _, h := range s.History {
			out = append(out, h.Digest)
		}
		for _, x := range s.Systems {
			out = append(out, x.Digest)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Digest completes a digest that was shortened to its first letters, as
// messages show it. It returns the text as it is when no result, or more
// than one, begins with it.
func (p *Page) Digest(s string) string {
	var hit []string
	for _, d := range p.digests() {
		if len(s) >= 8 && strings.HasPrefix(d, s) {
			hit = append(hit, d)
		}
	}
	if len(hit) != 1 {
		return s
	}
	return hit[0]
}

// BuildPage makes a page from the signed results in a folder.
func BuildPage(o PageOptions) (*Page, error) {
	var all []*Opened
	var seen []string // digests, also of withdrawn results
	err := filepath.WalkDir(o.Results, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Name() != resultFile {
			return nil
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(p), evidence.EnvelopeFile)); errors.Is(err, fs.ErrNotExist) {
			return nil // an unsigned file is not a published result
		}
		r, err := Open(filepath.Dir(p), o.Trusted)
		if err != nil {
			return err
		}
		if !o.made.IsZero() && !r.Report.FinishedAt.Before(o.made.Add(time.Second)) {
			return nil
		}
		seen = append(seen, r.Digest)
		if r.Dir, err = filepath.Rel(o.Results, r.Dir); err != nil {
			return err
		}
		r.Dir = filepath.ToSlash(r.Dir)
		if slices.ContainsFunc(o.Withdrawn, func(w Withdrawn) bool { return w.Digest == r.Digest }) {
			return nil
		}
		if !r.Good() {
			return core.Refused("%s cannot be published: signature %s. %s", r.Dir, r.Signature, strings.Join(r.Problems, ". "))
		}
		if m := r.Report.Missing(); len(m) > 0 {
			return core.Refused("%s cannot be published: %s", r.Dir, strings.Join(m, ", "))
		}
		all = append(all, r)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, core.Usage("%s holds no signed results", o.Results)
	}
	for _, w := range o.Withdrawn {
		if w.Reason == "" || w.Date == "" {
			return nil, core.Usage("a withdrawn result needs a reason and a date")
		}
		if o.made.IsZero() && !slices.Contains(seen, w.Digest) && (o.Before == nil ||
			!slices.Contains(o.Before.digests(), w.Digest) && !slices.ContainsFunc(o.Before.Withdrawn, func(x Withdrawn) bool { return x.Digest == w.Digest })) {
			return nil, core.Usage("no result has the digest %s, so it cannot be withdrawn", w.Digest)
		}
	}
	slices.SortStableFunc(all, func(a, b *Opened) int {
		if c := a.Report.FinishedAt.Compare(b.Report.FinishedAt); c != 0 {
			return c
		}
		return strings.Compare(a.Dir, b.Dir)
	})
	p := &Page{Format: PageFormat, Version: 1, MadeAt: o.Now.UTC().Truncate(time.Second), Withdrawn: o.Withdrawn, Results: o.Link}
	if o.Before != nil {
		p.Version, p.Before = o.Before.Version+1, o.BeforeDigest
	}
	for _, name := range suiteNames() {
		var pins []string
		by := map[string][]*Opened{}
		for _, r := range all {
			if r.Report.Suite != name {
				continue
			}
			h := r.Report.Pin.Hash()
			if by[h] == nil {
				pins = append(pins, h)
			}
			by[h] = append(by[h], r)
		}
		for _, h := range pins {
			s := pageSuite(by[h], o.Permissions)
			if alone := s.alone(); alone != "" {
				return nil, core.Refused("%s: the result of %s cannot be published without a baseline, and the only one must be left out. %s Add another baseline, or write the decision of a person down", s.Title, alone, s.Withheld[0].Why)
			}
			p.Suites = append(p.Suites, s)
		}
	}
	for _, s := range Suites {
		if !slices.ContainsFunc(p.Suites, func(x PageSuite) bool { return x.Suite == s.Name }) {
			p.NotRun = append(p.NotRun, s)
		}
	}
	if o.Before != nil {
		now := p.digests()
		for _, d := range o.Before.digests() {
			if !slices.Contains(now, d) && !slices.ContainsFunc(o.Withdrawn, func(w Withdrawn) bool { return w.Digest == d }) {
				return nil, core.Refused("the last version showed the result %s, which is missing now. Put the folder back, or withdraw the result with a reason", short(d))
			}
		}
	}
	return p, nil
}

func suiteNames() []string {
	out := make([]string, len(Suites))
	for i, s := range Suites {
		out[i] = s.Name
	}
	return out
}

func pageSuite(rs []*Opened, ps []Permission) PageSuite {
	last := rs[len(rs)-1].Report
	out := PageSuite{Suite: last.Suite, Title: last.Title, PinHash: last.Pin.Hash()}
	var setup []string
	for k, v := range last.Pin.Options {
		setup = append(setup, strings.ReplaceAll(k, "_", " ")+" "+v)
	}
	slices.Sort(setup)
	if last.Pin.Model != "" && last.Pin.Model != "none" {
		setup = append(setup, "model "+last.Pin.Model)
	}
	out.Setup = strings.Join(setup, ", ")

	// Every system once, with its newest result.
	type row struct {
		s System
		r *Opened
	}
	var rows []row
	var before *System
	for _, r := range rs {
		for _, s := range r.Report.Systems {
			i := slices.IndexFunc(rows, func(x row) bool { return sameSystem(x.s, s) })
			if i < 0 {
				rows = append(rows, row{s, r})
			} else {
				rows[i] = row{s, r}
			}
			if s.Kind != KindKestiro || s.Model != "" && slices.ContainsFunc(r.Report.Systems, func(x System) bool { return x.Kind == KindKestiro && x.Model == "" }) {
				continue
			}
			pt := PagePoint{Date: r.Report.FinishedAt, Kestiro: r.Report.Machine.Kestiro, Folder: r.Dir, Digest: r.Digest, Worse: worse(before, s)}
			if i := slices.IndexFunc(s.Metrics, func(m Metric) bool { return m.Main }); i >= 0 {
				pt.Main = s.Metrics[i]
			}
			out.History = append(out.History, pt)
			before = &s
		}
		for _, n := range r.Report.Notes {
			if r.Report == last && !slices.Contains(out.Notes, n) {
				out.Notes = append(out.Notes, n)
			}
		}
	}
	for _, x := range rows {
		if ok, why := MayPublish(x.s, ps); !ok {
			out.Withheld = append(out.Withheld, Withheld{x.s.Name, why})
			continue
		}
		out.Systems = append(out.Systems, PageSystem{Label: x.s.Label(), Kind: x.s.Kind, Folder: x.r.Dir, Digest: x.r.Digest, Metrics: x.s.Metrics, Note: x.s.Note, model: x.s.Model})
	}
	// Best first; the losses of Kestiro stay where they belong.
	slices.SortStableFunc(out.Systems, func(a, b PageSystem) int { return compareMain(b.Metrics, a.Metrics) })
	return out
}

// alone names a system on the page whose baselines all had to be left out.
func (s PageSuite) alone() string {
	for _, x := range s.Systems {
		if len(s.Withheld) > 0 && x.Kind != KindBaseline && !slices.ContainsFunc(s.Systems, func(b PageSystem) bool { return b.Kind == KindBaseline && (x.model == "" || b.model == x.model) }) {
			return x.Label
		}
	}
	return ""
}

func mainPoints(ms []Metric) float64 {
	for _, m := range ms {
		if m.Main {
			p, _ := m.Points()
			if m.Better == "lower" {
				return -p
			}
			return p
		}
	}
	return 0
}

func compareMain(a, b []Metric) int {
	x, y := mainPoints(a), mainPoints(b)
	switch {
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

// worse lists the numbers that got worse. Times are left out: they depend
// on the machine.
func worse(before *System, now System) []string {
	if before == nil {
		return nil
	}
	var out []string
	for _, m := range now.Metrics {
		b, ok := before.Metric(m.ID)
		if !ok || m.Unit == "ms" {
			continue
		}
		x, y := b.Value, m.Value
		if p, ok := b.Points(); ok {
			q, _ := m.Points()
			x, y = p, q
		}
		if m.Better == "lower" {
			x, y = -x, -y
		}
		if y < x-1e-9 {
			out = append(out, fmt.Sprintf("%s: %s, was %s", m.Name, m.Text(), b.Text()))
		}
	}
	return out
}

// Main is the main number in words.
func (s PageSystem) Main() string {
	for _, m := range s.Metrics {
		if m.Main {
			return m.Text()
		}
	}
	return ""
}

// Markdown is the page as text.
func (p *Page) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Benchmark results, version %d\n\nMade on %s from signed result folders with `kestiro bench page`. Check it with\n`kestiro bench page --check`.\n", p.Version, p.MadeAt.Format("2 January 2006"))
	for _, s := range p.Suites {
		fmt.Fprintf(&b, "\n## %s\n\n", s.Title)
		if s.Setup != "" {
			fmt.Fprintf(&b, "%s. ", upper(s.Setup))
		}
		fmt.Fprintf(&b, "Configuration %s.\n\n", short(s.PinHash))
		rep := Report{Systems: make([]System, len(s.Systems))}
		for i, x := range s.Systems {
			rep.Systems[i] = System{Name: fmt.Sprintf("%s ([files](%s/%s))", x.Label, p.Results, x.Folder), Metrics: x.Metrics}
		}
		b.WriteString(rep.table())
		for _, w := range s.Withheld {
			fmt.Fprintf(&b, "\nMeasured but not shown: %s. %s\n", w.Name, w.Why)
		}
		for _, n := range s.Notes {
			fmt.Fprintf(&b, "\n%s\n", n)
		}
		if len(s.History) > 1 {
			b.WriteString("\n| Date | Kestiro | " + s.History[0].Main.Name + " | Worse than before |\n| --- | --- | --- | --- |\n")
			for _, h := range s.History {
				w := "No"
				if len(h.Worse) > 0 {
					w = strings.Join(h.Worse, "; ")
				}
				fmt.Fprintf(&b, "| %s | [%s](%s/%s) | %s | %s |\n", h.Date.Format("2 January 2006"), h.Kestiro, p.Results, h.Folder, h.Main.Text(), cell(w))
			}
		}
	}
	if len(p.NotRun) > 0 {
		b.WriteString("\n## Not run\n\n| Suite | What it measures | What is missing |\n| --- | --- | --- |\n")
		for _, s := range p.NotRun {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", s.Title, s.Measures, upper(s.Needs))
		}
	}
	for i, w := range p.Withdrawn {
		if i == 0 {
			b.WriteString("\n## Withdrawn results\n\n")
		}
		fmt.Fprintf(&b, "- %s, %s: %s\n", short(w.Digest), w.Date, w.Reason)
	}
	return b.String()
}

func upper(s string) string {
	if s == "" {
		return "A signed result"
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

//go:embed data/page.html
var pageHTML string

var pageTemplate = template.Must(template.New("page").Funcs(template.FuncMap{
	"date":  func(t time.Time) string { return t.Format("2 January 2006") },
	"short": short, "upper": upper, "join": func(s []string) string { return strings.Join(s, "; ") },
	"width": func(m Metric) string {
		p, ok := m.Points()
		if !ok {
			return "0"
		}
		return fmt.Sprintf("%.1f", max(0, min(100, p)))
	},
	"main": func(ms []Metric) Metric {
		for _, m := range ms {
			if m.Main {
				return m
			}
		}
		return Metric{}
	},
}).Parse(pageHTML))

// HTML is the page for a browser. It loads nothing from other places.
func (p *Page) HTML() ([]byte, error) {
	var b bytes.Buffer
	err := pageTemplate.Execute(&b, p)
	return b.Bytes(), err
}

func (p *Page) files() (map[string][]byte, error) {
	j, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	h, err := p.HTML()
	if err != nil {
		return nil, err
	}
	return map[string][]byte{pageFile: j, "index.html": h, "results.md": []byte(p.Markdown())}, nil
}

// SavePage writes a version to a new folder and signs it.
func SavePage(dir string, p *Page, s *evidence.Signer) error {
	if ents, err := os.ReadDir(dir); err == nil && len(ents) > 0 {
		return core.Usage("%s is not empty; choose a new folder for this version", dir)
	}
	fs, err := p.files()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for name, b := range fs {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			return err
		}
	}
	_, err = evidence.Bundle(dir, evidence.Predicate{Tool: "kestiro", ToolVersion: core.Version, Kind: "benchmark-page", Counts: map[string]int{"suites": len(p.Suites), "version": p.Version}}, s)
	return err
}

// LoadPage reads page.json and returns it with its digest.
func LoadPage(dir string) (*Page, string, error) {
	b, err := os.ReadFile(filepath.Join(dir, pageFile))
	if err != nil {
		return nil, "", core.Usage("%s holds no results page: %v", dir, err)
	}
	var p Page
	if err := json.Unmarshal(b, &p); err != nil || p.Format != PageFormat {
		return nil, "", core.Usage("%s in %s is damaged", pageFile, dir)
	}
	return &p, hash(b), nil
}

// CheckPage makes the page again from the signed results and compares every
// byte. The problems are empty when the page can be relied on.
func CheckPage(dir string, o PageOptions) (*Page, []string, error) {
	p, _, err := LoadPage(dir)
	if err != nil {
		return nil, nil, err
	}
	var problems []string
	if v := evidence.Verify(dir, o.Trusted); v.Result != evidence.Valid {
		problems = append(problems, "the signature of the page is "+v.Result.String()+": "+strings.Join(v.Reasons, "; "))
	}
	// A result that was made after this version is not a mistake of it. An
	// older one that the page does not show is.
	o.Withdrawn, o.Now, o.Link, o.made = p.Withdrawn, p.MadeAt, p.Results, p.MadeAt
	fresh, err := BuildPage(o)
	if err != nil {
		return p, append(problems, err.Error()), nil
	}
	fresh.Version, fresh.Before = p.Version, p.Before
	want, err := fresh.files()
	if err != nil {
		return nil, nil, err
	}
	for _, name := range []string{pageFile, "results.md", "index.html"} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			problems = append(problems, name+" is missing")
		} else if !bytes.Equal(got, want[name]) {
			problems = append(problems, name+" does not follow from the signed results")
		}
	}
	return p, problems, nil
}
