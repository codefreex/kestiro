// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package profile holds named sets of scan settings (CMP-003): which checks
// run, in which order and depth, for how much money, and what the model
// review should look at. A team keeps its own as files in the repository;
// the command line, CI and the console read the same file and get the same
// plan from it.
package profile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/safegit"
	"github.com/codefreex/kestiro/pkg/safeyaml"
	"github.com/codefreex/kestiro/pkg/scan"
)

// Dir is where a repository keeps its profiles.
const Dir = ".kestiro/profiles"

// Depths, from fast to thorough.
const (
	Quick    = "quick"
	Standard = "standard"
	Deep     = "deep"
)

// Profile is one named set of settings, as it stands in its file.
type Profile struct {
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
	// Checks run in this order; empty means every check.
	Checks []string `yaml:"checks,omitempty" json:"checks"`
	Depth  string   `yaml:"depth,omitempty" json:"depth"`
	// BudgetUSD caps what the model review and the proofs may cost.
	BudgetUSD *float64 `yaml:"budget_usd,omitempty" json:"budget_usd,omitempty"`
	// Exclude lists paths that are left out, such as "docs/**".
	Exclude []string `yaml:"exclude,omitempty" json:"exclude,omitempty"`
	// Instructions tell the model review what to look at first.
	Instructions string `yaml:"instructions,omitempty" json:"instructions,omitempty"`

	// Source is "built-in" or "project".
	Source string `yaml:"-" json:"source"`
	// File is the path in the repository, and Digest its SHA-256.
	File   string `yaml:"-" json:"file,omitempty"`
	Digest string `yaml:"-" json:"digest,omitempty"`
}

// Step is one part of a plan.
type Step struct {
	Check string `json:"check"`
	Name  string `json:"name"`
}

// Plan is what a profile makes a scan do. It is the same wherever the scan
// is started.
type Plan struct {
	Profile string `json:"profile"`
	Source  string `json:"source"`
	File    string `json:"file,omitempty"`
	Digest  string `json:"digest,omitempty"`
	Depth   string `json:"depth"`
	Steps   []Step `json:"steps"`
	// ModelReview: the code is also read by a model, at most ReviewFiles
	// files.
	ModelReview bool `json:"model_review"`
	ReviewFiles int  `json:"review_files,omitempty"`
	// HistoryCommits is how far back Git history is searched for keys.
	HistoryCommits int `json:"history_commits,omitempty"`
	// Prove tries to reproduce the serious findings after the checks.
	Prove        bool     `json:"prove"`
	BudgetUSD    *float64 `json:"budget_usd,omitempty"`
	Exclude      []string `json:"exclude,omitempty"`
	Instructions string   `json:"instructions,omitempty"`
}

func usd(v float64) *float64 { return &v }

// builtin are the profiles every project has.
var builtin = []Profile{
	{Name: "standard", Description: "Every check, the model review within the budget, and proof for the serious findings.", Depth: Standard},
	{Name: "quick", Description: "The built-in checks only: no model, no cost, done in seconds to minutes.", Depth: Quick},
	{Name: "deep", Description: "Every check, keys in the Git history, and a longer model review. For a release or a first look.", Depth: Deep, BudgetUSD: usd(20)},
	{Name: "pull-request", Description: "What a change can break, most important first, without waiting for proof.", Depth: Quick,
		Checks: []string{"secrets", "code", "deps", "ci", "config", "frontend", "ai"}},
	{Name: "supply-chain", Description: "Only what comes from outside: packages, build pipelines, images and keys.", Depth: Quick,
		Checks: []string{"deps", "ci", "secrets", "config"}},
	{Name: "ai-app", Description: "For apps with AI features: agent tools, prompts, model files and the code around them.", Depth: Standard,
		Checks: []string{"ai", "mcp", "code", "secrets", "deps"}, BudgetUSD: usd(10)},
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9\-]{0,39}$`)

// Validate checks a profile and fills in what it leaves out.
func (p *Profile) Validate() error {
	if !nameRe.MatchString(p.Name) {
		return core.Usage("a profile's name has 1 to 40 small letters, digits and dashes")
	}
	if p.Depth == "" {
		p.Depth = Standard
	}
	if p.Depth != Quick && p.Depth != Standard && p.Depth != Deep {
		return core.Usage("profile %s: depth is quick, standard or deep", p.Name)
	}
	if p.BudgetUSD != nil && (*p.BudgetUSD < 0 || *p.BudgetUSD > 100000) {
		return core.Usage("profile %s: budget_usd must be 0 or more", p.Name)
	}
	if len(p.Description) > 300 || len(p.Instructions) > 4000 || !utf8.ValidString(p.Instructions) {
		return core.Usage("profile %s: a description has at most 300 characters and instructions at most 4,000", p.Name)
	}
	if len(p.Exclude) > 200 {
		return core.Usage("profile %s: at most 200 paths can be left out", p.Name)
	}
	for _, e := range p.Exclude {
		if e == "" || len(e) > 300 || strings.HasPrefix(e, "/") || strings.Contains(e, "..") || strings.Contains(e, `\`) || !doublestarValid(e) {
			return core.Usage("profile %s: %q is not a path inside the project", p.Name, e)
		}
	}
	if len(p.Checks) == 0 {
		for _, k := range scan.AllKinds {
			p.Checks = append(p.Checks, string(k))
		}
	}
	seen := map[string]bool{}
	for i, c := range p.Checks {
		c = strings.ToLower(strings.TrimSpace(c))
		if _, err := scan.ParseKinds(c); err != nil || c == "" || strings.Contains(c, ",") {
			return core.Usage("profile %s: there is no check named %q", p.Name, c)
		}
		if seen[c] {
			return core.Usage("profile %s: the check %s is listed twice", p.Name, c)
		}
		seen[c] = true
		p.Checks[i] = c
	}
	return nil
}

func doublestarValid(p string) bool {
	_, err := path.Match(strings.ReplaceAll(p, "**", "*"), "x")
	return err == nil
}

// Plan works out what a scan with this profile does.
func (p *Profile) Plan() Plan {
	pl := Plan{Profile: p.Name, Source: p.Source, File: p.File, Digest: p.Digest, Depth: p.Depth, Steps: []Step{}, BudgetUSD: p.BudgetUSD,
		Exclude: p.Exclude, Instructions: p.Instructions}
	reads := false
	for _, c := range p.Checks {
		k := scan.Kind(c)
		pl.Steps = append(pl.Steps, Step{Check: c, Name: scan.KindText(k)})
		reads = reads || k == scan.KindCode || k == scan.KindAI || k == scan.KindFrontend || k == scan.KindCMS
	}
	switch p.Depth {
	case Standard:
		pl.ModelReview, pl.ReviewFiles, pl.Prove = reads, 300, true
	case Deep:
		pl.ModelReview, pl.ReviewFiles, pl.Prove = reads, 1000, true
		if hasCheck(p.Checks, string(scan.KindSecrets)) {
			pl.HistoryCommits = 5000
		}
	}
	if !pl.ModelReview {
		pl.ReviewFiles = 0
	}
	return pl
}

func hasCheck(cs []string, c string) bool {
	for _, x := range cs {
		if x == c {
			return true
		}
	}
	return false
}

// Kinds are the checks of the plan in order.
func (p Plan) Kinds() []scan.Kind {
	out := make([]scan.Kind, len(p.Steps))
	for i, s := range p.Steps {
		out[i] = scan.Kind(s.Check)
	}
	return out
}

// Text says in a few lines what the plan does.
func (p Plan) Text() string {
	var names []string
	for _, s := range p.Steps {
		names = append(names, s.Check)
	}
	from := "built in"
	if p.File != "" {
		from = p.File
	}
	b := fmt.Sprintf("Profile %s (%s): %s depth, checks in this order: %s.", p.Profile, from, p.Depth, strings.Join(names, ", "))
	if p.HistoryCommits > 0 {
		b += fmt.Sprintf(" Also the last %d commits.", p.HistoryCommits)
	}
	if !p.ModelReview {
		b += " No model review."
	}
	if len(p.Exclude) > 0 {
		b += " Left out: " + strings.Join(p.Exclude, ", ") + "."
	}
	return b
}

func parse(b []byte, name string) (*Profile, error) {
	if err := safeyaml.Check(b); err != nil {
		return nil, core.Usage("the profile %s cannot be read: %v", name, err)
	}
	var p Profile
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, core.Usage("the profile %s is empty", name)
		}
		return nil, core.Usage("the profile %s cannot be read: %v", name, strings.TrimPrefix(err.Error(), "yaml: "))
	}
	if p.Name == "" {
		p.Name = name
	}
	if p.Name != name {
		return nil, core.Usage("the profile in %s.yaml calls itself %q; the two names must be the same", name, p.Name)
	}
	p.Source, p.File = "project", path.Join(Dir, name+".yaml")
	h := sha256.Sum256(b)
	p.Digest = hex.EncodeToString(h[:])
	return &p, p.Validate()
}

// ErrNotFound means there is no profile with that name.
var ErrNotFound = errors.New("no such profile")

const maxSize = 64 << 10

// Load reads a profile by name. A project's own profile goes before a
// built-in one of the same name. With base, the project's profile is read as
// it stands in that Git commit: a change under review can then not alter how
// it is scanned.
func Load(ctx context.Context, root, name, base string) (*Profile, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !nameRe.MatchString(name) {
		return nil, core.Usage("a profile's name has 1 to 40 small letters, digits and dashes")
	}
	file := path.Join(Dir, name+".yaml")
	var b []byte
	var err error
	if base != "" {
		if strings.HasPrefix(base, "-") {
			return nil, core.Usage("%q is not a Git commit", base)
		}
		from := base
		if mb, e := safegit.Text(ctx, root, "merge-base", base, "HEAD"); e == nil && mb != "" {
			from = mb
		}
		if b, err = safegit.Output(ctx, root, nil, "show", from+":./"+file); err != nil {
			b = nil // not in that commit
			if _, e := os.Lstat(filepath.Join(root, filepath.FromSlash(file))); e == nil && find(name) == nil {
				return nil, core.Usage("the profile %s is new in this change, so it can be used only after it is merged", name)
			}
		}
	} else if b, err = readFile(root, file); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if len(b) > maxSize {
		return nil, core.Usage("the profile %s is larger than 64 KB", name)
	}
	if b != nil {
		return parse(b, name)
	}
	if p := find(name); p != nil {
		return p, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
}

func find(name string) *Profile {
	for _, b := range builtin {
		if b.Name == name {
			p := b
			p.Checks = append([]string(nil), b.Checks...)
			p.Source = "built-in"
			if err := p.Validate(); err != nil {
				panic(err)
			}
			return &p
		}
	}
	return nil
}

// readFile reads a small regular file of the repository; links are refused,
// because they could point outside it.
func readFile(root, file string) ([]byte, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	for d := file; d != "."; d = path.Dir(d) {
		fi, err := r.Lstat(filepath.FromSlash(d))
		if err != nil {
			return nil, err
		}
		if d == file && !fi.Mode().IsRegular() || fi.Mode()&fs.ModeSymlink != 0 {
			return nil, core.Usage("%s is not a plain file", file)
		}
	}
	f, err := r.Open(filepath.FromSlash(file))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxSize+1))
}

// List returns the profiles of a project: its own first, then the built-in
// ones. A file that cannot be used is named in the notes.
func List(ctx context.Context, root string) ([]Profile, []string, error) {
	var out []Profile
	var notes []string
	own := map[string]bool{}
	es, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(Dir)))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("read the profiles: %w", err)
	}
	for _, e := range es {
		name, ok := strings.CutSuffix(e.Name(), ".yaml")
		if !ok || e.IsDir() || len(out) >= 100 {
			continue
		}
		p, err := Load(ctx, root, name, "")
		if err != nil {
			notes = append(notes, e.Name()+": "+err.Error())
			continue
		}
		own[p.Name] = true
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	for _, b := range builtin {
		if !own[b.Name] {
			out = append(out, *find(b.Name))
		}
	}
	return out, notes, nil
}

// Save writes a project's own profile as a file in the repository.
func Save(root string, p Profile) (*Profile, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteString("# A Kestiro scan profile. Use it with: kestiro scan --profile " + p.Name + "\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(p); err != nil {
		return nil, fmt.Errorf("write the profile: %w", err)
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("open the project folder: %w", err)
	}
	defer r.Close()
	if err := r.MkdirAll(filepath.FromSlash(Dir), 0o755); err != nil {
		return nil, fmt.Errorf("make the profiles folder: %w", err)
	}
	file := filepath.FromSlash(path.Join(Dir, p.Name+".yaml"))
	if fi, err := r.Lstat(file); err == nil && !fi.Mode().IsRegular() {
		return nil, core.Usage("%s is not a plain file", file)
	}
	if err := r.WriteFile(file, buf.Bytes(), 0o644); err != nil {
		return nil, fmt.Errorf("write the profile: %w", err)
	}
	return parse(buf.Bytes(), p.Name)
}

// Delete removes a project's own profile.
func Delete(root, name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return fmt.Errorf("open the project folder: %w", err)
	}
	defer r.Close()
	err = r.Remove(filepath.FromSlash(path.Join(Dir, name+".yaml")))
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	return err
}
