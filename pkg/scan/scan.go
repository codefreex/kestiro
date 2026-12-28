// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package scan is Kestiro's static scanner (03 DET-001 to DET-011, DET-014
// to DET-016, DET-019 to DET-024; 04 §5.1). It looks for:
//
//   - secrets: provider key formats (reusing pkg/redact), entropy, optional git history;
//   - deps: vulnerable, malicious, invented, brand-new and look-alike packages from lockfiles and install
//     commands (OSV, with an offline cache), system packages of unpacked container images, and the plugins,
//     themes and modules of WordPress, Drupal and Joomla;
//   - code: injection, unsafe execution, SSRF, path traversal, deserialization, weak crypto,
//     disabled TLS checks, JWT and CORS mistakes in JavaScript/TypeScript, Python, Go, PHP, Java, Ruby, C#, Kotlin, Rust, C and C++;
//   - access: who may do what: missing sign-in, role and ownership checks, fields and prices
//     the caller can choose, unsafe uploads, forged requests, weak password resets, race
//     conditions, unsigned webhooks and open row rules (package access);
//   - config: Dockerfile, Compose, Kubernetes, Helm charts and Kustomize overlays as they come out,
//     Terraform, CloudFormation, CDK, Bicep, ARM and Pulumi, Ansible, nginx, Apache and committed .env files;
//   - ci: GitHub Actions, GitLab CI, Azure Pipelines, CircleCI, Bitbucket Pipelines and Jenkins;
//   - ai: model output reaching code execution, prompt construction from user input, agent tools
//     without an allowlist, and unsafe model files (pickle, Keras Lambda, ONNX, GGUF templates);
//   - mcp: the code of tool servers for agents: what the arguments of a tool reach, servers open to
//     everybody, and instructions hidden in descriptions;
//   - frontend: DOM XSS sinks and secrets shipped in bundles;
//   - cms: WordPress and Shopify theme or app mistakes.
//
// Static results are leads or likely findings; this package never marks a
// finding as confirmed (DET-020). Results are stored through pkg/findings.
package scan

import (
	"context"
	"fmt"
	"io/fs"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/safegit"
	"github.com/codefreex/kestiro/pkg/scan/access"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// Options configure a scan.
type Options struct {
	// Root is the project folder on disk. Git, model review and caches use it.
	Root string
	// FS replaces os.DirFS(Root); tests use fstest.MapFS.
	FS fs.FS
	// Kinds to run; empty means all.
	Kinds []Kind
	// Files limits the scan to these forward-slash relative paths (--diff,
	// watch). Nil scans everything.
	Files []string
	// Rest are all files of the project when Files are the changed ones and
	// what they import (--diff). Those outside Files are not checked; they
	// are only read to follow untrusted input into the changed files, named
	// in Changed, and out of them.
	Rest    []File
	Changed []string
	// Open is a file whose text comes from an editor. The rest of the project
	// is read from disk as context, and only findings in this file are
	// returned. Without Root and FS the file is checked by itself. Files is
	// not used then.
	Open *OpenFile
	// Library also treats the arguments of public Java methods as untrusted.
	Library bool
	// GitHistory also searches past commits for secrets.
	GitHistory bool
	// HistoryDepth bounds how many commits are read (default 500).
	HistoryDepth int
	// Offline uses only the local advisory cache.
	Offline bool
	// CacheDir holds the advisory cache (default ~/.kestiro/cache/osv).
	CacheDir string
	// HTTPClient for advisory lookups.
	HTTPClient *http.Client
	// Advisories replaces the OSV client (tests).
	Advisories deps.Source
	// Sites replaces the lists for WordPress, Drupal and Joomla parts (tests).
	Sites deps.CMSSource
	// Registry answers whether package names exist. Nil asks the public
	// registries, unless Advisories is set.
	Registry deps.Registry
	// Scope removes out-of-scope findings.
	Scope *Scope
	// InOrder runs the checks one after another in the order of Kinds,
	// instead of side by side.
	InOrder bool
	// Progress receives short status lines.
	Progress func(string)

	keepAll bool // tests: skip de-duplication
}

// Result is what a scan found.
type Result struct {
	Hits         []Hit          `json:"findings"`
	Files        int            `json:"files"`
	FilesSkipped int            `json:"files_skipped"`
	Kinds        []Kind         `json:"kinds"`
	Packages     []deps.Package `json:"packages,omitempty"`
	// Routes are the addresses and actions the project answers to, with the
	// checks in front of them (see access.Route).
	Routes []access.Route `json:"routes,omitempty"`
	// Records are the stored records those routes use, for the model review.
	Records []access.Record `json:"-"`
	// Unchecked counts packages whose advisories could not be looked up.
	Unchecked int `json:"packages_unchecked,omitempty"`
	// Later are those of Unchecked that were left for the next scan, because
	// one scan asks a list only so many questions.
	Later int `json:"packages_left_for_later,omitempty"`
	// Open lists the files with packages that were not checked, because no
	// exact version is written down.
	Open        []deps.Open   `json:"dependencies_not_checked,omitempty"`
	OutOfScope  int           `json:"out_of_scope,omitempty"`
	Notes       []string      `json:"notes,omitempty"`
	Duration    time.Duration `json:"duration_ns"`
	FileList    []File        `json:"-"`
	CoveragePct float64       `json:"coverage_pct"`
	// Partial is true when the scan stopped early (for example it was
	// cancelled). Hits found so far are still in the result.
	Partial bool `json:"partial,omitempty"`
	// Failed names the checks that ended with an internal error. What they
	// would have found is missing.
	Failed []string `json:"-"`
}

// runCtx is shared by the analyzers of one scan.
type runCtx struct {
	ctx   context.Context
	opts  *Options
	root  string
	src   *source
	files []File
	kinds map[Kind]bool
	open  string // the only file that findings are wanted for, when not empty
	near  []File // with a quick look at open: it and what it imports

	mu         sync.Mutex
	secretSeen map[string]bool
	notes      []string
	packages   []deps.Package
	routes     []access.Route
	records    []access.Record
	unchecked  int
	later      int         // of unchecked, those left for the next scan
	gaps       []deps.Open // files with packages that were not checked
	failed     []string
	tracked    map[string]bool // nil when not a git repository
}

// reports is false for a file whose findings nobody asked for.
func (rc *runCtx) reports(rel string) bool { return rc.open == "" || rel == rc.open }

// followed are the files that data is followed through.
func (rc *runCtx) followed() []File {
	if rc.near != nil {
		return rc.near
	}
	return rc.files
}

func (rc *runCtx) noteSecret(h string) {
	rc.mu.Lock()
	rc.secretSeen[h] = true
	rc.mu.Unlock()
}

func (rc *runCtx) seenSecret(h string) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.secretSeen[h]
}

func (rc *runCtx) note(format string, a ...any) {
	rc.mu.Lock()
	rc.notes = append(rc.notes, fmt.Sprintf(format, a...))
	rc.mu.Unlock()
}

func (rc *runCtx) progress(format string, a ...any) {
	if rc.opts.Progress != nil {
		rc.opts.Progress(fmt.Sprintf(format, a...))
	}
}

// isTracked reports whether git tracks the file. Outside a git repository
// every file counts as tracked.
func (rc *runCtx) isTracked(rel string) bool {
	if rc.tracked == nil {
		return true
	}
	return rc.tracked[rel]
}

// analyzer is one family of checks. It runs when any of its kinds is
// selected; its hits are then filtered by kind.
type analyzer struct {
	name  string
	kinds []Kind
	run   func(*runCtx) []Hit
}

var analyzers = []analyzer{
	{"secrets", []Kind{KindSecrets, KindCode}, secretsAnalyzer},
	{"code", []Kind{KindCode, KindAI, KindFrontend, KindCMS}, codeAnalyzer},
	{"access", []Kind{KindCode, KindAI, KindFrontend, KindCMS}, accessAnalyzer},
	{"config", []Kind{KindConfig}, configAnalyzer},
	{"ci", []Kind{KindCI}, ciAnalyzer},
	{"model files", []Kind{KindAI}, modelFileAnalyzer},
	{"front-end bundles", []Kind{KindFrontend}, bundleAnalyzer},
	{"page templates", []Kind{KindFrontend}, templateAnalyzer},
	{"file checks", []Kind{KindAI, KindCMS, KindFrontend}, fileRuleAnalyzer},
	{"dependencies", []Kind{KindDeps}, depsAnalyzer},
	{"agent tools", []Kind{KindMCP}, toolServerAnalyzer},
}

// inOrder sorts the analyzers by the first of their kinds in o.Kinds.
func inOrder(as []analyzer, o Options) []analyzer {
	if !o.InOrder {
		return as
	}
	at := func(a analyzer) int {
		for i, k := range o.Kinds {
			if slices.Contains(a.kinds, k) {
				return i
			}
		}
		return len(o.Kinds)
	}
	out := slices.Clone(as)
	slices.SortStableFunc(out, func(a, b analyzer) int { return at(a) - at(b) })
	return out
}

// Run scans the project.
func Run(ctx context.Context, o Options) (*Result, error) {
	start := time.Now()
	if o.Open != nil && !fs.ValidPath(o.Open.Path) {
		return nil, fmt.Errorf("%s is not a file in the project", o.Open.Path)
	}
	if o.FS == nil && (o.Open == nil || o.Root != "") {
		if o.Root == "" {
			return nil, fmt.Errorf("no project folder to scan")
		}
		fi, err := os.Stat(o.Root)
		if err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("the project folder %s does not exist", o.Root)
		}
		o.FS = os.DirFS(o.Root)
	}
	if len(o.Kinds) == 0 {
		o.Kinds = append([]Kind(nil), AllKinds...)
	}
	open := ""
	if o.Open != nil {
		v := newOverlay(o.FS, o.Open)
		o.FS, o.Files, open = v, nil, v.name
	}
	var include map[string]bool
	if o.Files != nil {
		include = map[string]bool{}
		for _, f := range o.Files {
			include[filepath.ToSlash(filepath.Clean(f))] = true
		}
	}
	files, skipped, err := walk(ctx, o.FS, include)
	if err != nil {
		if ctx.Err() != nil {
			return &Result{Partial: true, Kinds: o.Kinds, Notes: []string{"The scan was interrupted before files were listed."}, Duration: time.Since(start)}, nil
		}
		return nil, fmt.Errorf("list project files: %w", err)
	}
	rc := &runCtx{ctx: ctx, opts: &o, root: o.Root, src: newSource(o.FS), files: files, kinds: map[Kind]bool{}, secretSeen: map[string]bool{}, open: open}
	if open != "" && o.Open.Quick {
		near := WithRelated(o.FS, files, []string{open})
		rc.near = slices.DeleteFunc(slices.Clone(files), func(f File) bool { return !slices.Contains(near, f.Rel) })
	}
	for _, k := range o.Kinds {
		rc.kinds[k] = true
	}
	if o.Root != "" {
		rc.tracked = gitTracked(ctx, o.Root)
	}

	var mu sync.Mutex
	var hits []Hit
	var wg sync.WaitGroup
	for _, a := range inOrder(analyzers, o) {
		want := false
		for _, k := range a.kinds {
			if rc.kinds[k] {
				want = true
			}
		}
		if !want {
			continue
		}
		wg.Add(1)
		run := func(f func(analyzer)) { go f(a) }
		if o.InOrder {
			run = func(f func(analyzer)) { f(a) }
		}
		run(func(a analyzer) {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					rc.note("The %s checks stopped early because of an internal error: %v", a.name, r)
					rc.mu.Lock()
					rc.failed = append(rc.failed, a.name)
					rc.mu.Unlock()
				}
			}()
			rc.progress("Checking %s", a.name)
			hs := a.run(rc)
			mu.Lock()
			hits = append(hits, hs...)
			mu.Unlock()
		})
	}
	wg.Wait()
	interrupted := ctx.Err() != nil
	// Git history runs after the working tree so known secrets are skipped.
	if !interrupted && rc.kinds[KindSecrets] && o.GitHistory && o.Root != "" && open == "" {
		rc.progress("Searching git history for secrets")
		hits = append(hits, gitHistorySecrets(rc)...)
	}
	if rc.kinds[KindMCP] && len(o.Kinds) < len(AllKinds) {
		rc.note("This scan checked the code of agent tool servers. The servers that are set up on this computer are checked by kestiro mcp audit.")
	}

	var kept []Hit
	outOfScope := 0
	for _, h := range hits {
		h.finish()
		if !rc.kinds[h.Kind] || !rc.reports(h.File) {
			continue
		}
		if o.Scope != nil && o.Scope.Excludes(&h) {
			outOfScope++
			continue
		}
		kept = append(kept, h)
	}
	if !o.keepAll {
		kept = dedupe(followedOnce(kept))
	}
	res := &Result{
		Hits: kept, Files: len(files), FilesSkipped: skipped, Kinds: o.Kinds, Packages: rc.packages, Routes: rc.routes, Records: rc.records,
		Unchecked: rc.unchecked, Later: rc.later, Open: rc.gaps, OutOfScope: outOfScope, Notes: rc.notes, Duration: time.Since(start), FileList: files, Failed: rc.failed,
	}
	if interrupted {
		res.Partial = true
		res.Notes = append(res.Notes, "The scan was interrupted; findings found so far are kept.")
	}
	sort.Strings(res.Notes)
	res.CoveragePct = 100
	if total := len(files) + skipped; total > 0 && skipped > 0 {
		res.CoveragePct = float64(len(files)) * 100 / float64(total)
	}
	if rc.kinds[KindDeps] {
		res.CoveragePct = lessPackages(res)
	}
	return res, nil
}

// lessPackages lowers the coverage by the packages that were not checked: the
// dependencies count for one of the kinds of the scan. The packages that
// unknown packages bring in cannot be counted, so 99 is the most then.
func lessPackages(res *Result) float64 {
	known, missing := map[string]bool{}, res.Unchecked+deps.Project{Open: res.Open}.Unchecked()
	for _, p := range res.Packages {
		if p.Version != "" {
			known[p.Key()] = true
		}
	}
	if missing == 0 && len(res.Open) == 0 {
		return res.CoveragePct
	}
	share := 0.0
	if all := len(known) + missing - res.Unchecked; all > 0 {
		share = float64(max(all-missing, 0)) / float64(all)
	}
	n := float64(len(res.Kinds))
	return math.Min(99, res.CoveragePct*(n-1+share)/n)
}

// gitTracked lists files git tracks, or nil when root is not a repository.
func gitTracked(ctx context.Context, root string) map[string]bool {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := safegit.Output(cctx, root, nil, "ls-files", "-z", "--cached", "--full-name")
	if err != nil {
		return nil
	}
	// --full-name gives paths from the repository top; make them relative
	// to root when root is a sub-folder.
	prefix := ""
	if p, err := safegit.Text(cctx, root, "rev-parse", "--show-prefix"); err == nil {
		prefix = p
	}
	m := map[string]bool{}
	for _, f := range strings.Split(string(out), "\x00") {
		if f == "" {
			continue
		}
		if prefix != "" {
			if !strings.HasPrefix(f, prefix) {
				continue
			}
			f = strings.TrimPrefix(f, prefix)
		}
		m[f] = true
	}
	return m
}

// ListFiles lists the files a scan of fsys would look at.
func ListFiles(ctx context.Context, fsys fs.FS) ([]File, error) {
	files, _, err := walk(ctx, fsys, nil)
	return files, err
}
