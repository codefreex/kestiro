// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/safegit"
	"github.com/codefreex/kestiro/pkg/sbom"
)

// Research on open-source code happens on a local copy that Kestiro fetched
// itself, without any account. The code is read and tested on this computer
// only; nothing is sent to the project or to a running system.

// Copy states.
const (
	CopyFetching  = "fetching"
	CopyReady     = "ready"
	CopyScanning  = "scanning"
	CopyProving   = "proving"
	CopyFixing    = "fixing"
	CopyDone      = "done"
	CopyStopped   = "stopped"
	CopyFailed    = "failed"
	CopyForbidden = "not_allowed" // the project does not want this
)

// Limits of a copy.
const (
	maxCopyBytes = 2 << 30
	maxCopyFiles = 200_000
	cloneTimeout = 15 * time.Minute
	// DefaultProve is how many findings of a copy are tried, worst first.
	DefaultProve = 10
	// MostProve is how many a person can ask for.
	MostProve = 100
)

// Package is what the project is published as.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
}

// Held is a finding that does not become a report, and why.
type Held struct {
	Finding  string        `json:"finding"`
	Title    string        `json:"title"`
	Severity core.Severity `json:"severity"`
	Why      string        `json:"why"`
}

// Copy is a local copy of an open-source project under research.
type Copy struct {
	ID string `json:"id"`
	// Kind is code for a local copy, live for a test of a running system.
	Kind string `json:"kind"`
	// Target and the scope entry that allows it, for a live test.
	Target     string   `json:"target,omitempty"`
	ScopeEntry string   `json:"scope_entry,omitempty"`
	ScopeRef   string   `json:"scope_ref,omitempty"`
	Repo       string   `json:"repo"` // https address
	Key        string   `json:"key"`  // host/owner/name
	Ref        string   `json:"ref,omitempty"`
	Commit     string   `json:"commit,omitempty"`
	Licence    string   `json:"licence,omitempty"`
	ProgramID  string   `json:"program_id,omitempty"`
	State      string   `json:"state"`
	Note       string   `json:"note,omitempty"`
	Bytes      int64    `json:"bytes,omitempty"`
	Files      int      `json:"files,omitempty"`
	Package    *Package `json:"package,omitempty"`
	// PrivateReports says whether the project takes private reports on
	// GitHub; nil when nobody could ask.
	PrivateReports *bool `json:"private_reports,omitempty"`
	MaxProve       int   `json:"max_prove"`
	// Results of the last run.
	Found  int `json:"found"`
	Tried  int `json:"tried"`
	Proven int `json:"proven"`
	// NotTried is how many findings came after the MaxProve worst ones. Held
	// names them.
	NotTried  int       `json:"not_tried,omitempty"`
	Reports   []string  `json:"reports"`
	Held      []Held    `json:"held,omitempty"`
	StartedBy string    `json:"started_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Engine works on a local copy. It records findings in this package's own
// database (Service.DB) and proofs in Service.ProofDir.
type Engine interface {
	// Scan reads the code and stores what it finds.
	Scan(ctx context.Context, root string) error
	// Prove tries to reproduce one finding and signs the proof.
	Prove(ctx context.Context, root, finding string) error
	// Fix writes a fix and a test that fails before it and passes after.
	// A nil patch means no fix passed.
	Fix(ctx context.Context, root, finding string) (*Patch, error)
}

// ResearchRequest starts research on a project.
type ResearchRequest struct {
	Repo      string `json:"repo"`
	Ref       string `json:"ref,omitempty"`
	ProgramID string `json:"program_id,omitempty"`
	MaxProve  int    `json:"max_prove,omitempty"`
}

func (s *Service) copyDir(id string) string { return filepath.Join(s.o.Dir, "copies", id) }

func (s *Service) saveCopy(ctx context.Context, c *Copy) error {
	c.UpdatedAt = s.now().Truncate(time.Millisecond)
	if c.Reports == nil {
		c.Reports = []string{}
	}
	b, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("save the research: %w", err)
	}
	if _, err := s.db.ExecContext(context.WithoutCancel(ctx), `INSERT INTO desk_copies(id,repo,state,data,created_at,updated_at) VALUES(?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET state=excluded.state, data=excluded.data, updated_at=excluded.updated_at`,
		c.ID, c.Key, c.State, string(b), fmtTime(c.CreatedAt), fmtTime(c.UpdatedAt)); err != nil {
		return fmt.Errorf("save the research: %w", err)
	}
	return nil
}

func scanCopy(row interface{ Scan(...any) error }) (*Copy, error) {
	var data string
	if err := row.Scan(&data); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("read the research: %w", err)
	}
	var c Copy
	if err := json.Unmarshal([]byte(data), &c); err != nil {
		return nil, fmt.Errorf("read the research: %w", err)
	}
	return &c, nil
}

// Copy returns one research project.
func (s *Service) Copy(ctx context.Context, id string) (*Copy, error) {
	return scanCopy(s.db.QueryRowContext(ctx, `SELECT data FROM desk_copies WHERE id=?`, id))
}

// Copies lists research projects, newest first.
func (s *Service) Copies(ctx context.Context) ([]Copy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM desk_copies ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, fmt.Errorf("read the research: %w", err)
	}
	defer rows.Close()
	out := []Copy{}
	for rows.Next() {
		c, err := scanCopy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

var refRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/\-]{0,199}$`)

// StartResearch checks a request and records it. Fetch and Run do the work.
func (s *Service) StartResearch(ctx context.Context, r ResearchRequest, by string) (*Copy, error) {
	by, err := person(by)
	if err != nil {
		return nil, err
	}
	if err := s.needOn(ctx); err != nil {
		return nil, err
	}
	if p, err := s.pausedFor(ctx, ""); err != nil {
		return nil, err
	} else if p != nil {
		return nil, core.Refused("disclosure is paused: %s", p.Reason)
	}
	key, ok := repoKey(r.Repo)
	if !ok || !repoHosts[strings.SplitN(key, "/", 2)[0]] {
		return nil, core.Usage("give the address of a public repository, for example https://github.com/owner/name")
	}
	if u, err := url.Parse(strings.TrimSpace(r.Repo)); err == nil && u.User != nil && u.User.Username() != "git" {
		return nil, core.Refused("the address contains a user name or password. Research uses public code only, without an account")
	}
	if r.Ref != "" && (!refRe.MatchString(r.Ref) || strings.Contains(r.Ref, "..")) {
		return nil, core.Usage("%q is not a branch or tag name", clip(r.Ref, 80))
	}
	repo := "https://" + key
	if s.o.OwnRepo != nil {
		own, err := s.o.OwnRepo(ctx, key)
		if err != nil {
			return nil, err
		}
		if own {
			return nil, core.Refused("%s is one of your own projects. Findings in your projects stay private and never come here; scan it with kestiro scan", key)
		}
	}
	if r.ProgramID != "" {
		p, err := s.Program(ctx, r.ProgramID)
		if err != nil {
			return nil, err
		}
		if _, err := p.checkRepo(repo); err != nil {
			return nil, err
		}
		if err := p.wantsReports(); err != nil {
			return nil, err
		}
		r.ProgramID = p.ID
	}
	if r.MaxProve == 0 {
		r.MaxProve = DefaultProve
	}
	if r.MaxProve < 1 || r.MaxProve > MostProve {
		return nil, core.Usage("try between 1 and %d findings", MostProve)
	}
	all, err := s.Copies(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range all {
		if c.Key == key && c.busy() {
			return nil, core.Refused("research on %s is already running", key)
		}
	}
	now := s.now().Truncate(time.Millisecond)
	c := &Copy{ID: core.NewID("cpy"), Kind: KindCode, Repo: repo, Key: key, Ref: r.Ref, ProgramID: r.ProgramID, State: CopyFetching, MaxProve: r.MaxProve, StartedBy: by, CreatedAt: now}
	if err := s.saveCopy(ctx, c); err != nil {
		return nil, err
	}
	return c, s.record(ctx, by, "research_started", c.ID, map[string]any{"repo": repo, "ref": r.Ref, "programme": r.ProgramID})
}

func (c *Copy) busy() bool {
	switch c.State {
	case CopyFetching, CopyScanning, CopyProving, CopyFixing:
		return true
	}
	return false
}

// wantsReports refuses a programme that does not take reports from an
// automated tool (DSK-009): it gets no research, no draft and no request.
func (p *Program) wantsReports() error {
	switch {
	case p.State != ProgramActive:
		return core.Refused("%s is %s", p.Name, p.State)
	case p.Rules.Automation.Answer == No:
		return core.Refused("%s does not allow automated tools: %q", p.Name, p.Rules.Automation.Quote)
	case p.Rules.AIReports.Answer == No:
		return core.Refused("%s does not take reports made with AI help: %q", p.Name, p.Rules.AIReports.Quote)
	}
	if i, _ := platformInfo(p.Platform); i.Bounty {
		if p.Rules.Automation.Answer != Yes {
			return core.Refused("it is not written down that %s allows automated tools. Read its rules and write the answer down first", p.Name)
		}
		if p.Rules.SafeHarbour != HarbourFull && p.Rules.SafeHarbour != HarbourPartial {
			return core.Refused("%s has no written safe harbour on record, so it cannot be chosen", p.Name)
		}
	}
	return nil
}

// RunResearch fetches the project, reads it, tries to reproduce the findings,
// writes fixes and drafts reports. onStep hears about every change. It ends
// within a second when Stop agents is turned on.
func (s *Service) RunResearch(ctx context.Context, id string, e Engine, onStep func(Copy)) (*Copy, error) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	c, err := s.Copy(ctx, id)
	if err != nil {
		return nil, err
	}
	run, cancel := s.stoppable(ctx, nil)
	defer cancel(nil)
	step := func(state, note string) error {
		if run.Err() != nil {
			return context.Cause(run)
		}
		c.State, c.Note = state, note
		if err := s.saveCopy(ctx, c); err != nil {
			return err
		}
		if onStep != nil {
			onStep(*c)
		}
		return nil
	}
	return c, s.endRun(ctx, run, c, s.runResearch(run, c, e, step), onStep)
}

func (s *Service) runResearch(ctx context.Context, c *Copy, e Engine, step func(state, note string) error) error {
	if err := s.needOn(ctx); err != nil {
		return err
	}
	if err := step(CopyFetching, "Getting the code"); err != nil {
		return err
	}
	if err := s.fetchCopy(ctx, c); err != nil {
		return err
	}
	prog, err := s.maintainer(ctx, c)
	if err != nil {
		return err
	}
	if err := prog.wantsReports(); err != nil {
		return err
	}
	dir := s.copyDir(c.ID)
	if err := step(CopyScanning, "Reading the code"); err != nil {
		return err
	}
	if err := e.Scan(ctx, dir); err != nil {
		return err
	}
	fs, err := s.copyFindings(ctx, c)
	if err != nil {
		return err
	}
	c.Found, c.Tried, c.Proven, c.NotTried, c.Held, c.Reports = len(fs), 0, 0, 0, nil, []string{}
	var rest []*findings.Finding
	for _, f := range fs {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if f.Label != core.LabelVerified {
			if c.Tried >= c.MaxProve {
				rest = append(rest, &f)
				continue
			}
			if err := step(CopyProving, "Trying to reproduce "+f.ID); err != nil {
				return err
			}
			c.Tried++
			if err := e.Prove(ctx, dir, f.UID); err != nil {
				if ctx.Err() != nil {
					return context.Cause(ctx)
				}
				c.hold(&f, "Kestiro could not try it: "+oneLine(redact.String(err.Error()), 200))
				continue
			}
		}
		cur, err := s.finding(ctx, c, f.UID)
		if err != nil {
			return err
		}
		if why := notEligible(cur); why != "" {
			c.hold(cur, why)
			continue
		}
		c.Proven++
		if err := step(CopyFixing, "Writing a fix for "+cur.ID); err != nil {
			return err
		}
		patch, err := e.Fix(ctx, dir, cur.UID)
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		note := ""
		if err != nil {
			note = oneLine(redact.String(err.Error()), 200)
		}
		r, err := s.intake(ctx, c, cur.UID, patch, note)
		if err != nil {
			if core.CodeOf(err) == core.ExitRefused {
				c.hold(cur, err.Error())
				continue
			}
			return err
		}
		c.Reports = append(c.Reports, r.ID)
	}
	c.NotTried = len(rest)
	for _, f := range rest {
		c.hold(f, fmt.Sprintf("Not tried: this run tries at most %d, the worst first", c.MaxProve))
	}
	c.Note = ""
	return nil
}

func (c *Copy) hold(f *findings.Finding, why string) {
	if len(c.Held) < 200 {
		c.Held = append(c.Held, Held{Finding: f.ID, Title: f.Title, Severity: f.Severity, Why: why})
	}
}

// notEligible says why a finding may not become a report (DSK-002).
func notEligible(f *findings.Finding) string {
	switch {
	case f.Label != core.LabelVerified || f.EvidenceRef == "":
		return "Not reproduced, so it is not reported"
	case f.Status != core.StatusOpen && f.Status != core.StatusFixing: // fixing: Kestiro wrote the fix on this copy
		return "It is not open any more"
	case f.Confidence < MinConfidence:
		return fmt.Sprintf("Confirmed, but the confidence is %.2f and a report needs %.2f", f.Confidence, MinConfidence)
	}
	return ""
}

// fetchCopy clones the project without an account, hooks, submodules or
// links to other places on this computer.
func (s *Service) fetchCopy(ctx context.Context, c *Copy) error {
	dir := s.copyDir(c.ID)
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("clear the old copy: %w", err)
	}
	args := []string{"clone", "--quiet", "--depth=1", "--no-tags", "--single-branch", "--no-recurse-submodules", "--config", "core.symlinks=false", "--template="}
	if c.Ref != "" {
		args = append(args, "--branch", c.Ref)
	}
	args = append(args, "--", s.o.CloneFrom(c.Repo), dir)
	cctx, cancel := context.WithTimeout(ctx, cloneTimeout)
	defer cancel()
	tooBig := false
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-cctx.Done():
				return
			case <-t.C:
				if n, files := folderSize(dir); n > maxCopyBytes || files > maxCopyFiles {
					cancel()
					return
				}
			}
		}
	}()
	env := []string{"GIT_ALLOW_PROTOCOL=" + s.o.GitAllow, "GIT_LFS_SKIP_SMUDGE=1", "GIT_ASKPASS=", "SSH_ASKPASS=", "GCM_INTERACTIVE=never"}
	_, err := safegit.Output(cctx, filepath.Join(s.o.Dir, "copies"), env, args...)
	c.Bytes, c.Files = folderSize(dir)
	tooBig = c.Bytes > maxCopyBytes || c.Files > maxCopyFiles
	if err != nil || tooBig {
		_ = os.RemoveAll(dir)
		switch {
		case ctx.Err() != nil:
			return context.Cause(ctx)
		case tooBig:
			return core.Refused("the project is larger than Kestiro copies (2 GB or 200,000 files)")
		}
		return fmt.Errorf("get the code of %s: %w", c.Key, err)
	}
	if c.Commit, err = safegit.Text(ctx, dir, "rev-parse", "HEAD"); err != nil {
		return err
	}
	id, _ := sbom.ProjectLicense(os.DirFS(dir))
	switch sbom.Classify(id) {
	case sbom.ClassPermissive, sbom.ClassPublicDomain, sbom.ClassWeakCopyleft, sbom.ClassStrongCopyleft, sbom.ClassNetworkCopyleft:
		c.Licence = id
	default:
		_ = os.RemoveAll(dir)
		return core.Refused("%s has no open-source licence Kestiro recognises, so its code is not researched", c.Key)
	}
	c.Package = packageOf(dir)
	return s.saveCopy(ctx, c)
}

func folderSize(dir string) (bytes int64, files int) {
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type().IsRegular() {
			files++
			if i, err := d.Info(); err == nil {
				bytes += i.Size()
			}
		}
		if bytes > maxCopyBytes || files > maxCopyFiles {
			return filepath.SkipAll
		}
		return nil
	})
	return bytes, files
}

func readSmall(dir, name string) string {
	p := filepath.Join(dir, filepath.FromSlash(name))
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.ToValidUTF8(string(b), "")
}

var (
	tomlName    = regexp.MustCompile(`(?m)^\s*name\s*=\s*"([^"\n]{1,200})"`)
	tomlVersion = regexp.MustCompile(`(?m)^\s*version\s*=\s*"([^"\n]{1,60})"`)
	goModule    = regexp.MustCompile(`(?m)^module\s+(\S{1,200})`)
)

// packageOf reads what the project publishes itself as.
func packageOf(dir string) *Package {
	one := func(re *regexp.Regexp, text string) string {
		if m := re.FindStringSubmatch(text); m != nil {
			return m[1]
		}
		return ""
	}
	if t := readSmall(dir, "package.json"); t != "" {
		var d struct{ Name, Version string }
		if json.Unmarshal([]byte(t), &d) == nil && d.Name != "" {
			return &Package{"npm", oneLine(d.Name, 200), oneLine(d.Version, 60)}
		}
	}
	if t := readSmall(dir, "pyproject.toml"); t != "" {
		if n := one(tomlName, t); n != "" {
			return &Package{"pip", n, one(tomlVersion, t)}
		}
	}
	if t := readSmall(dir, "Cargo.toml"); t != "" {
		if n := one(tomlName, t); n != "" {
			return &Package{"rust", n, one(tomlVersion, t)}
		}
	}
	if t := readSmall(dir, "go.mod"); t != "" {
		if n := one(goModule, t); n != "" {
			return &Package{"go", n, ""}
		}
	}
	if t := readSmall(dir, "composer.json"); t != "" {
		var d struct{ Name, Version string }
		if json.Unmarshal([]byte(t), &d) == nil && d.Name != "" {
			return &Package{"composer", oneLine(d.Name, 200), oneLine(d.Version, 60)}
		}
	}
	return nil
}

var mailRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

// maintainer returns the programme of a copy: the one it was started for, or
// a record of the maintainers made from the repository's security policy.
func (s *Service) maintainer(ctx context.Context, c *Copy) (*Program, error) {
	dir := s.copyDir(c.ID)
	policy, where := "", ""
	for _, n := range []string{"SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md", "SECURITY.rst", "SECURITY.txt", "SECURITY"} {
		if policy = readSmall(dir, n); policy != "" {
			where = n
			break
		}
	}
	text := strings.TrimSpace(policy + "\n" + aiLines(readSmall(dir, "CONTRIBUTING.md")))
	if c.ProgramID != "" {
		p, err := s.Program(ctx, c.ProgramID)
		if err != nil {
			return nil, err
		}
		if p.Source != ImportPage {
			// The programme was written down elsewhere. What the maintainers
			// say in the repository itself counts as well.
			own := Rules{Policy: text}
			readRules(&own)
			switch {
			case own.Automation.Answer == No:
				return nil, core.Refused("%s does not allow automated tools: %q", c.Key, own.Automation.Quote)
			case own.AIReports.Answer == No:
				return nil, core.Refused("%s does not take reports made with AI help: %q", c.Key, own.AIReports.Quote)
			}
			return p, nil
		}
	}
	parts := strings.SplitN(c.Key, "/", 2)
	p := Program{Platform: Vendor, Handle: c.Key, Name: parts[1], URL: c.Repo, Source: ImportPage, SourceRef: where, State: ProgramActive,
		Scope: []ScopeItem{{Kind: "repo", Value: c.Repo, InScope: true}}, Rules: Rules{Policy: text}}
	seen := map[string]bool{}
	for _, m := range mailRe.FindAllString(policy, 10) {
		m = strings.TrimRight(m, ".")
		if ct, ok := parseContact(m, where); ok && !seen[strings.ToLower(ct.Value)] && !strings.HasSuffix(strings.ToLower(ct.Value), "@example.com") {
			seen[strings.ToLower(ct.Value)] = true
			p.Contacts = append(p.Contacts, ct)
		}
	}
	if parts[0] == "github.com" {
		p.Platform, p.Handle = GitHub, parts[1]
		p.SubmitURL = c.Repo + "/security/advisories/new"
		var d struct {
			Enabled bool `json:"enabled"`
		}
		err := s.call(ctx, GitHub, http.MethodGet, s.o.Endpoints.GitHub+"/repos/"+parts[1]+"/private-vulnerability-reporting", nil, &d)
		if err == nil {
			c.PrivateReports = &d.Enabled
		} else {
			s.logf("Whether %s takes private reports could not be read: %v", c.Key, err)
		}
	}
	got, err := s.upsertProgram(ctx, p, requester)
	if err != nil {
		return nil, err
	}
	// The maintainers' own policy names no scope a person has to look at.
	if got.Change != nil {
		got.Change = nil
		if err := s.saveProgram(ctx, got); err != nil {
			return nil, err
		}
	}
	c.ProgramID = got.ID
	return got, s.saveCopy(ctx, c)
}

// aiLines keeps the lines of a contribution guide that speak about AI, so a
// project that does not want such reports is heard.
func aiLines(text string) string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if noAIReports.MatchString(l) && len(out) < 20 {
			out = append(out, strings.TrimSpace(l))
		}
	}
	return strings.Join(out, "\n")
}

// ---------------------------------------------------------------------------
// Which findings this package may read (GAP-049).

// skipKinds never become reports: a known flaw in a dependency is not new,
// and a leaked key must not be tried out.
var skipKinds = map[string]bool{"deps": true, "secrets": true}

// copyProject returns the project of a copy in this package's own database.
// Its folder has to be the copy's folder; anything else is refused, so a
// finding from one of the user's own projects can never be read here.
func (s *Service) copyProject(ctx context.Context, c *Copy) (*findings.Project, error) {
	want := s.copyDir(c.ID)
	p, err := s.fnd.ProjectByRoot(ctx, want)
	if err != nil {
		if findings.IsNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if !s.insideCopies(p.Root) || !sameFolder(p.Root, want) {
		return nil, core.Refused("that project is not a copy Kestiro fetched for research")
	}
	return p, nil
}

func (s *Service) insideCopies(root string) bool {
	return inside(filepath.Join(s.o.Dir, "copies"), root)
}

// inside reports whether p lies below base, after following links.
func inside(base, p string) bool {
	real := func(v string) string {
		if r, err := filepath.EvalSymlinks(v); err == nil {
			return r
		}
		return filepath.Clean(v)
	}
	rel, err := filepath.Rel(real(base), real(p))
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func sameFolder(a, b string) bool {
	x, err1 := os.Stat(a)
	y, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}

func (s *Service) finding(ctx context.Context, c *Copy, ref string) (*findings.Finding, error) {
	p, err := s.copyProject(ctx, c)
	if err != nil {
		return nil, err
	}
	f, err := s.fnd.Get(ctx, p.ID, ref)
	if err != nil {
		if findings.IsNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if f.ProjectID != p.ID {
		return nil, ErrNotFound
	}
	return f, nil
}

func (s *Service) copyFindings(ctx context.Context, c *Copy) ([]findings.Finding, error) {
	p, err := s.copyProject(ctx, c)
	if errors.Is(err, ErrNotFound) {
		return nil, nil // the scan found nothing to store
	}
	if err != nil {
		return nil, err
	}
	all, err := s.fnd.List(ctx, findings.Filter{ProjectID: p.ID, Statuses: []core.FindingStatus{core.StatusOpen}})
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, f := range all {
		if !skipKinds[f.Kind] && f.Severity.Rank() >= core.SevMedium.Rank() {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := out[i].Severity.Rank(), out[j].Severity.Rank(); a != b {
			return a > b
		}
		return out[i].Confidence > out[j].Confidence
	})
	return out, nil
}

// RemoveCopy deletes the code of a copy. Reports and proofs stay.
func (s *Service) RemoveCopy(ctx context.Context, id, by string) error {
	by, err := person(by)
	if err != nil {
		return err
	}
	c, err := s.Copy(ctx, id)
	if err != nil {
		return err
	}
	if c.busy() {
		return core.Refused("research on %s is still running", c.Key)
	}
	if err := os.RemoveAll(s.copyDir(c.ID)); err != nil {
		return fmt.Errorf("remove the copy: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM desk_copies WHERE id=?`, id); err != nil {
		return fmt.Errorf("remove the copy: %w", err)
	}
	return s.record(ctx, by, "research_removed", id, map[string]any{"repo": c.Repo})
}

// RecoverRuns marks research that was cut off when the program ended.
func (s *Service) RecoverRuns(ctx context.Context) error {
	cs, err := s.Copies(ctx)
	if err != nil {
		return err
	}
	for _, c := range cs {
		if c.busy() && s.now().Sub(c.UpdatedAt) > time.Hour {
			c.State, c.Note = CopyStopped, "Kestiro was closed while this ran. Start it again"
			if err := s.saveCopy(ctx, &c); err != nil {
				return err
			}
		}
	}
	return nil
}
