// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package owners decides who looks after a finding and by when it has to be
// closed (CMP-002): from rules a person wrote, the CODEOWNERS file of the
// project (GitHub, GitLab and Bitbucket), the list of services, and the Git
// history, in that order. It keeps the people, teams, rules and working days
// behind those answers, and the issues opened for findings in Jira, Linear,
// GitHub and GitLab.
//
// Everything read from a project is data: a CODEOWNERS file can name an
// owner, and nothing else.
package owners

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Host is the dialect of a CODEOWNERS file.
type Host string

const (
	GitHub    Host = "github"
	GitLab    Host = "gitlab"
	Bitbucket Host = "bitbucket"
)

// Label is the name people know the code host by.
func (h Host) Label() string {
	switch h {
	case GitLab:
		return "GitLab"
	case Bitbucket:
		return "Bitbucket"
	}
	return "GitHub"
}

// maxOwnersFile is GitHub's own limit for a CODEOWNERS file (3 MB).
const maxOwnersFile = 3 << 20

// places are where each host looks for the file, in its own order.
var places = []struct {
	path string
	host Host // "" when the path alone does not say
}{
	{".github/CODEOWNERS", GitHub},
	{".gitlab/CODEOWNERS", GitLab},
	{".bitbucket/CODEOWNERS", Bitbucket},
	{"CODEOWNERS", ""},
	{"docs/CODEOWNERS", ""},
}

// File is a parsed CODEOWNERS file.
type File struct {
	Path     string    `json:"path"`
	Host     Host      `json:"host"`
	Sections []Section `json:"sections"`
	// Problems are the lines that could not be used, and why.
	Problems []string `json:"problems,omitempty"`
}

// Section is one part of a GitLab file; other hosts have a single one
// without a name.
type Section struct {
	Name     string   `json:"name,omitempty"`
	Optional bool     `json:"optional,omitempty"`
	Needs    int      `json:"needs,omitempty"`
	Default  []string `json:"default,omitempty"`
	Lines    []Line   `json:"lines"`
}

// Line is one rule of the file.
type Line struct {
	No      int      `json:"line"`
	Pattern string   `json:"pattern"`
	Owners  []string `json:"owners"`
	Exclude bool     `json:"exclude,omitempty"`
	match   func(string) bool
}

// Load reads the CODEOWNERS file of the project in root. It returns nil when
// there is none. The file is never followed out of the project.
func Load(root string) (*File, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("open the project folder: %w", err)
	}
	defer r.Close()
	for _, p := range places {
		st, err := r.Stat(filepath.FromSlash(p.path))
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		if st.Size() > maxOwnersFile {
			return nil, fmt.Errorf("%s is larger than 3 MB, so code hosts and Kestiro ignore it", p.path)
		}
		b, err := r.ReadFile(filepath.FromSlash(p.path))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p.path, err)
		}
		host := p.host
		if host == "" {
			host = guessHost(r, string(b))
		}
		f := Parse(host, string(b))
		f.Path = p.path
		return f, nil
	}
	return nil, nil
}

// guessHost tells the dialect of a file in a place that all hosts share.
func guessHost(r *os.Root, text string) Host {
	for _, l := range strings.Split(text, "\n") {
		if sectionLine.MatchString(strings.TrimSpace(l)) {
			return GitLab
		}
	}
	has := func(p string) bool { _, err := r.Stat(p); return err == nil }
	switch {
	case has(".github"):
		return GitHub
	case has(".gitlab-ci.yml"), has(".gitlab"):
		return GitLab
	case has("bitbucket-pipelines.yml"), has(".bitbucket"):
		return Bitbucket
	}
	return GitHub
}

// sectionLine is a GitLab section: ^[Name][2] @default ...
var sectionLine = regexp.MustCompile(`^(\^)?\[([^\]]+)\](?:\[(\d+)\])?(?:\s+(.*))?$`)

// strategy is Bitbucket's way to pick reviewers from a group: random(2).
var strategy = regexp.MustCompile(`^(all|random|least_busy)(\(\d+\))?$`)

// Parse reads the text of a CODEOWNERS file. Lines it cannot use are listed
// in Problems and skipped, as the code hosts do.
func Parse(host Host, text string) *File {
	f := &File{Host: host, Sections: []Section{{Lines: []Line{}}}}
	cur := 0
	problem := func(no int, format string, a ...any) {
		if len(f.Problems) < 50 {
			f.Problems = append(f.Problems, fmt.Sprintf("line %d: ", no)+fmt.Sprintf(format, a...))
		}
	}
	for i, raw := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		no := i + 1
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if host == GitLab {
			if m := sectionLine.FindStringSubmatch(l); m != nil {
				s := Section{Name: strings.TrimSpace(m[2]), Optional: m[1] != "", Default: ownersIn(host, m[4]), Lines: []Line{}}
				s.Needs, _ = strconv.Atoi(m[3])
				if cur = f.section(s.Name); cur < 0 {
					f.Sections = append(f.Sections, s)
					cur = len(f.Sections) - 1
				} else {
					// Sections with one name are one section; it is optional only
					// when all of them are.
					old := &f.Sections[cur]
					old.Optional = old.Optional && s.Optional
					old.Default = append(old.Default, s.Default...)
					old.Needs = max(old.Needs, s.Needs)
				}
				continue
			}
		}
		pat, rest := cutPattern(l)
		line := Line{No: no, Pattern: pat}
		if strings.HasPrefix(pat, "!") {
			if host != GitLab {
				problem(no, "%s does not allow patterns that start with !", host.Label())
				continue
			}
			line.Exclude, pat = true, pat[1:]
		}
		if host != GitLab && strings.ContainsAny(pat, "[]") {
			problem(no, "%s does not allow [ ] in a pattern", host.Label())
			continue
		}
		m, err := compile(pat, host)
		if err != nil {
			problem(no, "%v", err)
			continue
		}
		line.match = m
		line.Owners = ownersIn(host, rest)
		f.Sections[cur].Lines = append(f.Sections[cur].Lines, line)
	}
	return f
}

func (f *File) section(name string) int {
	for i, s := range f.Sections {
		if s.Name != "" && strings.EqualFold(s.Name, name) {
			return i
		}
	}
	return -1
}

// cutPattern splits a line at the first space that is not escaped.
func cutPattern(l string) (pattern, rest string) {
	var b strings.Builder
	for i := 0; i < len(l); i++ {
		switch c := l[i]; {
		case c == '\\' && i+1 < len(l) && (l[i+1] == ' ' || l[i+1] == '#'):
			i++
			b.WriteByte(l[i])
		case c == ' ' || c == '\t':
			return b.String(), l[i:]
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), ""
}

// ownersIn reads the owners of a line up to a comment: @user, @org/team,
// @@role (GitLab) or an email address.
func ownersIn(host Host, s string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, w := range strings.Fields(s) {
		if strings.HasPrefix(w, "#") {
			break
		}
		if host == Bitbucket && strategy.MatchString(w) {
			continue
		}
		at := strings.Index(w, "@")
		if at < 0 || at == len(w)-1 || len(w) > 200 || seen[strings.ToLower(w)] {
			continue // not an owner any host knows
		}
		seen[strings.ToLower(w)] = true
		out = append(out, w)
	}
	return out
}

// Match is what the file says about a path.
type Match struct {
	Owners  []string
	Section string
	Line    int
	Pattern string
}

// OwnersOf returns who the file names for a path (relative to the project,
// with forward slashes). Within a section the last matching line counts;
// sections add up, and optional ones come last. ok is false when no line
// speaks about the path; Owners is empty when a line says "nobody".
func (f *File) OwnersOf(path string) (Match, bool) {
	if f == nil {
		return Match{}, false
	}
	path = strings.TrimPrefix(filepath.ToSlash(path), "./")
	var best Match
	ok := false
	add := func(s Section, m Match) {
		if !ok {
			best, ok = m, true
			return
		}
		if len(best.Owners) == 0 {
			best.Line, best.Pattern, best.Section = m.Line, m.Pattern, m.Section
		}
		for _, o := range m.Owners {
			if !contains(best.Owners, o) {
				best.Owners = append(best.Owners, o)
			}
		}
	}
	for _, optional := range []bool{false, true} {
		for _, s := range f.Sections {
			if s.Optional != optional {
				continue
			}
			if m, hit := s.of(path); hit {
				add(s, m)
			}
		}
	}
	return best, ok
}

func (s Section) of(path string) (Match, bool) {
	var m Match
	hit := false
	for _, l := range s.Lines {
		if !l.match(path) {
			continue
		}
		if l.Exclude { // a path taken out of a section stays out of it
			return Match{}, false
		}
		m = Match{Owners: append([]string{}, l.Owners...), Section: s.Name, Line: l.No, Pattern: l.Pattern}
		if len(m.Owners) == 0 {
			m.Owners = append(m.Owners, s.Default...)
		}
		hit = true
	}
	return m, hit
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// compile turns a pattern in the .gitignore style into a matcher.
func compile(p string, host Host) (func(string) bool, error) {
	orig := p
	if p == "" {
		return nil, fmt.Errorf("the line has no path")
	}
	if len(p) > 1000 {
		return nil, fmt.Errorf("the path pattern is too long")
	}
	anchored := strings.HasPrefix(p, "/")
	p = strings.TrimPrefix(p, "/")
	dir := strings.HasSuffix(p, "/")
	p = strings.TrimSuffix(p, "/")
	if p == "" { // "/" is the whole project
		return func(string) bool { return true }, nil
	}
	if strings.Contains(p, "/") && host != GitLab {
		anchored = true // as in .gitignore; GitLab looks at every depth
	}
	var b strings.Builder
	b.WriteString("^")
	if !anchored {
		b.WriteString("(?:.*/)?")
	}
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		last := i == len(segs)-1
		if seg == "**" {
			switch {
			case last && host == GitLab:
				b.WriteString("[^/]+") // one level, unlike everywhere else
			case last:
				b.WriteString(".+")
			default:
				b.WriteString("(?:[^/]+/)*")
			}
			continue
		}
		if err := globSegment(&b, seg); err != nil {
			return nil, fmt.Errorf("%q: %w", orig, err)
		}
		if !last {
			b.WriteString("/")
		}
	}
	tail := segs[len(segs)-1]
	switch {
	case dir:
		b.WriteString("/.*$")
	case tail == "**":
		b.WriteString("$")
	case strings.ContainsAny(tail, "*?") && strings.Contains(p, "/"):
		// docs/* covers the files right in docs, not the folders below it.
		b.WriteString("$")
	default:
		b.WriteString("(?:/.*)?$")
	}
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, fmt.Errorf("%q is not a path pattern", orig)
	}
	return re.MatchString, nil
}

func globSegment(b *strings.Builder, seg string) error {
	for i := 0; i < len(seg); i++ {
		switch c := seg[i]; c {
		case '*':
			b.WriteString("[^/]*")
			for i+1 < len(seg) && seg[i+1] == '*' {
				i++
			}
		case '?':
			b.WriteString("[^/]")
		case '[':
			end := strings.IndexByte(seg[i+1:], ']')
			if end <= 0 {
				b.WriteString(`\[`)
				continue
			}
			set := seg[i+1 : i+1+end]
			neg := ""
			if set[0] == '!' || set[0] == '^' {
				neg, set = "^", set[1:]
			}
			if set == "" {
				return fmt.Errorf("the [ ] is empty")
			}
			b.WriteString("[" + neg + strings.NewReplacer(`\`, `\\`, `[`, `\[`, `^`, `\^`).Replace(set) + "]")
			i += end + 1
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return nil
}

// PathMatch reports whether path is covered by a pattern as in a CODEOWNERS
// file: "payments/", "src/**/*.go" or "*.tf". An empty pattern covers all.
func PathMatch(pattern, path string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return true
	}
	m, err := compile(pattern, GitHub)
	return err == nil && m(strings.TrimPrefix(filepath.ToSlash(path), "./"))
}

// CheckPattern says what is wrong with a pattern a person typed.
func CheckPattern(pattern string) error {
	if pattern = strings.TrimSpace(pattern); pattern == "" {
		return nil
	}
	if strings.ContainsAny(pattern, "\r\n!") {
		return fmt.Errorf("%q is not a path pattern; use the form payments/ or src/**/*.go", pattern)
	}
	_, err := compile(pattern, GitHub)
	return err
}
