// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	untrusted "github.com/codefreex/kestiro/pkg/codehost/review"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/verify"
)

// ReleaseNotes is what a package's authors wrote about the versions between
// the old one and the new one. The text comes from the internet: it is shown,
// and never followed.
type ReleaseNotes struct {
	// Source is "releases" or "changelog".
	Source   string    `json:"source,omitempty"`
	URL      string    `json:"url,omitempty"`
	Releases []Release `json:"releases,omitempty"`
	// Breaking are the lines that name a breaking change.
	Breaking []string `json:"breaking,omitempty"`
	// Note says why there is nothing to read, or that something is missing.
	Note string `json:"note,omitempty"`
}

// Release is one version in the release notes.
type Release struct {
	Version string   `json:"version"`
	Changes []string `json:"changes,omitempty"`
}

const (
	maxReleases = 15
	maxChanges  = 8
	maxBreaking = 12
	maxNote     = 240
)

// Registry reads facts about published packages: checksums, the address of
// their source code and their release notes. It sends the package's name and
// version, and nothing about the project.
type Registry struct {
	HTTP *http.Client
	// Hosts replaces the address of a host, for a mirror or a test.
	Hosts map[string]string
}

func (r *Registry) client() *http.Client {
	c := http.Client{Timeout: 20 * time.Second}
	if r.HTTP != nil {
		c = *r.HTTP
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 || req.URL.Host != via[0].URL.Host || req.URL.Scheme != via[0].URL.Scheme {
			return errors.New("the address points to another server")
		}
		return nil
	}
	return &c
}

var errNotThere = errors.New("not found")

func (r *Registry) get(ctx context.Context, host, p string) ([]byte, error) {
	base := "https://" + host
	if h := r.Hosts[host]; h != "" {
		base = strings.TrimRight(h, "/")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+p, nil)
	if err != nil {
		return nil, fmt.Errorf("ask %s: %w", host, err)
	}
	req.Header.Set("User-Agent", "kestiro/"+core.Version)
	resp, err := r.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("ask %s: %w", host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotThere
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d", host, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", host, err)
	}
	return b, nil
}

func (r *Registry) json(ctx context.Context, host, p string, v any) error {
	b, err := r.get(ctx, host, p)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s sent something else than expected", host)
	}
	return nil
}

// Checksums lists the SHA-256 sums of the files of a Python package version.
func (r *Registry) Checksums(ctx context.Context, name, version string) ([]string, error) {
	var d struct {
		URLs []struct {
			Digests struct {
				SHA256 string `json:"sha256"`
			} `json:"digests"`
		} `json:"urls"`
	}
	if err := r.json(ctx, "pypi.org", "/pypi/"+url.PathEscape(name)+"/"+url.PathEscape(version)+"/json", &d); err != nil {
		return nil, err
	}
	var out []string
	for _, u := range d.URLs {
		if s := strings.ToLower(u.Digests.SHA256); regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	if len(out) == 0 {
		return nil, errors.New("PyPI lists no files for this version")
	}
	return out, nil
}

// Notes reads the release notes of a package after from, up to and including
// to. It never fails: Note says what could not be read.
func (r *Registry) Notes(ctx context.Context, eco deps.Ecosystem, name, from, to string) *ReleaseNotes {
	repos, err := r.source(ctx, eco, name, to)
	if err != nil && !errors.Is(err, errNotThere) {
		return &ReleaseNotes{Note: "The release notes could not be read: " + shortErr(err)}
	}
	n := &ReleaseNotes{Note: "The package does not say where its release notes are."}
	look := func(list []repo) bool {
		for _, rp := range list {
			if n = r.read(ctx, rp, path.Base(strings.ReplaceAll(name, ":", "/")), from, to); len(n.Releases) > 0 {
				return true
			}
		}
		return false
	}
	if look(repos) || eco != deps.NPM {
		return n
	}
	// The project may have moved since: its newest version says where it is.
	first := n
	if newest, err := r.source(ctx, eco, name, "latest"); err != nil || !look(slices.DeleteFunc(newest, func(x repo) bool { return slices.Contains(repos, x) })) {
		return first
	}
	return n
}

// repo is a public repository on GitHub or GitLab.
type repo struct{ host, path string }

var (
	repoAddress = regexp.MustCompile(`^(?:git\+)?(?:https?|git|ssh)://(?:git@)?(?:www\.)?(github\.com|gitlab\.com)[/:]([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+?)(?:\.git)?(?:/(?:-/)?(?:tree|blob|issues|releases|wiki|tags|commits)(?:/.*)?)?/?(?:[#?].*)?$`)
	repoShort   = regexp.MustCompile(`^(?:github:)?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)$`)
	repoSCP     = regexp.MustCompile(`^git@(github\.com|gitlab\.com):([A-Za-z0-9_./-]+?)(?:\.git)?$`)
)

func parseRepo(s string) (repo, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "scm:git:")
	m := repoAddress.FindStringSubmatch(s)
	if m == nil {
		m = repoSCP.FindStringSubmatch(s)
	}
	if m == nil {
		return repo{}, false
	}
	parts := strings.Split(m[2], "/")
	if m[1] == "github.com" {
		parts = parts[:min(2, len(parts))]
	}
	for _, p := range parts {
		if strings.Trim(p, ".") == "" {
			return repo{}, false
		}
	}
	if len(parts) < 2 || parts[0] == "sponsors" || parts[0] == "orgs" {
		return repo{}, false
	}
	return repo{m[1], strings.TrimSuffix(strings.Join(parts, "/"), ".git")}, true
}

// source asks the registry where the package's source code is.
func (r *Registry) source(ctx context.Context, eco deps.Ecosystem, name, version string) ([]repo, error) {
	var found []string
	var err error
	switch eco {
	case deps.NPM:
		var d struct {
			Repository json.RawMessage `json:"repository"`
			Homepage   string          `json:"homepage"`
		}
		err = r.json(ctx, "registry.npmjs.org", "/"+strings.Replace(name, "/", "%2F", 1)+"/"+url.PathEscape(version), &d)
		var s string
		var o struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(d.Repository, &s) == nil {
			if m := repoShort.FindStringSubmatch(s); m != nil {
				s = "https://github.com/" + m[1]
			}
		} else if json.Unmarshal(d.Repository, &o) == nil {
			s = o.URL
		}
		found = []string{s, d.Homepage}
	case deps.PyPI:
		var d struct {
			Info struct {
				Home string            `json:"home_page"`
				URLs map[string]string `json:"project_urls"`
			} `json:"info"`
		}
		err = r.json(ctx, "pypi.org", "/pypi/"+url.PathEscape(name)+"/"+url.PathEscape(version)+"/json", &d)
		first := []string{"changelog", "changes", "release notes", "source", "source code", "repository", "code", "github", "homepage"}
		for _, want := range first {
			for _, k := range sortedKeys(d.Info.URLs) {
				if strings.ToLower(k) == want {
					found = append(found, d.Info.URLs[k])
				}
			}
		}
		found = append(found, d.Info.Home)
	case deps.Go:
		if strings.HasPrefix(name, "github.com/") || strings.HasPrefix(name, "gitlab.com/") {
			p := strings.Split(name, "/")
			found = []string{"https://" + strings.Join(p[:min(3, len(p))], "/")}
			break
		}
		var d struct {
			Origin struct{ URL string }
		}
		err = r.json(ctx, "proxy.golang.org", "/"+goEscape(name)+"/@v/v"+goEscape(version)+".info", &d)
		found = []string{d.Origin.URL}
		if x, ok := strings.CutPrefix(name, "golang.org/x/"); ok {
			found = append(found, "https://github.com/golang/"+strings.SplitN(x, "/", 2)[0])
		}
	case deps.Maven:
		found, err = r.pom(ctx, name, version)
	case deps.NuGet:
		id := strings.ToLower(name)
		var b []byte
		if b, err = r.get(ctx, "api.nuget.org", "/v3-flatcontainer/"+url.PathEscape(id)+"/"+url.PathEscape(strings.ToLower(version))+"/"+url.PathEscape(id)+".nuspec"); err == nil {
			var d struct {
				Metadata struct {
					Repository struct {
						URL string `xml:"url,attr"`
					} `xml:"repository"`
					ProjectURL string `xml:"projectUrl"`
				} `xml:"metadata"`
			}
			_ = xml.Unmarshal(b, &d)
			found = []string{d.Metadata.Repository.URL, d.Metadata.ProjectURL}
		}
	case deps.Crates:
		var d struct {
			Crate struct {
				Repository string `json:"repository"`
				Homepage   string `json:"homepage"`
			} `json:"crate"`
		}
		err = r.json(ctx, "crates.io", "/api/v1/crates/"+url.PathEscape(name), &d)
		found = []string{d.Crate.Repository, d.Crate.Homepage}
	case deps.Packagist:
		var d struct {
			Packages map[string][]struct {
				Source struct {
					URL string `json:"url"`
				} `json:"source"`
			} `json:"packages"`
		}
		err = r.json(ctx, "repo.packagist.org", "/p2/"+strings.ToLower(name)+".json", &d)
		for _, v := range d.Packages {
			if len(v) > 0 {
				found = append(found, v[0].Source.URL)
			}
		}
	case deps.RubyGems:
		var d struct {
			Changelog string `json:"changelog_uri"`
			Source    string `json:"source_code_uri"`
			Homepage  string `json:"homepage_uri"`
		}
		err = r.json(ctx, "rubygems.org", "/api/v1/gems/"+url.PathEscape(name)+".json", &d)
		found = []string{d.Source, d.Changelog, d.Homepage}
	}
	var out []repo
	for _, s := range found {
		if x, ok := parseRepo(s); ok && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	if len(out) > 0 {
		return out[:min(2, len(out))], nil
	}
	return nil, err
}

func (r *Registry) pom(ctx context.Context, name, version string) ([]string, error) {
	for i := 0; i < 3; i++ { // the address is often in the parent
		group, artifact, _ := strings.Cut(name, ":")
		var parts []string
		for _, s := range append(strings.Split(group, "."), artifact, version, artifact+"-"+version+".pom") {
			parts = append(parts, url.PathEscape(s))
		}
		b, err := r.get(ctx, "repo1.maven.org", "/maven2/"+strings.Join(parts, "/"))
		if err != nil {
			return nil, err
		}
		var d struct {
			URL string `xml:"url"`
			SCM struct {
				URL        string `xml:"url"`
				Connection string `xml:"connection"`
			} `xml:"scm"`
			Parent struct {
				Group    string `xml:"groupId"`
				Artifact string `xml:"artifactId"`
				Version  string `xml:"version"`
			} `xml:"parent"`
		}
		if err := xml.Unmarshal(b, &d); err != nil {
			return nil, errors.New("the package's POM could not be read")
		}
		found := []string{d.SCM.URL, d.SCM.Connection, d.URL}
		for _, s := range found {
			if _, ok := parseRepo(s); ok {
				return found, nil
			}
		}
		if d.Parent.Artifact == "" || strings.Contains(d.Parent.Version, "$") {
			break
		}
		name, version = d.Parent.Group+":"+d.Parent.Artifact, d.Parent.Version
	}
	return nil, nil
}

// goEscape writes capital letters the way the Go module proxy wants them.
func goEscape(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c >= 'A' && c <= 'Z' {
			b.WriteByte('!')
			c += 'a' - 'A'
		}
		b.WriteRune(c)
	}
	return b.String()
}

// tagVersion reads the version from a release tag. A repository can hold many
// packages: a tag that names another one is not ours.
var tagVersion = regexp.MustCompile(`^(.*?)[-_@/ ]?[vV]?(\d+(?:\.\d+)+(?:[-.+]?[0-9A-Za-z][0-9A-Za-z.+-]*)?)$`)

func versionOf(tag, name string) string {
	m := tagVersion.FindStringSubmatch(strings.TrimSpace(tag))
	if m == nil {
		return ""
	}
	before := strings.ToLower(strings.TrimRight(m[1], "-_@/ "))
	before = before[strings.LastIndexByte(before, '/')+1:]
	switch before {
	case "", "v", "release", "releases", "rel", "version", "ver", "r", "tag", "tags", strings.ToLower(name):
		return m[2]
	}
	return ""
}

type release struct{ version, text string }

func (r *Registry) read(ctx context.Context, rp repo, name, from, to string) *ReleaseNotes {
	between := func(v string) bool {
		return v != "" && verify.CompareVersions(v, strings.TrimPrefix(from, "v")) > 0 && verify.CompareVersions(v, to) <= 0
	}
	n := &ReleaseNotes{Source: "releases", URL: "https://" + rp.host + "/" + rp.path + "/releases"}
	var list []release
	var failed error
	if rp.host == "github.com" {
		for page := 1; page <= 3; page++ {
			var got []struct {
				Tag  string `json:"tag_name"`
				Body string `json:"body"`
			}
			if failed = r.json(ctx, "api.github.com", fmt.Sprintf("/repos/%s/releases?per_page=100&page=%d", rp.path, page), &got); failed != nil {
				break
			}
			older := false
			for _, g := range got {
				v := versionOf(g.Tag, name)
				if between(v) {
					list = append(list, release{v, g.Body})
				}
				older = older || v != "" && verify.CompareVersions(v, strings.TrimPrefix(from, "v")) <= 0
			}
			if len(got) < 100 || older && len(list) > 0 {
				break
			}
		}
	} else {
		n.URL = "https://gitlab.com/" + rp.path + "/-/releases"
		var got []struct {
			Tag  string `json:"tag_name"`
			Body string `json:"description"`
		}
		failed = r.json(ctx, "gitlab.com", "/api/v4/projects/"+url.PathEscape(rp.path)+"/releases?per_page=100", &got)
		for _, g := range got {
			if v := versionOf(g.Tag, name); between(v) {
				list = append(list, release{v, g.Body})
			}
		}
	}
	empty := !slices.ContainsFunc(list, func(x release) bool { return strings.TrimSpace(x.text) != "" })
	if empty {
		if logged, file := r.changelog(ctx, rp, between); len(logged) > 0 {
			list, failed = logged, nil
			n.Source, n.URL = "changelog", "https://"+rp.host+"/"+rp.path+map[bool]string{true: "/blob/HEAD/", false: "/-/blob/HEAD/"}[rp.host == "github.com"]+file
		}
	}
	if len(list) == 0 {
		n = &ReleaseNotes{URL: "https://" + rp.host + "/" + rp.path, Note: "The package has no release notes for these versions."}
		if failed != nil && !errors.Is(failed, errNotThere) {
			n.Note = "The release notes could not be read: " + shortErr(failed)
		}
		return n
	}
	slices.SortStableFunc(list, func(a, b release) int { return verify.CompareVersions(b.version, a.version) })
	list = slices.CompactFunc(list, func(a, b release) bool { return a.version == b.version })
	for i, x := range list {
		changes, breaking := readRelease(x.text)
		for _, b := range breaking {
			if len(n.Breaking) < maxBreaking {
				n.Breaking = append(n.Breaking, x.version+": "+b)
			}
		}
		if i < maxReleases {
			n.Releases = append(n.Releases, Release{Version: untrusted.Neutralise(x.version, 40), Changes: changes})
		}
	}
	if more := len(list) - maxReleases; more > 0 {
		n.Note = fmt.Sprintf("%d older releases are not listed here.", more)
	}
	return n
}

var changelogFiles = []string{"CHANGELOG.md", "CHANGES.md", "HISTORY.md", "CHANGELOG", "CHANGES.rst", "CHANGELOG.rst", "RELEASES.md", "NEWS.md", "History.md", "changelog.md", "CHANGES", "docs/changelog.md"}

// changelogHead is a heading that names a version, in Markdown or as a line
// with another line of signs under it.
var changelogHead = regexp.MustCompile(`^(?:#{1,4}\s*|\*\*)?\[?(?:[Vv]ersion |[Rr]elease )?[vV]?(\d+\.\d+(?:\.\d+)*(?:[-.]?[0-9A-Za-z]+)*)\]?(?:\([^)]*\))?(?:\*\*)?(?:\s*(?:$|[-–—(/|:].*|\d{4}-.*))`)

func (r *Registry) changelog(ctx context.Context, rp repo, between func(string) bool) ([]release, string) {
	for _, f := range changelogFiles {
		var b []byte
		var err error
		if rp.host == "github.com" {
			b, err = r.get(ctx, "raw.githubusercontent.com", "/"+rp.path+"/HEAD/"+f)
		} else {
			b, err = r.get(ctx, "gitlab.com", "/"+rp.path+"/-/raw/HEAD/"+f)
		}
		if err != nil {
			if errors.Is(err, errNotThere) {
				continue
			}
			return nil, ""
		}
		if list := sections(string(b), between); len(list) > 0 {
			return list, f
		}
	}
	return nil, ""
}

// sections cuts a changelog into the versions that between accepts.
func sections(text string, between func(string) bool) []release {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var out []release
	on := false
	for i, l := range lines {
		m := changelogHead.FindStringSubmatch(strings.TrimSpace(l))
		heading := strings.HasPrefix(l, "#") || strings.HasPrefix(l, "**") || i+1 < len(lines) && len(lines[i+1]) >= 3 && strings.Trim(strings.TrimSpace(lines[i+1]), "=-~^*") == ""
		if m != nil && heading {
			if on = between(m[1]); on {
				out = append(out, release{version: m[1]})
			}
			continue
		}
		if on {
			out[len(out)-1].text += l + "\n"
		}
	}
	return out
}

var (
	bulletLine    = regexp.MustCompile(`^\s*(?:[-*+•]|\d+[.)])\s+(.*)$`)
	headingLine   = regexp.MustCompile(`^\s*(?:#{1,6}\s*(.+?)\s*#*|\*\*([^*]+)\*\*:?)\s*$`)
	namesBreaking = regexp.MustCompile(`(?i)\bbreaking[- ]changes?\b|\bbreaking:|\*\*breaking\*\*|\[breaking\]|^\s*breaking\b|\bbackwards?[- ]incompatib|\bincompatible (?:api )?changes?\b|\bnot backwards?[- ]compatible\b|\b(?:drop(?:s|ped)?|remov(?:e|es|ed)) (?:the )?support (?:for|of)\b|\bno longer supports?\b|^[a-z]+(?:\([^)]*\))?!:|💥`)
	denies        = regexp.MustCompile(`(?i)\b(?:no|not a|non|without(?: any)?|zero)[- ](?:known )?breaking\b`)
	justLinks     = regexp.MustCompile(`(?i)^\W*(?:\*\*)?full changelog|^\s*(?:compare|diff)\b|^https?://\S+$|^\W*new contributors\b|made their first contribution`)
)

// readRelease takes the changes out of the text of a release, and the ones
// that its authors call breaking.
func readRelease(text string) (changes, breaking []string) {
	underBreaking := false
	inCode := false
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "```") {
			inCode = !inCode
			continue
		}
		if inCode || t == "" || strings.Trim(t, "=-~^*_") == "" {
			continue
		}
		if m := headingLine.FindStringSubmatch(t); m != nil {
			h := m[1] + m[2]
			underBreaking = namesBreaking.MatchString(h) && !denies.MatchString(h)
			continue
		}
		item := t
		m := bulletLine.FindStringSubmatch(l)
		if m != nil {
			item = m[1]
		}
		if justLinks.MatchString(item) {
			continue
		}
		clean := untrusted.Neutralise(item, maxNote)
		if clean == "" {
			continue
		}
		bad := underBreaking || namesBreaking.MatchString(item) && !denies.MatchString(item)
		if bad && len(breaking) < maxBreaking {
			breaking = append(breaking, clean)
		}
		if len(changes) < maxChanges && (m != nil || len(changes) == 0 || bad) {
			changes = append(changes, clean)
		}
	}
	return changes, breaking
}

// notesText shows the upgrade's facts in a pull request.
func (u *Upgrade) notesText() string {
	var b strings.Builder
	if len(u.Moved) > 0 {
		var l []string
		for _, m := range u.Moved[:min(12, len(u.Moved))] {
			switch {
			case m.From == "":
				l = append(l, "`"+m.Name+"` "+m.To+" (new)")
			case m.To == "":
				l = append(l, "`"+m.Name+"` "+m.From+" (gone)")
			default:
				l = append(l, "`"+m.Name+"` "+m.From+" to "+m.To)
			}
		}
		if more := len(u.Moved) - 12; more > 0 {
			l = append(l, fmt.Sprintf("%d more", more))
		}
		b.WriteString("\nThe new lock file also moves " + strings.Join(l, ", ") + ".\n")
	}
	n := u.Notes
	if n == nil {
		return b.String()
	}
	if len(n.Releases) == 0 {
		b.WriteString("\n" + n.Note)
		if u.Breaking {
			b.WriteString(" This is a major version change, so read about it before you merge.")
		}
		if n.URL != "" {
			b.WriteString(" Its source code: " + n.URL)
		}
		b.WriteString("\n")
		return b.String()
	}
	if len(n.Breaking) > 0 {
		fmt.Fprintf(&b, "\n**Breaking changes named by the authors of %s:**\n\n", u.Name)
		for _, l := range n.Breaking {
			b.WriteString("- " + l + "\n")
		}
	} else {
		b.WriteString("\nThe release notes name no breaking change.\n")
	}
	fmt.Fprintf(&b, "\n<details>\n<summary>What the authors of %s say about these versions</summary>\n\n", u.Name)
	for _, r := range n.Releases {
		b.WriteString("**" + r.Version + "**\n\n")
		for _, c := range r.Changes {
			b.WriteString("- " + c + "\n")
		}
		if len(r.Changes) == 0 {
			b.WriteString("- No text.\n")
		}
		b.WriteString("\n")
	}
	if n.Note != "" {
		b.WriteString(n.Note + "\n\n")
	}
	b.WriteString("Source: " + n.URL + "\n\n</details>\n")
	return b.String()
}
