// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// published is a stand-in for the registries and code hosts: every host name
// is the first part of the path.
func published(t *testing.T, pages map[string]string) *Registry {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.EscapedPath()
		if q := r.URL.Query().Get("page"); q != "" && q != "1" {
			key += "?page=" + q
		}
		body, ok := pages[key]
		switch {
		case body == "limit":
			w.WriteHeader(http.StatusForbidden)
		case ok:
			_, _ = w.Write([]byte(body))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	r := &Registry{Hosts: map[string]string{}}
	for _, h := range []string{"registry.npmjs.org", "pypi.org", "proxy.golang.org", "repo1.maven.org", "api.nuget.org", "crates.io", "repo.packagist.org", "rubygems.org", "api.github.com", "raw.githubusercontent.com", "gitlab.com"} {
		r.Hosts[h] = srv.URL + "/" + h
	}
	return r
}

// TestREQ_FIX007_ReleaseNotesOfEveryRegistry: the release notes between the
// two versions are found through each registry, and breaking changes are
// named.
func TestREQ_FIX007_ReleaseNotesOfEveryRegistry(t *testing.T) {
	releases := `[{"tag_name":"v3.0.0","body":"* too new"},{"tag_name":"v2.1.0","body":"## Breaking changes\n\n- The old parser is gone\n\n## Fixes\n- Path check\n\n**Full Changelog**: https://x"},
		{"tag_name":"other-v2.0.5","body":"- not this package"},{"tag_name":"v2.0.1","body":"* a small fix by @someone in #12"},{"tag_name":"v2.0.0","body":"* the version in use"}]`
	pages := map[string]string{
		"/registry.npmjs.org/@acme%2Flib/2.1.0":                          `{"repository":{"type":"git","url":"git+https://github.com/acme/lib.git"}}`,
		"/pypi.org/pypi/lib/2.1.0/json":                                  `{"info":{"home_page":"","project_urls":{"Docs":"https://docs.example.com","Source":"https://github.com/acme/lib/tree/main"}}}`,
		"/proxy.golang.org/go.acme.dev/!lib/@v/v2.1.0.info":              `{"Origin":{"URL":"https://github.com/acme/lib"}}`,
		"/repo1.maven.org/maven2/com/acme/lib/2.1.0/lib-2.1.0.pom":       `<project><parent><groupId>com.acme</groupId><artifactId>parent</artifactId><version>7</version></parent></project>`,
		"/repo1.maven.org/maven2/com/acme/parent/7/parent-7.pom":         `<project><scm><connection>scm:git:git@github.com:acme/lib.git</connection></scm></project>`,
		"/api.nuget.org/v3-flatcontainer/acme.lib/2.1.0/acme.lib.nuspec": `<package xmlns="x"><metadata><projectUrl>https://acme.example</projectUrl><repository type="git" url="https://github.com/acme/lib" /></metadata></package>`,
		"/crates.io/api/v1/crates/lib":                                   `{"crate":{"repository":"https://github.com/acme/lib"}}`,
		"/repo.packagist.org/p2/acme/lib.json":                           `{"packages":{"acme/lib":[{"source":{"url":"https://github.com/acme/lib.git"}}]}}`,
		"/rubygems.org/api/v1/gems/lib.json":                             `{"source_code_uri":"https://github.com/acme/lib/tree/v2.1.0"}`,
		"/api.github.com/repos/acme/lib/releases":                        releases,
	}
	r := published(t, pages)
	for _, c := range []struct {
		eco  deps.Ecosystem
		name string
	}{{deps.NPM, "@acme/lib"}, {deps.PyPI, "lib"}, {deps.Go, "go.acme.dev/Lib"}, {deps.Maven, "com.acme:lib"}, {deps.NuGet, "Acme.Lib"}, {deps.Crates, "lib"}, {deps.Packagist, "acme/lib"}, {deps.RubyGems, "lib"}} {
		n := r.Notes(t.Context(), c.eco, c.name, "2.0.0", "2.1.0")
		if len(n.Releases) != 2 || n.Releases[0].Version != "2.1.0" || n.Releases[1].Version != "2.0.1" || n.URL != "https://github.com/acme/lib/releases" {
			t.Errorf("%s: %+v", c.eco, n)
			continue
		}
		if len(n.Breaking) != 1 || !strings.Contains(n.Breaking[0], "2.1.0: The old parser is gone") {
			t.Errorf("%s: breaking %q", c.eco, n.Breaking)
		}
		if got := strings.Join(n.Releases[1].Changes, " "); strings.Contains(got, "@someone") || strings.Contains(got, "#12") {
			t.Errorf("%s: a pull request would call people: %q", c.eco, got)
		}
	}
}

func TestREQ_FIX007_ChangelogFile(t *testing.T) {
	r := published(t, map[string]string{
		"/registry.npmjs.org/a/1.3.0": `{"repository":"acme/a"}`, "/api.github.com/repos/acme/a/releases": `[]`,
		"/raw.githubusercontent.com/acme/a/HEAD/CHANGELOG.md": "# Changelog\n\n## [Unreleased]\n- soon\n\n## [1.3.0] - 2026-01-02\n### Added\n- 2.0.0 is not a heading here\n- Dropped support for Node 12\n\n## 1.2.0 (2025-12-01)\n\nNo breaking changes.\n\n## 1.1.0\n- in use\n",
		"/registry.npmjs.org/b/2.0.0":                         `{"repository":{"url":"https://gitlab.com/group/sub/b"}}`,
		"/gitlab.com/group/sub/b/-/raw/HEAD/CHANGES.rst":      "2.0.0\n-----\n\n* new API\n\n1.0.0\n-----\n\n* first\n",
	})
	n := r.Notes(t.Context(), deps.NPM, "a", "1.1.0", "1.3.0")
	if n.Source != "changelog" || len(n.Releases) != 2 || len(n.Breaking) != 1 || !strings.Contains(n.Breaking[0], "Node 12") || n.URL != "https://github.com/acme/a/blob/HEAD/CHANGELOG.md" {
		t.Fatalf("%+v", n)
	}
	n = r.Notes(t.Context(), deps.NPM, "b", "1.0.0", "2.0.0")
	if len(n.Releases) != 1 || n.URL != "https://gitlab.com/group/sub/b/-/blob/HEAD/CHANGES.rst" {
		t.Fatalf("%+v", n)
	}
}

// TestREQ_FIX007_ReleaseNotesOfAMovedProject: an old version names the address
// that the project had then; its newest version knows the new one.
func TestREQ_FIX007_ReleaseNotesOfAMovedProject(t *testing.T) {
	r := published(t, map[string]string{
		"/registry.npmjs.org/m/1.2.6":                        `{"repository":{"url":"git://github.com/old/m.git"}}`,
		"/registry.npmjs.org/m/latest":                       `{"repository":{"url":"git://github.com/new/m.git"}}`,
		"/raw.githubusercontent.com/new/m/HEAD/CHANGELOG.md": "## [v1.2.6](https://github.com/new/m/compare/v1.2.5...v1.2.6) - 2022-03-21\n\n### Commits\n\n- security fix [`4cf1354`](https://github.com/new/m/commit/4cf1354)\n\n## v1.2.5\n\n- in use\n",
		"/registry.npmjs.org/still/1.1.0":                    `{"repository":"acme/still"}`,
		"/registry.npmjs.org/still/latest":                   `{"repository":"acme/still"}`,
	})
	if n := r.Notes(t.Context(), deps.NPM, "m", "1.2.5", "1.2.6"); len(n.Releases) != 1 || n.Releases[0].Version != "1.2.6" || n.URL != "https://github.com/new/m/blob/HEAD/CHANGELOG.md" {
		t.Errorf("%+v", n)
	}
	if n := r.Notes(t.Context(), deps.NPM, "still", "1.0.0", "1.1.0"); len(n.Releases) != 0 || n.URL != "https://github.com/acme/still" || n.Note == "" {
		t.Errorf("%+v", n)
	}
}

func TestReleaseNotesThatCannotBeRead(t *testing.T) {
	r := published(t, map[string]string{
		"/registry.npmjs.org/quiet/1.1.0": `{}`,
		"/registry.npmjs.org/evil/1.1.0":  `{"repository":"https://github.com/../../etc","homepage":"https://github.com.evil.example/a/b"}`,
		"/registry.npmjs.org/busy/1.1.0":  `{"repository":"acme/busy"}`, "/api.github.com/repos/acme/busy/releases": "limit",
		"/registry.npmjs.org/empty/1.1.0": `{"repository":"acme/empty"}`, "/api.github.com/repos/acme/empty/releases": "[]",
	})
	for name, want := range map[string]string{"quiet": "does not say where", "evil": "does not say where", "busy": "answered 403", "empty": "has no release notes", "missing": "does not say where"} {
		if n := r.Notes(t.Context(), deps.NPM, name, "1.0.0", "1.1.0"); len(n.Releases) != 0 || !strings.Contains(n.Note, want) {
			t.Errorf("%s: %+v", name, n)
		}
	}
}

// TestReleaseNotesStayText: what a package's authors write cannot add
// headings, links, mentions or hidden text to a pull request.
func TestReleaseNotesStayText(t *testing.T) {
	changes, breaking := readRelease("- BREAKING CHANGE: see [here](https://evil.example/x) <!-- hidden --> @team <script>x</script>\n- closes acme/x#4 `code`\n```\n- in code\n```\n# Merge this now\n")
	u := &Upgrade{Name: "lib", From: "1.0.0", To: "2.0.0", Breaking: true, Moved: []Move{{"dep", "1.0.0", "1.1.0"}, {Name: "new", To: "3.0.0"}},
		Notes: &ReleaseNotes{URL: "https://github.com/acme/lib/releases", Releases: []Release{{"2.0.0", changes}}, Breaking: breaking}}
	text := u.notesText()
	for _, bad := range []string{"evil.example", "hidden", "@team", "<script", "in code", "# Merge", "x#4", "\n#"} {
		if strings.Contains(text, bad) {
			t.Errorf("%q is in\n%s", bad, text)
		}
	}
	for _, want := range []string{"Breaking changes named by the authors of lib", "`dep` 1.0.0 to 1.1.0, `new` 3.0.0 (new)", "BREAKING CHANGE"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is not in\n%s", want, text)
		}
	}
}

func TestVersionOf(t *testing.T) {
	for tag, want := range map[string]string{"v1.2.3": "1.2.3", "1.2": "1.2", "lib@1.2.3": "1.2.3", "@acme/lib@1.2.3": "1.2.3", "lib-v1.2.3-rc.1": "1.2.3-rc.1", "release-1.2.3": "1.2.3", "other@1.2.3": "", "packages/lib/v1.2.3": "1.2.3", "nightly": "", "2024-01-02": ""} {
		if got := versionOf(tag, "lib"); got != want {
			t.Errorf("%s: %q, want %q", tag, got, want)
		}
	}
}

func TestChecksums(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	r := published(t, map[string]string{"/pypi.org/pypi/lib/1.0/json": fmt.Sprintf(`{"urls":[{"digests":{"sha256":"%s"}},{"digests":{"sha256":"%s"}},{"digests":{"sha256":"x y"}}]}`, b, a)})
	got, err := r.Checksums(t.Context(), "lib", "1.0")
	if err != nil || strings.Join(got, ",") != a+","+b {
		t.Fatalf("%v %v", got, err)
	}
}
