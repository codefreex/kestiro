// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// TestREQ_DET005_GitHubAdvisories runs against a server that answers like
// GET /advisories of the GitHub API.
func TestREQ_DET005_GitHubAdvisories(t *testing.T) {
	asked, limited := 0, false
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if limited {
			w.WriteHeader(403)
			return
		}
		if r.URL.Path != "/advisories" || r.Header.Get("Authorization") != "Bearer test" {
			t.Errorf("%s %v", r.URL, r.Header)
		}
		if strings.Contains(r.URL.RawQuery, "acme") {
			t.Error("the name of a private package was sent")
		}
		if r.URL.Query().Get("page") == "" {
			w.Header().Set("Link", fmt.Sprintf(`<%s/advisories?page=2>; rel="next", <https://other.example/x>; rel="last"`, srv.URL))
			fmt.Fprint(w, `[{"ghsa_id":"GHSA-aaaa-bbbb-cccc","cve_id":"CVE-2030-1","summary":"Flaw in merge","description":"Text","type":"reviewed","severity":"high","identifiers":[{"value":"GHSA-aaaa-bbbb-cccc"},{"value":"CVE-2030-1"}],
"cwes":[{"cwe_id":"CWE-1321"}],"cvss_severities":{"cvss_v3":{"vector_string":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","score":7.5},"cvss_v4":{"vector_string":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N","score":8.7}},
"vulnerabilities":[{"package":{"ecosystem":"npm","name":"deep"},"vulnerable_version_range":">= 1.0.0, < 1.4.2","first_patched_version":"1.4.2","vulnerable_functions":["merge"]},{"package":{"ecosystem":"npm","name":"deep"},"vulnerable_version_range":">= 2.0.0, < 2.1.0","first_patched_version":"2.1.0"}]}]`)
			return
		}
		fmt.Fprint(w, `[{"ghsa_id":"GHSA-dddd-eeee-ffff","summary":"Malware in evil","type":"malware","severity":"critical","vulnerabilities":[{"package":{"ecosystem":"npm","name":"evil"},"vulnerable_version_range":">= 0"}]},
{"ghsa_id":"GHSA-gggg-hhhh-iiii","summary":"Withdrawn","type":"reviewed","severity":"low","withdrawn_at":"2030-01-01T00:00:00Z","vulnerabilities":[{"package":{"ecosystem":"npm","name":"deep"},"vulnerable_version_range":">= 0"}]}]`)
	}))
	defer srv.Close()
	pkgs := []Package{{Ecosystem: NPM, Name: "deep", Version: "1.4.0"}, {Ecosystem: NPM, Name: "evil", Version: "9.9.9"}, {Ecosystem: NPM, Name: "@acme/secret-name", Version: "1.0.0", Private: true}}
	g := &GitHub{BaseURL: srv.URL, Token: "test", CacheDir: t.TempDir()}
	osv := Static{pkgs[0].Key(): {{ID: "PYSEC-2030-1", Aliases: []string{"CVE-2030-1"}, Summary: "Flaw", Severity: core.SevHigh, CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}}
	got, st, err := Sources{osv, g}.Lookup(context.Background(), pkgs)
	if err != nil || asked != 2 || len(st.Notes) != 0 {
		t.Fatalf("%v, %d requests, %+v", err, asked, st)
	}
	d := got[pkgs[0].Key()]
	if len(d) != 1 || d[0].ID != "GHSA-aaaa-bbbb-cccc" || !reflect.DeepEqual(d[0].Symbols, []string{"merge"}) || !reflect.DeepEqual(d[0].Fixed, []string{"1.4.2"}) || !strings.HasPrefix(d[0].CVSS, "CVSS:4.0/") || !reflect.DeepEqual(d[0].Aliases, []string{"CVE-2030-1", "PYSEC-2030-1"}) {
		t.Errorf("deep = %+v", d)
	}
	if e := got[pkgs[1].Key()]; len(e) != 1 || !e[0].Malicious || e[0].Severity != core.SevCritical {
		t.Errorf("evil = %+v", e)
	}
	// Again: from the cache.
	if _, _, err := g.Lookup(context.Background(), pkgs); err != nil || asked != 2 {
		t.Errorf("asked again (%d) %v", asked, err)
	}
	// The limit is reached: said plainly, OSV's answers stay.
	limited = true
	got, st, err = Sources{osv, &GitHub{BaseURL: srv.URL}}.Lookup(context.Background(), pkgs)
	if err != nil || len(got[pkgs[0].Key()]) != 1 || len(st.Notes) != 1 || !strings.Contains(st.Notes[0], "2 packages were not checked against GitHub") {
		t.Errorf("%v %+v", err, st)
	}
	off := &GitHub{BaseURL: "http://127.0.0.1:1", Offline: true}
	if _, st, err := off.Lookup(context.Background(), pkgs); err != nil || st.Unchecked != 2 {
		t.Errorf("offline: %+v %v", st, err)
	}
}
