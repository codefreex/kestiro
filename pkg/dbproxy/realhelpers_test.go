// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Programs that use the session helpers (integrations/) with every library
// of their language run behind the proxy without a change, and everything
// they do is recorded for the session that the proxy signed in, whatever
// they say about themselves. KESTIRO_TEST_HELPERS names the programs; see
// integrations/README.md.
func TestREQ_GRD017_HelperLibrariesBehindTheProxy(t *testing.T) {
	list := strings.Fields(os.Getenv("KESTIRO_TEST_HELPERS"))
	if len(list) == 0 {
		t.Skip("KESTIRO_TEST_HELPERS names the programs, for example node=/path/run-node.sh")
	}
	for _, item := range list {
		lang, program, _ := strings.Cut(item, "=")
		run := func(t *testing.T, env *testEnv, name, address string, text func(string) string) {
			t.Helper()
			cmd := exec.Command("sh", program)
			cmd.Env = append(os.Environ(), "PROOF_PG=", "PROOF_MYSQL=", "PROOF_MARIADB=", "PROOF_SQLITE=", name+"="+address)
			out, err := cmd.CombinedOutput()
			done := strings.Count("\n"+string(out), "\nproof "+lang+"/")
			if err != nil || done == 0 || strings.Contains(string(out), "failed "+lang+"/") {
				t.Errorf("%s: %v\n%s", program, err, out)
			}
			if n := text(`SELECT CAST(COUNT(*) AS CHAR(9)) FROM work WHERE kind = 'lost'`); strings.TrimSpace(n) != "0" {
				t.Errorf("%s rows of work that failed are there", n)
			}
			other := text(`SELECT CAST(COUNT(*) AS CHAR(9)) FROM kestiro_changes WHERE COALESCE(session_id, '') <> '` + env.sessionID() + `' OR COALESCE(actor, '') <> 'agent'`)
			all := text(`SELECT CAST(COUNT(*) AS CHAR(9)) FROM kestiro_changes`)
			if strings.TrimSpace(other) != "0" || strings.TrimSpace(all) == "0" {
				t.Errorf("%s of %s changes are not recorded for the proxy's session", other, all)
			}
			t.Logf("%d libraries, %s changes", done, strings.TrimSpace(all))
		}
		t.Run(lang+"/postgres", func(t *testing.T) {
			if os.Getenv("KESTIRO_TEST_NO_POSTGRES") != "" {
				t.Skip("no PostgreSQL in this run")
			}
			r := newRealPG(t, enforcePolicy, `CREATE TABLE work(id SERIAL PRIMARY KEY, who VARCHAR(80), kind VARCHAR(20), n INTEGER)`)
			r.capture()
			r.proxy.o.UpstreamTLS = TLSDisable // the programs ask for encryption up to the proxy, and sign-in passes through
			u, _ := url.Parse(r.via)
			u.RawQuery = "sslmode=require"
			run(t, r.testEnv, "PROOF_PG", u.String(), r.text)
		})
		t.Run(lang+"/mysql", func(t *testing.T) {
			r := newRealMy(t, enforcePolicy, true, nil, `CREATE TABLE work(id INTEGER AUTO_INCREMENT PRIMARY KEY, who VARCHAR(80), kind VARCHAR(20), n INTEGER)`)
			u := url.URL{Scheme: "mysql", User: url.UserPassword(r.cfg.User, r.cfg.Passwd), Host: r.addr, Path: "/" + r.cfg.DBName}
			name := "PROOF_MYSQL"
			if string(r.tg.Engine) == "mariadb" {
				name = "PROOF_MARIADB"
			}
			run(t, r.testEnv, name, u.String(), func(q string) string { return r.text(q) })
		})
	}
}
