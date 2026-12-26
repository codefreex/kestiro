// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package missions_test

import (
	"crypto/rand"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/missions"
	mt "github.com/codefreex/kestiro/pkg/missions/missionstest"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
)

func randomFrom(t *testing.T, alphabet string, n int) string {
	t.Helper()
	var b strings.Builder
	for i := 0; i < n; i++ {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		must(t, err)
		b.WriteByte(alphabet[k.Int64()])
	}
	return b.String()
}

var placeholder = regexp.MustCompile(`«KST_[A-Z_]+_\d+»`)

// WP-1 done item 6: a secret seeded in the project and one typed into the
// task never reach the model, the stored task, the event stream or the logs.
// The model call goes through the real router (redaction, budget) to a local
// model server; the model even echoes every placeholder it sees, which the
// router turns back into the real value, and the engine still redacts it.
func TestWP1_6_SeededSecretNeverInPromptsOrLogs(t *testing.T) {
	f := newFixture(t)
	awsID := "AKIA" + randomFrom(t, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)
	awsSecret := randomFrom(t, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 40)
	ghToken := "ghp_" + randomFrom(t, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 36)
	write(t, f.root, "config/settings.py", "AWS_ACCESS_KEY_ID = \""+awsID+"\"\nAWS_SECRET_ACCESS_KEY = \""+awsSecret+"\"\nREGION = \"eu-west-1\"\n")
	f.index()
	secrets := []string{awsID, awsSecret, ghToken}

	srv, err := mt.NewServer(func(n int, q mt.Request) string {
		echo := strings.Join(placeholder.FindAllString(q.All(), -1), " ")
		switch n {
		case 0:
			return mt.JSON([]string{"Read the settings", "Report"}, 1, "Reading the settings. I was given: "+echo, false,
				mt.Call("read_file", map[string]any{"path": "config/settings.py"}),
				mt.Call("code_search", map[string]any{"query": "AWS_SECRET_ACCESS_KEY " + echo}))
		default:
			return mt.JSON(nil, 2, "The key in config/settings.py should move to a secret store. Echo: "+echo+" "+q.Last(), true)
		}
	})
	must(t, err)
	defer srv.Close()

	cfg := config.Defaults()
	cfg.Providers = map[string]config.Provider{"localtest": {Kind: config.KindCompat, BaseURL: srv.URL, NoKey: true, Local: true}}
	cfg.Model.Default = "localtest:scripted"
	ledger := budget.New(f.db, budget.Limits{PerJobUSD: 5, PerDayUSD: 50, PerMonthUSD: 500})
	rt, err := router.New(router.Options{Config: cfg, Ledger: ledger, Timeout: 5 * time.Second})
	must(t, err)

	e := f.engine(missions.RouterModel(rt, budget.Scope{Project: f.root}))
	prompt := "Check config for leaked keys. My GitHub token is " + ghToken + " and the AWS id is " + awsID
	id, err := e.Start(f.ctx, f.spec(prompt, autonomy.AskFirst))
	must(t, err)
	d := wait(t, e, id, 10*time.Second)
	if d.Status != missions.StatusFinished {
		t.Fatalf("status %s %+v", d.Status, d.Error)
	}

	reqs := srv.Requests()
	if len(reqs) < 2 {
		t.Fatalf("model calls = %d", len(reqs))
	}
	sawPlaceholder := false
	for i, q := range reqs {
		all := q.All()
		for _, s := range secrets {
			if strings.Contains(all, s) {
				t.Errorf("model request %d contains a seeded secret", i)
			}
		}
		if placeholder.MatchString(all) || strings.Contains(all, "[REDACTED:") {
			sawPlaceholder = true
		}
	}
	if !sawPlaceholder {
		t.Error("expected the secrets to reach the model only as placeholders")
	}

	// Everything stored about the task.
	var dump strings.Builder
	for _, q := range []string{
		`SELECT data || history FROM missions`, `SELECT data FROM mission_turns`, `SELECT data FROM mission_calls`,
		`SELECT data FROM mission_spans`, `SELECT data FROM mission_events`, `SELECT text FROM knowledge_chunks`,
		`SELECT COALESCE(args,'') || COALESCE(result,'') || COALESCE(reason,'') || COALESCE(data,'') FROM guard_records`,
		`SELECT what || target || COALESCE(data,'') FROM approvals`,
	} {
		rows, err := f.db.QueryContext(f.ctx, q)
		if err != nil {
			continue // a table this build does not have
		}
		for rows.Next() {
			var s string
			if rows.Scan(&s) == nil {
				dump.WriteString(s)
				dump.WriteString("\n")
			}
		}
		rows.Close()
	}
	if dump.Len() == 0 {
		t.Fatal("nothing was stored")
	}
	f.logMu.Lock()
	logs := strings.Join(f.logs, "\n")
	f.logMu.Unlock()
	for _, s := range secrets {
		if strings.Contains(dump.String(), s) {
			t.Errorf("the database holds a seeded secret")
		}
		if strings.Contains(logs, s) {
			t.Errorf("the log holds a seeded secret")
		}
	}
	if !strings.Contains(dump.String(), "[REDACTED:") {
		t.Error("expected redaction markers in what was stored")
	}
}
