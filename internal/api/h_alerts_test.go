// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
)

// inbox is a webhook receiver that keeps what it gets.
type inbox struct {
	*httptest.Server
	mu   sync.Mutex
	got  []string
	fail bool
}

func newInbox(t *testing.T) *inbox {
	t.Helper()
	in := &inbox{}
	in.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		in.mu.Lock()
		defer in.mu.Unlock()
		if in.fail {
			w.WriteHeader(500)
			return
		}
		in.got = append(in.got, string(b))
	}))
	t.Cleanup(in.Close)
	return in
}

func (in *inbox) all() string {
	in.mu.Lock()
	defer in.mu.Unlock()
	return strings.Join(in.got, "\n")
}

func (in *inbox) wait(t *testing.T, want string) string {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(30 * time.Millisecond) {
		if s := in.all(); strings.Contains(s, want) {
			return s
		}
	}
	t.Fatalf("no alert with %q; got %s", want, in.all())
	return ""
}

// The alert settings, walked against the contract.
func TestAlerts_ContractWalk(t *testing.T) {
	t.Setenv("KESTIRO_KEY_PASSPHRASE", "a long test passphrase")
	e := newTestEnv(t)
	o := loadMergedOpenAPI(t)
	in := newInbox(t)
	type step struct {
		id, method, path string
		body             any
	}
	hook := map[string]any{"kind": "webhook", "settings": map[string]any{"label": "Ops", "url": in.URL}, "categories": []string{"approvals", "jobs"}}
	steps := []step{
		{"getAlerts", "GET", "/alerts", nil},
		{"addAlertChannel", "POST", "/alerts/channels", hook},
		{"changeAlertChannel", "PATCH", "/alerts/channels/webhook-ops", map[string]any{"ignore_quiet": true}},
		{"testAlertChannel", "POST", "/alerts/channels/webhook-ops/test", nil},
		{"setAlertRules", "PUT", "/alerts/rules", map[string]any{"quiet": map[string]any{"enabled": true, "from": "22:00", "to": "07:00", "hold_urgent": false}, "group_seconds": 30, "max_per_minute": 5, "reminder_minutes": 3, "due_days": map[string]any{"critical": 5, "high": 20, "medium": 60, "low": 0}}},
		{"saveApprover", "PUT", "/alerts/people/pat", map[string]any{"email": "pat@example.com", "roles": []string{"dba"}}},
		{"getAlerts", "GET", "/alerts", nil},
		{"listSentAlerts", "GET", "/alerts/sent", nil},
		{"removeApprover", "DELETE", "/alerts/people/pat", nil},
		{"removeAlertChannel", "DELETE", "/alerts/channels/webhook-ops", nil},
	}
	ops := map[string]apiOp{}
	for _, op := range o.ops() {
		if strings.HasPrefix(op.Path, "/alerts") {
			ops[op.ID] = op
		}
	}
	for _, s := range steps {
		op, ok := ops[s.id]
		if !ok {
			t.Fatalf("no operation %s", s.id)
		}
		res := e.send(s.method, "/api/v1"+s.path, s.body)
		doc, ok := o.response(op, res.StatusCode)
		if res.StatusCode >= 300 || !ok {
			t.Errorf("%s: %d %s", s.id, res.StatusCode, res.body)
			continue
		}
		if schema := o.schemaFor(doc, res.Header.Get("Content-Type")); schema != nil && len(res.body) > 0 {
			var v any
			if err := json.Unmarshal(res.body, &v); err != nil {
				t.Fatal(err)
			}
			for _, m := range o.validate(schema, v, "body") {
				t.Errorf("%s: %s", s.id, m)
			}
		}
	}
	if len(ops) != 9 {
		t.Fatalf("%d operations, want 9", len(ops))
	}
	for _, c := range []step{
		{"", "POST", "/alerts/channels", map[string]any{"kind": "pigeon"}},
		{"", "POST", "/alerts/channels", map[string]any{"kind": "webhook", "settings": map[string]any{"url": "http://example.com/x"}}},
		{"", "PUT", "/alerts/rules", map[string]any{"quiet": map[string]any{"enabled": true, "from": "25:00", "to": "07:00"}, "max_per_minute": 5}},
	} {
		if r := e.send(c.method, "/api/v1"+c.path, c.body); r.StatusCode != 422 {
			t.Errorf("%s %v: %d %s", c.path, c.body, r.StatusCode, r.body)
		}
	}
	if r := e.send("PATCH", "/api/v1/alerts/channels/nope", map[string]any{}); r.StatusCode != 404 {
		t.Errorf("no channel: %d", r.StatusCode)
	}
}

// Secrets given to the console go to the key store and never come back, not
// in answers, not in the audit log.
func TestREQ_MON012_ConsoleKeepsChannelSecrets(t *testing.T) {
	t.Setenv("KESTIRO_KEY_PASSPHRASE", "a long test passphrase")
	e := newTestEnv(t)
	const hook = "https://hooks.slack.com/services/T000/B000/abcdefTESTONLYabcdef"
	r := e.send("POST", "/api/v1/alerts/channels", map[string]any{"kind": "slack", "secrets": map[string]string{"url": hook}})
	if r.StatusCode != 201 || strings.Contains(string(r.body), "abcdefTESTONLY") {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	// A secret under a wrong name is refused, not dropped without a word.
	if r := e.send("POST", "/api/v1/alerts/channels", map[string]any{"kind": "webhook", "settings": map[string]any{"url": "https://example.com/hook"}, "secrets": map[string]string{"signing_secret": "whsec_x"}}); r.StatusCode != 422 {
		t.Fatalf("unknown secret: %d %s", r.StatusCode, r.body)
	}
	for _, p := range []string{"/alerts", "/alerts/sent", "/activity", "/audit"} {
		if b := string(e.get("/api/v1" + p).body); strings.Contains(b, "abcdefTESTONLY") {
			t.Errorf("%s shows the secret: %s", p, b)
		}
	}
	rows, err := e.db.Query(`SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		tables = append(tables, n)
	}
	rows.Close()
	for _, n := range tables {
		rs, err := e.db.Query(`SELECT * FROM "` + n + `"`)
		if err != nil {
			continue
		}
		cols, _ := rs.Columns()
		for rs.Next() {
			vals := make([]any, len(cols))
			ptr := make([]any, len(cols))
			for i := range vals {
				ptr[i] = &vals[i]
			}
			_ = rs.Scan(ptr...)
			for i, v := range vals {
				s, _ := v.(string)
				if b, ok := v.([]byte); ok {
					s = string(b)
				}
				if strings.Contains(s, "abcdefTESTONLY") {
					t.Errorf("%s.%s holds the secret", n, cols[i])
				}
			}
		}
		rs.Close()
	}
}

// Choosing who is told is a person's decision.
func TestREQ_MON012_OnlyAPersonChangesAlerts(t *testing.T) {
	e := newTestEnv(t, func(o *Options) { o.Interactive = false })
	for _, c := range [][2]string{{"PUT", "/alerts/rules"}, {"POST", "/alerts/channels"}, {"PATCH", "/alerts/channels/x"}, {"DELETE", "/alerts/channels/x"},
		{"POST", "/alerts/channels/x/test"}, {"PUT", "/alerts/people/eve"}, {"DELETE", "/alerts/people/pat"}} {
		if r := e.send(c[0], "/api/v1"+c[1], map[string]any{}); r.StatusCode != 403 {
			t.Errorf("%s %s: %d", c[0], c[1], r.StatusCode)
		}
	}
	if r := e.get("/api/v1/alerts"); r.StatusCode != 200 {
		t.Errorf("read: %d", r.StatusCode)
	}
}

// INT-012: fixes, Guard, Recovery and the disclosure desk ask through one
// service, a person answers all of them at one address, everyone hears of
// all of them the same way, and an approval works once, for its asker.
func TestREQ_INT012_OneApprovalServiceForAllFour(t *testing.T) {
	t.Setenv("KESTIRO_KEY_PASSPHRASE", "a long test passphrase")
	e := newTestEnv(t)
	in := newInbox(t)
	if r := e.send("POST", "/api/v1/alerts/channels", map[string]any{"kind": "webhook", "settings": map[string]any{"url": in.URL}}); r.StatusCode != 201 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	svc := approvals.New(e.db, approvals.Options{})
	ids := map[approvals.Source]string{}
	for src, what := range map[approvals.Source]string{
		approvals.SourceFix: "Merge the fix for KST-1", approvals.SourceGuard: "Run a database migration",
		approvals.SourceRecovery: "Write 12 rows back", approvals.SourceDisclosure: "Send the report to the vendor"} {
		r, err := svc.Request(t.Context(), approvals.Request{Source: src, Kind: "test_" + string(src), Who: "agent", What: what, Target: "shop", Digest: "sha256:" + string(src), Timeout: 10 * time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		ids[src] = r.ID
		in.wait(t, what)
		var told struct {
			Items []AlertSentView `json:"items"`
		}
		for i := 0; ; i++ {
			e.get("/api/v1/alerts/sent?approval_id="+url.QueryEscape(r.ID)).json(t, &told)
			if len(told.Items) == 1 && told.Items[0].OK && strings.Contains(told.Items[0].Title, what) {
				break
			}
			if i == 100 {
				t.Fatalf("who was told about %s: %+v", src, told.Items)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	var page struct {
		Items []Approval `json:"items"`
	}
	e.get("/api/v1/approvals?status=pending").json(t, &page)
	seen := map[string]bool{}
	for _, a := range page.Items {
		seen[a.ID] = true
	}
	for src, id := range ids {
		if !seen[id] {
			t.Fatalf("%s is not in the list", src)
		}
		if r := e.send("POST", "/api/v1/approvals/"+url.PathEscape(id)+"/decide", map[string]any{"decision": "approve", "reason": "checked"}); r.StatusCode != 200 {
			t.Fatalf("%s: %d %s", src, r.StatusCode, r.body)
		}
		if _, err := svc.Consume(t.Context(), id, "sha256:something else"); err == nil {
			t.Fatalf("%s: the approval worked for another action", src)
		}
		if _, err := svc.Consume(t.Context(), id, "sha256:"+string(src)); err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		if _, err := svc.Consume(t.Context(), id, "sha256:"+string(src)); err == nil {
			t.Fatalf("%s: the approval worked twice", src)
		}
	}
}
