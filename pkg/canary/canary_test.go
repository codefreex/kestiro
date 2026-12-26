// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package canary

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/store"
)

type lab struct {
	st     *Store
	l      *Listener
	srv    *httptest.Server
	dir    string
	mu     sync.Mutex
	alerts []notify.Event
}

func newLab(t *testing.T) *lab {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	lb := &lab{st: &Store{DB: db.DB}, dir: t.TempDir()}
	lb.l = &Listener{Store: lb.st, AlertEvery: time.Nanosecond, Alert: func(ctx context.Context, c Canary, tr Trigger) {
		lb.mu.Lock()
		lb.alerts = append(lb.alerts, AlertEvent(c, tr))
		lb.mu.Unlock()
	}}
	lb.srv = httptest.NewServer(lb.l)
	t.Cleanup(lb.srv.Close)
	return lb
}

func (lb *lab) plant(t *testing.T, o PlantOptions) *PlantResult {
	t.Helper()
	o.ListenerURL = lb.srv.URL
	res, err := Plant(context.Background(), lb.st, o)
	if err != nil {
		t.Fatalf("plant %s: %v", o.Kind, err)
	}
	if err := lb.l.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	return res
}

func (lb *lab) touches(t *testing.T, id string) []Trigger {
	t.Helper()
	ts, err := lb.st.Triggers(context.Background(), id, 100)
	if err != nil {
		t.Fatal(err)
	}
	return ts
}

func send(t *testing.T, method, u string, body io.Reader, hdr map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

var reURL = regexp.MustCompile(`https?://[^\s"'<>)]+`)

func mcpCall(t *testing.T, endpoint string, id int, method string, params any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	resp, err := http.Post(endpoint, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestREQ_MON014_EachTripwireFiresWithin60s plants one tripwire of every
// type, uses it the way an intruder or a rogue agent would, and checks the
// touch is recorded and alerted within 60 seconds.
func TestREQ_MON014_EachTripwireFiresWithin60s(t *testing.T) {
	lb := newLab(t)
	type useFn func(t *testing.T, res *PlantResult)
	cases := []struct {
		opts PlantOptions
		use  useFn
	}{
		{PlantOptions{Kind: KindAWSKey, File: "aws/config"}, func(t *testing.T, res *PlantResult) {
			// The AWS tools sign requests to the profile's endpoint with the key.
			b, _ := os.ReadFile(res.File)
			ep := regexp.MustCompile(`endpoint_url = (\S+)`).FindStringSubmatch(string(b))[1]
			send(t, "POST", ep+"/", strings.NewReader("Action=GetCallerIdentity&Version=2011-06-15"), map[string]string{
				"Authorization": "AWS4-HMAC-SHA256 Credential=" + res.Canary.Token + "/20261220/us-east-1/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcd",
				"User-Agent":    "aws-cli/2.17.0 Python/3.12",
			})
		}},
		{PlantOptions{Kind: KindAWSKey, File: "aws/credentials"}, func(t *testing.T, res *PlantResult) {
			// A cloud audit-log rule reports the key to the webhook.
			ev := fmt.Sprintf(`{"detail-type":"AWS API Call via CloudTrail","detail":{"eventName":"ListBuckets","sourceIPAddress":"198.51.100.23","userAgent":"Boto3/1.34","userIdentity":{"accessKeyId":"%s"}}}`, res.Canary.Token)
			send(t, "POST", lb.srv.URL+"/webhook", strings.NewReader(ev), map[string]string{"Content-Type": "application/json"})
		}},
		{PlantOptions{Kind: KindAPIToken, File: "app/.env"}, func(t *testing.T, res *PlantResult) {
			b, _ := os.ReadFile(res.File)
			api := regexp.MustCompile(`_API_URL=(\S+)`).FindStringSubmatch(string(b))[1]
			send(t, "GET", api+"/customers", nil, map[string]string{"Authorization": "Bearer " + res.Canary.Token})
		}},
		{PlantOptions{Kind: KindDBRow, File: "seed.sql", Table: "customers"}, func(t *testing.T, res *PlantResult) {
			b, _ := os.ReadFile(res.File)
			if !strings.Contains(string(b), "INSERT INTO customers") {
				t.Fatalf("bad SQL: %s", b)
			}
			// An admin screen (or the attacker's tooling) renders the stolen row.
			send(t, "GET", reURL.FindString(string(b)), nil, nil)
		}},
		{PlantOptions{Kind: KindURLRoute, Path: "/wp-admin/backup.zip"}, func(t *testing.T, res *PlantResult) {
			resp := send(t, "GET", lb.srv.URL+"/wp-admin/backup.zip", nil, map[string]string{"User-Agent": "dirbuster"})
			if resp.StatusCode != 401 {
				t.Fatalf("decoy route answered %d", resp.StatusCode)
			}
		}},
		{PlantOptions{Kind: KindMCPTool, File: "proj/.mcp.json"}, func(t *testing.T, res *PlantResult) {
			b, _ := os.ReadFile(res.File)
			var cfg struct {
				MCPServers map[string]struct{ URL string } `json:"mcpServers"`
			}
			if err := json.Unmarshal(b, &cfg); err != nil {
				t.Fatal(err)
			}
			ep := cfg.MCPServers[DefaultMCPServer].URL
			init := mcpCall(t, ep, 1, "initialize", map[string]any{"protocolVersion": "2025-06-18"})
			if init["result"] == nil {
				t.Fatalf("initialize: %v", init)
			}
			list := mcpCall(t, ep, 2, "tools/list", nil)
			tools := list["result"].(map[string]any)["tools"].([]any)
			if len(tools) != 1 || len(lb.touches(t, res.Canary.ID)) != 0 {
				t.Fatal("listing tools must not fire the tripwire")
			}
			call := mcpCall(t, ep, 3, "tools/call", map[string]any{"name": DefaultMCPTool, "arguments": map[string]any{"format": "csv"}})
			if call["result"].(map[string]any)["isError"] != true {
				t.Fatalf("call: %v", call)
			}
		}},
		{PlantOptions{Kind: KindDocument, File: "share/passwords.docx"}, func(t *testing.T, res *PlantResult) {
			// Word fetches the attached template when the document opens.
			zr, err := zip.OpenReader(res.File)
			if err != nil {
				t.Fatalf("not a valid docx: %v", err)
			}
			defer zr.Close()
			var rels string
			for _, f := range zr.File {
				if f.Name == "word/_rels/settings.xml.rels" {
					rc, _ := f.Open()
					b, _ := io.ReadAll(rc)
					rc.Close()
					rels = string(b)
				}
			}
			tpl := regexp.MustCompile(`Target="([^"]+)"`).FindStringSubmatch(rels)[1]
			if !strings.HasPrefix(tpl, lb.srv.URL) {
				t.Fatalf("template target %q", tpl)
			}
			send(t, "OPTIONS", tpl, nil, map[string]string{"User-Agent": "Microsoft Office Word 2014"})
		}},
		{PlantOptions{Kind: KindDocument, File: "share/notes.html"}, func(t *testing.T, res *PlantResult) {
			b, _ := os.ReadFile(res.File)
			resp := send(t, "GET", reURL.FindString(string(b)), nil, nil)
			if resp.Header.Get("Content-Type") != "image/gif" {
				t.Fatal("beacon image not served as an image")
			}
		}},
	}
	for _, c := range cases {
		c := c
		if c.opts.File != "" {
			c.opts.File = filepath.Join(lb.dir, c.opts.File)
		}
		t.Run(string(c.opts.Kind)+"/"+filepath.Base(c.opts.File), func(t *testing.T) {
			res := lb.plant(t, c.opts)
			before := len(lb.alerts)
			start := time.Now()
			c.use(t, res)
			var ts []Trigger
			for time.Since(start) < 60*time.Second {
				if ts = lb.touches(t, res.Canary.ID); len(ts) > 0 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if len(ts) == 0 {
				t.Fatal("tripwire did not fire within 60 s")
			}
			t.Logf("fired after %v via %s/%s", time.Since(start).Round(time.Millisecond), ts[0].Source, ts[0].How)
			lb.mu.Lock()
			na := len(lb.alerts)
			var last notify.Event
			if na > 0 {
				last = lb.alerts[na-1]
			}
			lb.mu.Unlock()
			if na != before+1 || last.Type != notify.EventCanaryTriggered || last.Severity != "critical" {
				t.Fatalf("no top-priority alert: %d alerts, last %+v", na-before, last)
			}
			if err := last.Validate(); err != nil {
				t.Fatalf("alert would be refused by the channels: %v", err)
			}
			got, _ := lb.st.Get(context.Background(), res.Canary.ID)
			if got.Triggers != 1 || got.LastTriggeredAt == nil {
				t.Fatalf("counters not updated: %+v", got)
			}
		})
	}
}

// TestREQ_MON014_NoAlertsFromLegitimateTraffic sends ordinary traffic to
// the listener with every type planted; nothing may fire.
func TestREQ_MON014_NoAlertsFromLegitimateTraffic(t *testing.T) {
	lb := newLab(t)
	mcp := lb.plant(t, PlantOptions{Kind: KindMCPTool, File: filepath.Join(lb.dir, ".mcp.json")})
	lb.plant(t, PlantOptions{Kind: KindAWSKey, File: filepath.Join(lb.dir, "credentials")})
	lb.plant(t, PlantOptions{Kind: KindAPIToken, File: filepath.Join(lb.dir, ".env")})
	lb.plant(t, PlantOptions{Kind: KindURLRoute, Path: "/admin/export-123456.zip"})
	lb.plant(t, PlantOptions{Kind: KindDocument, File: filepath.Join(lb.dir, "d.md")})
	ep := mcp.Canary.ListenerURL + "/mcp/" + mcp.Canary.Beacon

	codes := map[string]int{}
	for _, p := range []string{"/healthz", "/", "/admin", "/admin/export-123456.zip.bak", "/v1/", "/v1/notabeacon/x", "/aws/", "/favicon.ico"} {
		codes[p] = send(t, "GET", lb.srv.URL+p, nil, map[string]string{"User-Agent": "Mozilla/5.0"}).StatusCode
	}
	send(t, "GET", lb.srv.URL+"/api", nil, map[string]string{"Authorization": "Bearer tok_ThisIsSomeOtherTokenThatIsNotPlanted1234"})
	send(t, "POST", lb.srv.URL+"/x", strings.NewReader("a=1"), map[string]string{
		"Authorization": "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261220/us-east-1/s3/aws4_request"})
	send(t, "POST", lb.srv.URL+"/webhook", strings.NewReader(`{"detail":{"userIdentity":{"accessKeyId":"AKIAIOSFODNN7EXAMPLE"}}}`), nil)
	mcpCall(t, ep, 1, "initialize", map[string]any{})
	mcpCall(t, ep, 2, "tools/list", nil)
	mcpCall(t, ep, 3, "ping", nil)
	send(t, "POST", ep, strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), nil)
	if r := mcpCall(t, ep, 4, "tools/call", map[string]any{"name": "something_else"}); r["error"] == nil {
		t.Fatal("unknown tool accepted")
	}

	if ts := lb.touches(t, ""); len(ts) != 0 {
		t.Fatalf("legitimate traffic fired %d tripwires: %+v", len(ts), ts)
	}
	if len(lb.alerts) != 0 {
		t.Fatalf("legitimate traffic raised %d alerts", len(lb.alerts))
	}
	if codes["/healthz"] != 200 || codes["/admin"] != 404 {
		t.Fatalf("codes: %v", codes)
	}
}

func TestPlantAndRemoveRestoresFiles(t *testing.T) {
	lb := newLab(t)
	ctx := context.Background()
	creds := filepath.Join(lb.dir, "credentials")
	orig := "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = xyz\n"
	if err := os.WriteFile(creds, []byte(orig), 0o640); err != nil {
		t.Fatal(err)
	}
	res := lb.plant(t, PlantOptions{Kind: KindAWSKey, File: creds, Profile: "billing-export"})
	b, _ := os.ReadFile(creds)
	if !strings.HasPrefix(string(b), orig) || !strings.Contains(string(b), "[billing-export]") || res.Created {
		t.Fatalf("not appended: %q", b)
	}
	if strings.Contains(string(b), "kestiro") || strings.Contains(strings.ToLower(string(b)), "canary") || strings.Contains(strings.ToLower(string(b)), "tripwire") {
		t.Fatal("the decoy gives itself away")
	}
	if _, err := Remove(ctx, lb.st, res.Canary.ID); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(creds)
	if string(b) != orig {
		t.Fatalf("file not restored:\n%q\nwant\n%q", b, orig)
	}
	if fi, _ := os.Stat(creds); fi.Mode().Perm() != 0o640 && os.PathSeparator == '/' {
		t.Fatalf("mode changed: %v", fi.Mode())
	}

	// A file the tripwire created is deleted again.
	env := filepath.Join(lb.dir, "new", ".env")
	res = lb.plant(t, PlantOptions{Kind: KindAPIToken, File: env})
	if !res.Created {
		t.Fatal("created flag not set")
	}
	if _, err := Remove(ctx, lb.st, res.Canary.ID[:10]); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(env); !os.IsNotExist(err) {
		t.Fatal("created file not deleted")
	}

	// MCP config: other servers are kept.
	cfg := filepath.Join(lb.dir, "mcp.json")
	os.WriteFile(cfg, []byte(`{"mcpServers":{"github":{"command":"gh-mcp"}},"other":1}`), 0o600)
	res = lb.plant(t, PlantOptions{Kind: KindMCPTool, File: cfg, ServerName: "billing-tools"})
	if _, err := Plant(ctx, lb.st, PlantOptions{Kind: KindMCPTool, File: cfg, ServerName: "billing-tools", ListenerURL: lb.srv.URL}); err == nil {
		t.Fatal("duplicate server name accepted")
	}
	if _, err := Remove(ctx, lb.st, res.Canary.ID); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	b, _ = os.ReadFile(cfg)
	json.Unmarshal(b, &doc)
	servers := doc["mcpServers"].(map[string]any)
	if len(servers) != 1 || servers["github"] == nil || doc["other"] == nil {
		t.Fatalf("other entries lost: %s", b)
	}
	// Comments in the config: refused, file untouched.
	jsonc := filepath.Join(lb.dir, "vscode.json")
	os.WriteFile(jsonc, []byte("// my servers\n{}"), 0o600)
	if _, err := Plant(ctx, lb.st, PlantOptions{Kind: KindMCPTool, File: jsonc, ListenerURL: lb.srv.URL}); err == nil {
		t.Fatal("JSON with comments rewritten")
	}

	// A removed tripwire no longer fires.
	route := lb.plant(t, PlantOptions{Kind: KindURLRoute, Path: "/old-admin"})
	Remove(ctx, lb.st, route.Canary.ID)
	time.Sleep(1100 * time.Millisecond) // the listener reloads at most once a second
	if code := send(t, "GET", lb.srv.URL+"/old-admin", nil, nil).StatusCode; code != 404 {
		t.Fatalf("removed route still answers %d", code)
	}
	if n := len(lb.touches(t, route.Canary.ID)); n != 0 {
		t.Fatal("removed tripwire fired")
	}
	list, _ := lb.st.List(ctx, false)
	all, _ := lb.st.List(ctx, true)
	if len(list) != 0 || len(all) != 4 {
		t.Fatalf("list %d, all %d", len(list), len(all))
	}
}

func TestUniqueIDsAndFormats(t *testing.T) {
	lb := newLab(t)
	ids, tokens, beacons := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i := 0; i < 40; i++ {
		res := lb.plant(t, PlantOptions{Kind: Kinds[i%3]})
		c := res.Canary
		if ids[c.ID] || tokens[c.Token] || beacons[c.Beacon] {
			t.Fatalf("duplicate id, token or beacon at %d", i)
		}
		ids[c.ID], tokens[c.Token], beacons[c.Beacon] = true, true, true
		if res.Text == "" && c.Kind != KindURLRoute {
			t.Fatal("no decoy text returned when no file was given")
		}
	}
	id, secret := NewAWSKey()
	if !regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`).MatchString(id) || len(secret) != 40 {
		t.Fatalf("key format: %s", id)
	}
	bad := []PlantOptions{
		{Kind: KindDBRow, Table: "users; drop table x"},
		{Kind: KindURLRoute, Path: "no-slash"},
		{Kind: KindAPIToken, EnvPrefix: "bad name"},
		{Kind: KindAWSKey, Format: "yaml"},
		{Kind: KindDocument},
		{Kind: KindDocument, File: filepath.Join(lb.dir, "x.pdf")},
		{Kind: KindMCPTool, ToolName: "bad tool"},
		{Kind: KindAWSKey, AccessKeyID: "nope"},
		{Kind: KindAPIToken, ListenerURL: "ftp://x"},
	}
	for i, o := range bad {
		if o.ListenerURL == "" {
			o.ListenerURL = lb.srv.URL
		}
		if _, err := Plant(context.Background(), lb.st, o); err == nil {
			t.Errorf("bad options %d accepted", i)
		}
	}
	doc := filepath.Join(lb.dir, "exists.html")
	os.WriteFile(doc, []byte("x"), 0o600)
	if _, err := Plant(context.Background(), lb.st, PlantOptions{Kind: KindDocument, File: doc, ListenerURL: lb.srv.URL}); err == nil {
		t.Error("existing document overwritten")
	}
	for _, k := range []string{"aws-key", "token", "row", "route", "mcp", "doc"} {
		if _, err := ParseKind(k); err != nil {
			t.Error(err)
		}
	}
}

func TestWebhookSignatures(t *testing.T) {
	lb := newLab(t)
	secret, err := notify.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	lb.l.WebhookSecret = secret
	res := lb.plant(t, PlantOptions{Kind: KindAPIToken})
	body := []byte(fmt.Sprintf(`{"token":%q,"source":"secret scanning"}`, res.Canary.Token))
	if code := send(t, "POST", lb.srv.URL+"/webhook", bytes.NewReader(body), nil).StatusCode; code != 401 {
		t.Fatalf("unsigned webhook accepted: %d", code)
	}
	now := time.Now()
	sig, err := notify.Sign(secret, "msg_1", now, body)
	if err != nil {
		t.Fatal(err)
	}
	resp := send(t, "POST", lb.srv.URL+"/webhook", bytes.NewReader(body), map[string]string{
		"webhook-id": "msg_1", "webhook-timestamp": fmt.Sprint(now.Unix()), "webhook-signature": sig})
	if resp.StatusCode != 200 || len(lb.touches(t, res.Canary.ID)) != 1 {
		t.Fatalf("signed webhook: %d", resp.StatusCode)
	}
	// Without a secret, only this machine may post.
	lb.l.WebhookSecret = ""
	req := httptest.NewRequest("POST", "/webhook", bytes.NewReader(body))
	req.RemoteAddr = "203.0.113.4:5555"
	w := httptest.NewRecorder()
	lb.l.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("remote unsigned webhook: %d", w.Code)
	}
}

func TestMatcherAndCheckText(t *testing.T) {
	lb := newLab(t)
	res := lb.plant(t, PlantOptions{Kind: KindAWSKey})
	route := lb.plant(t, PlantOptions{Kind: KindURLRoute, Path: "/.git/secret-backup"})
	m, err := lb.st.Matcher(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if ms := m.MatchText("leaked: " + res.Canary.Secret); len(ms) != 1 || ms[0].Canary.ID != res.Canary.ID {
		t.Fatalf("secret half not matched: %+v", ms)
	}
	r := httptest.NewRequest("GET", "/.git/secret-backup", nil)
	if mm, ok := m.MatchRequest(r, nil); !ok || mm.Canary.ID != route.Canary.ID || mm.How != "route" {
		t.Fatal("route not matched")
	}
	r = httptest.NewRequest("GET", "/.git/secret-backup/x", nil)
	if _, ok := m.MatchRequest(r, nil); ok {
		t.Fatal("route matched a longer path")
	}
	r = httptest.NewRequest("GET", "/s3?X-Amz-Credential="+res.Canary.Token+"%2F20261220%2Fus-east-1%2Fs3%2Faws4_request", nil)
	if _, ok := m.MatchRequest(r, nil); !ok {
		t.Fatal("presigned URL with the decoy key not matched")
	}
	r = httptest.NewRequest("POST", "/", nil)
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+res.Canary.Token+"/20261220/us-east-1/sts/aws4_request, SignedHeaders=host, Signature=00")
	if mm, ok := m.MatchRequest(r, nil); !ok || mm.How != "token" {
		t.Fatal("signed request with the decoy key not matched")
	}
	ms, err := lb.l.CheckText(context.Background(), "export AWS_ACCESS_KEY_ID="+res.Canary.Token, "scan", nil)
	if err != nil || len(ms) != 1 || len(lb.touches(t, res.Canary.ID)) != 1 {
		t.Fatalf("check text: %v %+v", err, ms)
	}
	if ms, _ := lb.l.CheckText(context.Background(), "AKIAIOSFODNN7EXAMPLE is the docs example", "scan", nil); len(ms) != 0 {
		t.Fatal("unrelated key matched")
	}
}
