// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package protect

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"
)

type modeCase struct {
	Method   string `json:"method"`
	Path     string `json:"path"`
	Call     string `json:"call"`
	Rule     string `json:"rule"`
	Category string `json:"category"`
	Want     Mode   `json:"want"`
}

type tempCase struct {
	Note   string   `json:"note"`
	Method string   `json:"method"`
	Path   string   `json:"path"`
	Inputs []Input  `json:"inputs"`
	Want   []string `json:"want"`
}

type settingsVectors struct {
	Format    string          `json:"format"`
	PublicKey string          `json:"public_key"`
	Token     string          `json:"token"`
	Signed    *Envelope       `json:"signed"`
	Changed   *Envelope       `json:"changed"`
	AsRules   *Envelope       `json:"as_rules"`
	NewRules  *Envelope       `json:"new_rules"`
	Config    json.RawMessage `json:"config"`
	Modes     []modeCase      `json:"modes"`
	Temp      []tempCase      `json:"temp"`
}

const settingsFile = "../spec/settings-vectors.json"

// testSeed signs the shared settings cases. It protects nothing.
var testSeed = bytes.Repeat([]byte{7}, ed25519.SeedSize)

func seal(purpose string, b []byte, k ed25519.PrivateKey) *Envelope {
	return &Envelope{Payload: base64.StdEncoding.EncodeToString(b), Key: "test",
		Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(k, append([]byte(purpose+"\n"), b...)))}
}

func buildSettingsVectors(t *testing.T) *settingsVectors {
	k := ed25519.NewKeyFromSeed(testSeed)
	past, future := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	c := Config{Format: configFormat, Version: 5, App: "app_test", Mode: Monitor,
		Calls:  map[string]Mode{CallSQL: Block, CallFile: Off},
		Rules:  map[string]Mode{"xss.script": Off, "command_injection": Block},
		Routes: []Route{{Path: "/admin", Mode: Block}, {Path: "/admin/reports", Method: "GET", Calls: map[string]Mode{CallSQL: Monitor, CallFile: Block}}, {Path: "/open", Mode: Off}},
		TempRules: []*TempRule{
			{ID: "t1", Title: "Temporary block: id", Attack: "sql_injection", Method: "GET", Path: "/items", Param: "id", AllowPattern: "[0-9]+", Mode: Block},
			{ID: "t2", Title: "Temporary block: note", Attack: "command_injection", Path: "/run", PathMatch: "exact", Param: "host", Mode: Block, ExpiresAt: &future},
			{ID: "t3", Title: "Old", Attack: "all", Path: "/old", Mode: Block, ExpiresAt: &past},
			{ID: "t4", Title: "Closed", Attack: "all", Path: "/closed", Mode: Monitor},
			{ID: "t5", Title: "Any script", Attack: "cross_site_scripting", Path: "/post", Mode: Block},
			{ID: "t6", Title: "Fetch", Attack: "server_side_request_forgery", Path: "/fetch", Param: "url", Mode: Block},
		},
		AllowHosts: []string{"localhost:3000"}, OnLoss: "monitor", LossAfter: 30}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	signed := seal(configFormat, b, k)
	changed := *signed
	changed.Payload = base64.StdEncoding.EncodeToString(bytes.Replace(b, []byte(`"monitor"`), []byte(`"off"`), 1))
	var rules map[string]any
	if err := json.Unmarshal(builtinRules, &rules); err != nil {
		t.Fatal(err)
	}
	rules["version"] = 2
	// A small rule update: one request rule is enough to see it arrive.
	rules["request"] = []any{map[string]any{"id": "new.rule", "category": "bot", "severity": "low", "title": "New rule", "in": []string{"query"}, "form": "lower", "re": []string{"new-attack"}}}
	rb, err := json.Marshal(rules)
	if err != nil {
		t.Fatal(err)
	}
	q := func(name, v string) []Input { return []Input{{Where: "query", Name: name, Value: v}} }
	pub := k.Public().(ed25519.PublicKey)
	return &settingsVectors{Format: "kestiro-app-settings-vectors/1", PublicKey: base64.StdEncoding.EncodeToString(pub),
		Token: "kapp1.app_test.0123456789abcdef0123456789abcdef." + hex.EncodeToString(pub), Signed: signed, Changed: &changed,
		AsRules: seal(configFormat, rb, k), NewRules: seal(rulesFormat, rb, k), Config: b,
		Modes: []modeCase{
			{"GET", "/", "", "sqli.union", "sql_injection", Monitor},
			{"GET", "/", "", "xss.script", "cross_site_scripting", Off},
			{"GET", "/", "", "cmdi.chain", "command_injection", Block},
			{"GET", "/", CallSQL, "app.sql", "sql_injection", Block},
			{"GET", "/", CallFile, "app.file", "path_traversal", Off},
			{"GET", "/", CallShell, "app.shell", "command_injection", Block},
			{"GET", "/", CallWeb, "app.web", "server_side_request_forgery", Monitor},
			{"POST", "/admin", "", "sqli.union", "sql_injection", Block},
			{"POST", "/admin/users", CallWeb, "app.web", "server_side_request_forgery", Block},
			{"POST", "/administrator", CallWeb, "app.web", "server_side_request_forgery", Monitor},
			{"POST", "/admin/users", CallFile, "app.file", "path_traversal", Off},
			{"GET", "/admin/reports/7", CallSQL, "app.sql", "sql_injection", Monitor},
			{"GET", "/admin/reports/7", CallFile, "app.file", "path_traversal", Block},
			{"POST", "/admin/reports/7", CallSQL, "app.sql", "sql_injection", Block},
			{"GET", "/open/x", "", "cmdi.chain", "command_injection", Off},
			{"GET", "/open/x", CallSQL, "app.sql", "sql_injection", Off},
		},
		Temp: []tempCase{
			{"allowed value", "GET", "/items", q("id", "12"), nil},
			{"value outside the pattern", "GET", "/items/x", q("ID", "12a"), []string{"temporary:t1"}},
			{"other method", "POST", "/items", q("id", "12a"), nil},
			{"nested JSON name", "GET", "/items", []Input{{Where: "json", Name: "item.id", Value: "x"}}, []string{"temporary:t1"}},
			{"strict pattern", "POST", "/run", q("host", "a|b"), []string{"temporary:t2"}},
			{"exact path only", "POST", "/run/x", q("host", "a|b"), nil},
			{"rule ran out", "GET", "/old", nil, nil},
			{"every request", "GET", "/closed/1", nil, []string{"temporary:t4"}},
			{"any parameter, normal rules", "POST", "/post", q("body", "<script>x</script>"), []string{"temporary:t5"}},
			{"any parameter, ordinary value", "POST", "/post", q("body", "hello"), nil},
			{"internal address", "GET", "/fetch", q("url", "http://127.0.0.1/"), []string{"temporary:t6"}},
			{"public address", "GET", "/fetch", q("url", "https://example.com/"), nil},
		}}
}

func TestREQ_MON003_SettingsVectors(t *testing.T) {
	if *update {
		b, err := json.MarshalIndent(buildSettingsVectors(t), "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(settingsFile, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(settingsFile)
	if err != nil {
		t.Fatal(err)
	}
	var v settingsVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(v.PublicKey)
	tok, err := parseToken(v.Token)
	if err != nil || !bytes.Equal(tok.key, pub) || tok.id != "app_test" {
		t.Fatalf("token: %+v %v", tok, err)
	}
	c, err := OpenConfig(v.Signed, pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenConfig(v.Changed, pub); err == nil {
		t.Error("changed settings were accepted")
	}
	keys := []ed25519.PublicKey{pub}
	if _, err := OpenRules(v.AsRules, keys); err == nil {
		t.Error("a file signed as settings was accepted as rules")
	}
	nr, err := OpenRules(v.NewRules, keys)
	if err != nil {
		t.Fatal(err)
	}
	if h := nr.ScanRequest([]Input{{Where: "query", Name: "q", Value: "a new-attack!"}}); len(h) != 1 || nr.Version != 2 {
		t.Errorf("the new rules did not work: %+v", h)
	}
	for _, m := range v.Modes {
		if got := c.ModeFor(m.Method, m.Path, m.Call, m.Rule, m.Category); got != m.Want {
			t.Errorf("%s %s call=%q rule=%s: %s, want %s", m.Method, m.Path, m.Call, m.Rule, got, m.Want)
		}
	}
	r := builtin(t)
	for _, tc := range v.Temp {
		var got []string
		for _, h := range c.matchTemp(r, tc.Method, tc.Path, tc.Inputs, time.Now()) {
			got = append(got, h.Rule)
		}
		if len(got) != len(tc.Want) || len(got) > 0 && got[0] != tc.Want[0] {
			t.Errorf("%s: %v, want %v", tc.Note, got, tc.Want)
		}
	}
}
