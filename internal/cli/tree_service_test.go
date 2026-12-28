// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// The background service tells people that a registered site went down, once,
// and that it is back, once; the outage is a finding in between. What it does
// goes through the alert channels a person set up.
func TestREQ_MON009_OutageIsToldAndRecorded(t *testing.T) {
	autoHome(t, true)
	var mu sync.Mutex
	var told []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(b, &m)
		mu.Lock()
		defer mu.Unlock()
		told = append(told, m.Type+" "+string(b))
	}))
	defer hook.Close()
	if _, errs, code := runCLI(t, "alerts", "add", "webhook", "--url", hook.URL); code != 0 {
		t.Fatalf("add a channel: %d %s", code, errs)
	}

	var token string
	var down atomic.Bool
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == assets.VerifyFilePath {
			io.WriteString(w, assets.TXTPrefix+token+"\n")
			return
		}
		if down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer site.Close()

	ctx := context.Background()
	var out bytes.Buffer
	app := &App{Out: &out, Err: &out}
	defer app.Close()
	db, err := app.DB(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reg := assets.New(db)
	a, err := reg.Add(ctx, assets.AddRequest{Target: site.URL, Env: assets.EnvLab})
	if err != nil {
		t.Fatal(err)
	}
	token = a.Token
	if _, err := reg.Verify(ctx, a.ID, assets.MethodFile); err != nil {
		t.Fatal(err)
	}

	st, err := fndOpen(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	check := func(step string, alerts int, status core.FindingStatus) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(told) != alerts {
			t.Fatalf("%s: %d alerts, want %d: %v\n%s", step, len(told), alerts, told, out.String())
		}
		fs, err := st.List(ctx, findings.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		if status == "" {
			if len(fs) != 0 {
				t.Fatalf("%s: findings %+v", step, fs)
			}
			return
		}
		if len(fs) != 1 || fs[0].Status != status || !strings.Contains(fs[0].Title, a.Value) || fs[0].Label == core.LabelVerified {
			t.Fatalf("%s: want one %s finding about the site, got %+v", step, status, fs)
		}
	}
	m, err := serviceMonitor(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	round := func() {
		t.Helper()
		if err := m.Uptime(ctx); err != nil {
			t.Fatal(err)
		}
	}
	round()
	check("while it answers", 0, "")
	down.Store(true)
	round()
	check("when it goes down", 1, core.StatusOpen)
	round()
	round()
	check("while it stays down", 1, core.StatusOpen)
	down.Store(false)
	round()
	round()
	round()
	check("when it is back", 2, core.StatusFixed)
	mu.Lock()
	defer mu.Unlock()
	if !strings.HasPrefix(told[0], "service.down ") || !strings.HasPrefix(told[1], "service.back ") {
		t.Fatalf("told %v", told)
	}
}
