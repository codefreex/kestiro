// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// rcvLive runs a command that goes on until it is stopped.
type rcvLive struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	stop context.CancelFunc
	done chan error
}

func (l *rcvLive) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(b)
}

func (l *rcvLive) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func rcvStart(t *testing.T, args ...string) *rcvLive {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	l := &rcvLive{stop: cancel, done: make(chan error, 1)}
	app := &App{Out: l, Err: l}
	root := Root(app)
	root.SetArgs(args)
	root.SetOut(l)
	root.SetErr(l)
	go func() {
		err := root.ExecuteContext(ctx)
		app.Close()
		l.done <- err
	}()
	return l
}

func (l *rcvLive) waitFor(t *testing.T, re string) []string {
	t.Helper()
	x := regexp.MustCompile(re)
	for until := time.Now().Add(30 * time.Second); time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
		if m := x.FindStringSubmatch(l.text()); m != nil {
			return m
		}
	}
	t.Fatalf("no %q in: %s", re, l.text())
	return nil
}

func (l *rcvLive) end(t *testing.T) {
	t.Helper()
	l.stop()
	select {
	case err := <-l.done:
		if err != nil {
			t.Fatalf("%v: %s", err, l.text())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the command did not stop")
	}
}

// TestRcvStoreAgentHelper is the agent of the test below, not a test.
func TestRcvStoreAgentHelper(t *testing.T) {
	if os.Getenv("KESTIRO_TEST_STORE_AGENT") != "1" {
		t.Skip("runs as the agent of another test")
	}
	if os.Getenv(rcvEnvStoreKey) == "ck_cli" || os.Getenv(rcvEnvStoreSecret) == "cs_cli" {
		t.Fatal("the agent sees the store's own key")
	}
	code, body := rcvStorePut(t, os.Getenv("KESTIRO_STORE_URL"), os.Getenv(rcvEnvStoreKey), os.Getenv(rcvEnvStoreSecret), "1", "0.01")
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
}

func rcvStorePut(t *testing.T, base, key, secret, id, price string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("PUT", base+"/wp-json/wc/v3/products/"+id, strings.NewReader(fmt.Sprintf(`{"regular_price": %q}`, price)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(key, secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// REC-003: what an agent changes in a store through guard run or the store
// proxy is linked to its session, and can be taken back.
func TestREQ_REC003_StoreProxyCLI(t *testing.T) {
	grdSetup(t)
	shop := &rcvFakeWoo{rows: map[string]map[string]any{
		"1": {"id": 1, "name": "Mug", "regular_price": "10.00"},
		"2": {"id": 2, "name": "Cap", "regular_price": "15.00"},
	}}
	srv := httptest.NewServer(shop)
	defer srv.Close()
	old := rcvInteractive
	rcvInteractive = func() bool { return true }
	t.Cleanup(func() { rcvInteractive = old })
	t.Setenv("KESTIRO_STORE_KEY", "ck_cli")
	t.Setenv("KESTIRO_STORE_SECRET", "cs_cli")
	if out, errOut, code := grdRun(t, "recover", "store", "add", "shop", "--platform", "woocommerce", "--url", srv.URL); code != 0 {
		t.Fatalf("add: %d %s %s", code, out, errOut)
	}

	for _, c := range []struct {
		says string
		args []string
	}{
		{"--agent", []string{"shop"}},
		{"no captured store", []string{"nope", "--agent", "x"}},
		{"--tls-cert", []string{"shop", "--agent", "x", "--listen", "0.0.0.0:0"}},
	} {
		if _, errOut, code := grdRun(t, append([]string{"recover", "store", "proxy"}, c.args...)...); code != core.ExitUsage || !strings.Contains(errOut, c.says) {
			t.Errorf("%v: %d %s", c.args, code, errOut)
		}
	}

	// One run of an agent, with a key of its own.
	t.Setenv("KESTIRO_TEST_STORE_AGENT", "1")
	_, errOut, code := grdRun(t, "guard", "run", "--agent", "run-bot", "--store", "shop", "--", os.Args[0], "-test.run=^TestRcvStoreAgentHelper$")
	if code != 0 || !strings.Contains(errOut, "a key for this run are in KESTIRO_STORE_URL, KESTIRO_STORE_KEY, KESTIRO_STORE_SECRET") {
		t.Fatalf("guard run: %d %s", code, errOut)
	}
	if strings.Contains(errOut, "cs_") {
		t.Fatalf("a key was printed: %s", errOut)
	}

	// A proxy that keeps the store's key.
	out, _, code := grdRun(t, "--json", "guard", "tokens", "create", "--agent", "price-bot")
	token := regexp.MustCompile(`kgt_[A-Za-z0-9_-]+`).FindString(out)
	if code != 0 || token == "" {
		t.Fatalf("tokens create: %d", code)
	}
	px := rcvStart(t, "recover", "store", "proxy", "shop", "--hold-key", "--listen", "127.0.0.1:0")
	addr := px.waitFor(t, `Store address for the agent: (http://\S+)`)[1]
	if code, body := rcvStorePut(t, addr, "ck_cli", "cs_cli", "2", "0.02"); code != 401 {
		t.Fatalf("the store's own key: %d %s", code, body)
	}
	if code, body := rcvStorePut(t, addr, "any", token, "2", "0.02"); code != 200 {
		t.Fatalf("a token as the key: %d %s", code, body)
	}
	px.end(t)
	if strings.Contains(px.text(), "cs_cli") || strings.Contains(px.text(), token) {
		t.Fatalf("a key was printed: %s", px.text())
	}

	out, _, code = grdRun(t, "recover", "store", "sessions", "shop")
	ids := regexp.MustCompile(`ses_\w+`).FindAllString(out, -1)
	if code != 0 || len(ids) != 2 {
		t.Fatalf("sessions: %d %s", code, out)
	}
	// A program at the terminal cannot approve it, only the person who knows
	// the passphrase.
	typePassphrase(t, "short")
	if _, errOut, code := grdRun(t, "--yes", "recover", "store", "apply", "shop", ids[0], ids[1], "--approve"); code != core.ExitRefused || !strings.Contains(errOut, "passphrase") {
		t.Fatalf("apply without the passphrase: %d %s", code, errOut)
	}
	if shop.rows["1"]["regular_price"] != "0.01" || shop.rows["2"]["regular_price"] != "0.02" {
		t.Fatalf("written without an approval: %v", shop.rows)
	}
	typePassphrase(t)
	out, errOut, code = grdRun(t, "--yes", "recover", "store", "apply", "shop", ids[0], ids[1], "--approve")
	if code != 0 || !strings.Contains(out, "Applied and checked") {
		t.Fatalf("apply: %d %s %s", code, out, errOut)
	}
	if shop.rows["1"]["regular_price"] != "10.00" || shop.rows["2"]["regular_price"] != "15.00" {
		t.Fatalf("not recovered: %v", shop.rows)
	}
}
