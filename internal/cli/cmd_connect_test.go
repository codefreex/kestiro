// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConnectStoresTokenOnlyInKeyStore(t *testing.T) {
	autoHome(t, false)
	const tok = "ghp_TESTTOKENabcdef0123456789ABCDEF01"
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"login":"octo"}`))
	}))
	defer gh.Close()
	prev := connectIn
	t.Cleanup(func() { connectIn = prev })

	connectIn = strings.NewReader("ghp_wrong0000000000000000000000000000\n")
	if _, errs, code := runCLI(t, "connect", "github", "--url", gh.URL, "--token-stdin"); code == 0 || strings.Contains(errs, "ghp_wrong") {
		t.Fatalf("bad token: %d %s", code, errs)
	}
	connectIn = strings.NewReader(tok + "\n")
	out, errs, code := runCLI(t, "connect", "github", "--url", gh.URL, "--token-stdin")
	if code != 0 || !strings.Contains(out, "as octo") || strings.Contains(out+errs, tok) {
		t.Fatalf("connect: %d %s %s", code, out, errs)
	}
	out, _, _ = runCLI(t, "connect", "--json")
	if !strings.Contains(out, `"connected": true`) || strings.Contains(out, tok) {
		t.Fatalf("list: %s", out)
	}
	if _, errs, code := runCLI(t, "connect", "github", "--remove"); code != 0 {
		t.Fatalf("remove: %d %s", code, errs)
	}
	if _, errs, code := runCLI(t, "connect", "myspace"); code == 0 {
		t.Fatalf("unknown service: %s", errs)
	}
}
