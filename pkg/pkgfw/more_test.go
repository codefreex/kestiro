// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseEcosystemMore(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"go", Go}, {"maven", Maven}, {"cargo", Crates}, {"composer", Packagist},
	} {
		got, err := ParseEcosystem(c.in)
		if err != nil || got != c.want {
			t.Fatalf("%s: %s %v", c.in, got, err)
		}
	}
}

func TestGoProxyDropsBlockedVersion(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/@v/list") {
			_, _ = w.Write([]byte("v1.0.0\nv1.0.1\n"))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(up.Close)
	db := NewDB()
	db.Add(&OSV{ID: "MAL-go-1", Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: "Go", Name: "example.com/bad"}, Versions: []string{"v1.0.1"}}}})
	reg := NewRegistry("", "", "")
	reg.Go = up.URL
	p := &Proxy{Registry: reg, Checker: &Checker{DB: db, Policy: Policy{}}}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	res, err := http.Get(srv.URL + "/go/example.com/bad/@v/list")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	buf := make([]byte, 64)
	n, _ := res.Body.Read(buf)
	got := string(buf[:n])
	if !strings.Contains(got, "v1.0.0") || strings.Contains(got, "v1.0.1") {
		t.Fatalf("list %q", got)
	}
	res2, err := http.Get(srv.URL + "/go/example.com/bad/@v/v1.0.1.zip")
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Body.Close()
	if res2.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked zip: %d", res2.StatusCode)
	}
}

func TestCheckOnlineGo(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/@v/list"):
			_, _ = w.Write([]byte("v1.2.3\n"))
		case strings.HasSuffix(r.URL.Path, ".info"):
			_, _ = w.Write([]byte(`{"Version":"v1.2.3","Time":"2020-01-01T00:00:00Z"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(up.Close)
	reg := NewRegistry("", "", "")
	reg.Go = up.URL
	c := &Checker{Policy: Policy{}}
	d, err := c.CheckOnline(context.Background(), reg, Package{Ecosystem: Go, Name: "example.com/ok", Version: "v1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != Allow {
		t.Fatalf("%+v", d)
	}
}
