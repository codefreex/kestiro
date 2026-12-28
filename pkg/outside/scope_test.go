// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package outside

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/store"
)

// site is a web server on this computer, registered and verified as a lab.
type site struct {
	*httptest.Server
	reg   *assets.Registry
	db    *store.DB
	asset assets.Asset
	hits  atomic.Int64
	code  atomic.Int64
	paths chan string
}

func newSite(t *testing.T, path string, h http.HandlerFunc) *site {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s := &site{db: db, reg: assets.New(db), paths: make(chan string, 100)}
	s.reg.MachineID, s.reg.CloudWorker = "machine-a", false
	s.code.Store(200)
	var token string
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, assets.VerifyFilePath) {
			io.WriteString(w, assets.TXTPrefix+token+"\n")
			return
		}
		s.hits.Add(1)
		select {
		case s.paths <- r.URL.Path:
		default:
		}
		if h != nil {
			h(w, r)
			return
		}
		w.WriteHeader(int(s.code.Load()))
	}))
	t.Cleanup(s.Close)
	a, err := s.reg.Add(ctx, assets.AddRequest{Target: s.URL + path, Env: assets.EnvLab})
	if err != nil {
		t.Fatal(err)
	}
	token = a.Token
	if _, err := s.reg.Verify(ctx, a.ID, assets.MethodFile); err != nil {
		t.Fatal(err)
	}
	if s.asset, err = s.reg.Get(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	return s
}

func noMail(context.Context, string) ([]string, error) { return nil, nil }

func uptimeOf(t *testing.T, r Result) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name == "uptime" {
			return c
		}
	}
	t.Fatalf("no uptime check in %+v", r)
	return Check{}
}

// A web address is registered with its port and path. The check asks for
// that address, not for the bare host, which is outside what was registered.
func TestInspectChecksTheRegisteredWebAddress(t *testing.T) {
	s := newSite(t, "/shop", nil)
	res, err := Inspect(context.Background(), s.reg, s.asset, Options{LookupTXT: noMail, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("a registered and verified web address was refused: %v", err)
	}
	if c := uptimeOf(t, res); !c.OK {
		t.Fatalf("uptime: %+v", c)
	}
	if p := <-s.paths; p != "/shop" {
		t.Fatalf("asked for %q, registered was /shop", p)
	}
}

// A redirect to a host nobody registered is an answer. It is not followed.
func TestInspectNeverFollowsARedirectToAnotherHost(t *testing.T) {
	var other atomic.Int64
	o := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { other.Add(1) }))
	defer o.Close()
	s := newSite(t, "", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, o.URL, http.StatusFound) })
	res, err := Inspect(context.Background(), s.reg, s.asset, Options{LookupTXT: noMail, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if c := uptimeOf(t, res); !c.OK {
		t.Fatalf("uptime: %+v", c)
	}
	if n := other.Load(); n != 0 {
		t.Fatalf("a host that is not registered got %d requests", n)
	}
}
