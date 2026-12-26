// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package connectors

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCodeHostChecks(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /2.0/user", func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); ok && u == "ana@example.com" && p == "tok" {
			_, _ = w.Write([]byte(`{"display_name":"Ana"}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	})
	mux.HandleFunc("GET /2.0/repositories", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer workspace" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"values":[{"full_name":"acme/shop"}]}`))
	})
	mux.HandleFunc("GET /acme/_apis/projects", func(w http.ResponseWriter, r *http.Request) {
		if _, p, _ := r.BasicAuth(); p != "pat" {
			// Azure DevOps sends its sign-in page with HTTP 203.
			w.WriteHeader(http.StatusNonAuthoritativeInfo)
			_, _ = w.Write([]byte("<html>Sign in</html>"))
			return
		}
		_, _ = w.Write([]byte(`{"count":1,"value":[{"name":"shop"}]}`))
	})
	mux.HandleFunc("GET /other/_apis/projects", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`<html></html>`)) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for _, c := range []struct {
		name, id, base, token, account string
		err                            error
	}{
		{"atlassian token", "bitbucket", "", "ana@example.com:tok", "Ana", nil},
		{"wrong atlassian token", "bitbucket", "", "ana@example.com:no", "", ErrRejected},
		{"workspace token", "bitbucket", "", "workspace", "Access token for acme/shop", nil},
		{"wrong workspace token", "bitbucket", "", "no", "", ErrRejected},
		{"azure", "azure_devops", "/acme", "pat", srv.Listener.Addr().String() + "/acme", nil},
		{"azure sign-in page", "azure_devops", "/acme", "no", "", ErrRejected},
		{"azure without that organization", "azure_devops", "/none", "pat", "", ErrInvalid},
		{"not azure", "azure_devops", "/other", "pat", "", ErrInvalid},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, ok := ByID(c.id)
			if !ok {
				t.Fatal("no such connector")
			}
			got, err := s.check(context.Background(), srv.Client(), srv.URL+c.base, c.token)
			if got != c.account || !errors.Is(err, c.err) || (c.err == nil) != (err == nil) {
				t.Fatalf("account %q, error %v", got, err)
			}
		})
	}
}
