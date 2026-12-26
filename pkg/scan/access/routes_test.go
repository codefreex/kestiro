// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestREQ_DET016_RoutesOfEveryFramework reads one small application per
// framework from testdata/routes and compares the route list with the lines
// that start with "want:": the address and who may call it. None of the
// applications has an access flaw, so nothing may be reported either.
func TestREQ_DET016_RoutesOfEveryFramework(t *testing.T) {
	names, err := filepath.Glob("testdata/routes/*.txt")
	if err != nil || len(names) < 25 {
		t.Fatalf("applications to read: %d, %v", len(names), err)
	}
	for _, n := range names {
		t.Run(strings.TrimSuffix(filepath.Base(n), ".txt"), func(t *testing.T) {
			b, err := os.ReadFile(n)
			if err != nil {
				t.Fatal(err)
			}
			text := strings.ReplaceAll(string(b), "\r\n", "\n")
			res := Analyze(context.Background(), parseLabelled("", text).safe, Options{})
			got := map[string]string{}
			for _, r := range res.Routes {
				got[r.Name()] = protection(r)
			}
			if first, _, _ := strings.Cut(filepath.Base(n), "."); first == "nethttp" || first == "chi" {
				if want := map[string]string{"nethttp": "net/http", "chi": "chi"}[first]; res.Routes[0].Framework != want {
					t.Errorf("framework %q, want %q", res.Routes[0].Framework, want)
				}
			}
			wants := 0
			for _, l := range strings.Split(text, "\n") {
				w, ok := strings.CutPrefix(l, "want: ")
				if !ok {
					continue
				}
				wants++
				name, how := w, ""
				for _, x := range []string{" open", " signed in"} {
					if i := strings.LastIndex(w, x); i > 0 {
						name, how = w[:i], w[i+1:]
					}
				}
				if g, ok := got[name]; !ok {
					t.Errorf("%s is not in the list", name)
				} else if g != how {
					t.Errorf("%s: got %q, want %q", name, g, how)
				}
			}
			if wants == 0 || t.Failed() {
				t.Logf("the list: %v", got)
			}
			for _, f := range res.Findings {
				t.Errorf("reported in an application without a flaw: %s at %s:%d: %s", f.Rule, f.File, f.Line, f.Title)
			}
		})
	}
}

func protection(r Route) string {
	how := "open"
	if r.SignIn {
		how = "signed in"
	}
	if r.Role {
		how += ", role"
	}
	if r.Owner {
		how += ", owner"
	}
	return how
}
