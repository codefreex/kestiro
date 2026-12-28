// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// TestAdvisoryTitleWithoutSummary: when an advisory has no summary, the
// title names the package, version and advisory. It never uses the start of
// the details, which often describes the package itself ("Flask is a
// lightweight WSGI web application framework.").
func TestAdvisoryTitleWithoutSummary(t *testing.T) {
	p := deps.Package{Ecosystem: deps.PyPI, Name: "flask", Version: "3.0.0", File: "requirements.txt", Line: 1}
	details := "Flask is a lightweight WSGI web application framework. When all of the following conditions are met, a response containing data intended for one client may be cached and subsequently sent by the proxy to other clients."
	want := "flask 3.0.0 has a known vulnerability (GHSA-68rp-wp8r-4726)"

	// A fresh advisory from the database: no summary.
	h := advisoryHit(p, deps.Advisory{ID: "GHSA-68rp-wp8r-4726", Details: details}, "", deps.Reach{})
	if h.Title != want {
		t.Fatalf("title = %q, want %q", h.Title, want)
	}
	// One cached before the summary was left empty: the summary is the first
	// sentence of the details, and is ignored for the title.
	h = advisoryHit(p, deps.Advisory{ID: "PYSEC-2026-1", Aliases: []string{"GHSA-68rp-wp8r-4726"}, Summary: "Flask is a lightweight WSGI web application framework.", Details: details}, "", deps.Reach{})
	if h.Title != want || strings.Contains(h.Description, "lightweight WSGI") {
		t.Fatalf("cached advisory: title %q, description %q", h.Title, h.Description)
	}
	// A real summary is still used.
	h = advisoryHit(p, deps.Advisory{ID: "GHSA-68rp-wp8r-4726", Summary: "Flask session cookie may be cached by proxies", Details: details}, "", deps.Reach{})
	if h.Title != "flask 3.0.0: Flask session cookie may be cached by proxies" {
		t.Fatalf("with a summary: %q", h.Title)
	}
}
