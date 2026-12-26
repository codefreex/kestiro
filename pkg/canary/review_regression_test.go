// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package canary

import (
	"bytes"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

// Fields of a touch that come from a webhook body are bounded and stay
// valid text: the reported address used to be stored at any length, and
// long values were cut in the middle of a character.
func TestTouchFieldsBoundedAndValid(t *testing.T) {
	lb := newLab(t)
	res := lb.plant(t, PlantOptions{Kind: KindAPIToken})
	longIP := strings.Repeat("9", 5000)
	longUA := "a" + strings.Repeat("€", 400) // 1201 bytes: byte 300 falls inside a character
	body := []byte(fmt.Sprintf(`{"canary_id":%q,"ip":%q,"detail":{"userAgent":%q}}`, res.Canary.ID, longIP, longUA))
	req := httptest.NewRequest("POST", "/webhook", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:5000"
	w := httptest.NewRecorder()
	lb.l.ServeHTTP(w, req)
	if !strings.Contains(w.Body.String(), `"matched":true`) {
		t.Fatalf("webhook: %d %s", w.Code, w.Body.String())
	}
	ts := lb.touches(t, res.Canary.ID)
	if len(ts) != 1 {
		t.Fatalf("%d touches", len(ts))
	}
	tr := ts[0]
	if len(tr.ClientIP) > 103 {
		t.Fatalf("address stored at %d bytes", len(tr.ClientIP))
	}
	if !utf8.ValidString(tr.UserAgent) || len(tr.UserAgent) > 303 {
		t.Fatalf("client name: valid=%v, %d bytes", utf8.ValidString(tr.UserAgent), len(tr.UserAgent))
	}
}

// A decoy route fires for the spellings an app treats as the same path.
func TestDecoyRouteSpellings(t *testing.T) {
	m := NewMatcher([]Canary{{ID: "cny_r", Kind: KindURLRoute, Beacon: "b", Route: "/admin/export-123456.zip"}})
	for _, p := range []string{"/admin/export-123456.zip", "//admin/export-123456.zip", "/admin/./export-123456.zip",
		"/admin/x/../export-123456.zip", "/admin/export-123456.zip/"} {
		r := httptest.NewRequest("GET", "http://app.test"+p, nil)
		if _, ok := m.MatchRequest(r, nil); !ok {
			t.Errorf("%s did not fire the tripwire", p)
		}
	}
	for _, p := range []string{"/admin/export-123456.zip.bak", "/admin/export", "/ADMIN/export-123456.zip"} {
		r := httptest.NewRequest("GET", "http://app.test"+p, nil)
		if _, ok := m.MatchRequest(r, nil); ok {
			t.Errorf("%s fired the tripwire", p)
		}
	}
}
