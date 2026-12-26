// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package canary

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"
)

// ID prefixes are matched literally: % and _ are not wildcards, so
// "%%%%%%" cannot name (and remove) an arbitrary tripwire.
func TestGetEscapesWildcards(t *testing.T) {
	lb := newLab(t)
	res := lb.plant(t, PlantOptions{Kind: KindAPIToken})
	for _, bad := range []string{"%%%%%%", "______", "cny%%%", "cny___"} {
		if _, err := lb.st.Get(context.Background(), bad); !errors.Is(err, ErrNotFound) {
			t.Errorf("Get(%q): %v", bad, err)
		}
		if _, err := Remove(context.Background(), lb.st, bad); err == nil {
			t.Errorf("Remove(%q) removed a tripwire", bad)
		}
	}
	if c, err := lb.st.Get(context.Background(), res.Canary.ID[:10]); err != nil || c.ID != res.Canary.ID {
		t.Fatalf("real prefix: %v %v", c.ID, err)
	}
}

// A webhook names a tripwire by its full ID; a prefix does not fire it.
func TestWebhookNeedsFullTripwireID(t *testing.T) {
	lb := newLab(t)
	res := lb.plant(t, PlantOptions{Kind: KindAPIToken})
	post := func(id string) map[string]any {
		body := []byte(fmt.Sprintf(`{"canary_id":%q}`, id))
		req := httptest.NewRequest("POST", "/webhook", bytes.NewReader(body))
		req.RemoteAddr = "127.0.0.1:5000"
		w := httptest.NewRecorder()
		lb.l.ServeHTTP(w, req)
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("webhook answer: %d %s", w.Code, w.Body.String())
		}
		return out
	}
	if out := post(res.Canary.ID[:8]); out["matched"] != false {
		t.Fatalf("prefix fired the tripwire: %v", out)
	}
	if out := post(res.Canary.ID); out["matched"] != true {
		t.Fatalf("full ID did not fire: %v", out)
	}
	if n := len(lb.touches(t, res.Canary.ID)); n != 1 {
		t.Fatalf("%d touches, want 1", n)
	}
}
