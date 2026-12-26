// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cloudclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// KESTIRO_ORG takes what people know: the short name. An id is used without
// asking, a build with a token needs no organization at all, and a name that
// does not exist is refused with the ones that do.
func TestOrganizationByShortName(t *testing.T) {
	const acme, other = "0b9d0d7e-1f51-4a83-9d5a-0d9f7f1f0a01", "0b9d0d7e-1f51-4a83-9d5a-0d9f7f1f0a02"
	asked, status := 0, http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		one := `{"org_id":"` + acme + `","name":"Acme Labs","slug":"acme-labs"}`
		if status == http.StatusOK && r.Header.Get("Authorization") == "Bearer kst_test_x" {
			_, _ = w.Write([]byte(`{"organizations":[` + one + `]}`))
			return
		}
		_, _ = w.Write([]byte(`{"organizations":[` + one + `,{"org_id":"` + other + `","name":"Other","slug":"other"}]}`))
	}))
	defer srv.Close()
	ask := func(token, env string, p *Profile) (string, int, error) {
		t.Helper()
		c, err := New(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		c.Token, asked = token, 0
		id, err := c.Organization(context.Background(), p, func(k string) string {
			if k == EnvOrg {
				return env
			}
			return ""
		})
		return id, asked, err
	}
	saved := &Profile{OrgID: other, OrgSlug: "other"}
	for _, tc := range []struct {
		name, token, env string
		p                *Profile
		want             string
		asks             int
	}{
		{"short name", "kst_test_x", "acme-labs", &Profile{}, acme, 1},
		{"name", "kss_x", "ACME labs", saved, acme, 1},
		{"id", "kst_test_x", acme, &Profile{}, acme, 0},
		{"token only", "kst_test_x", "", &Profile{}, acme, 1},
		{"profile", "kss_x", "", saved, other, 0},
		{"the profile's short name", "kss_x", "Other", saved, other, 0},
	} {
		if id, n, err := ask(tc.token, tc.env, tc.p); err != nil || id != tc.want || n != tc.asks {
			t.Errorf("%s: %q after %d questions, %v", tc.name, id, n, err)
		}
	}
	if _, _, err := ask("kst_test_x", "acmee", &Profile{}); core.CodeOf(err) != core.ExitUsage || !strings.Contains(err.Error(), "acme-labs") {
		t.Errorf("wrong name: %v", err)
	}
	if _, n, err := ask("kss_x", "", &Profile{}); n != 0 || core.CodeOf(err) != core.ExitUsage || !strings.Contains(err.Error(), "KESTIRO_ORG") || !strings.Contains(err.Error(), "org use") {
		t.Errorf("nothing chosen: %v", err)
	}
	status = http.StatusInternalServerError
	if _, _, err := ask("kst_test_x", "acme-labs", &Profile{}); err == nil || !strings.Contains(err.Error(), "KESTIRO_ORG") {
		t.Errorf("server trouble: %v", err)
	}
}
