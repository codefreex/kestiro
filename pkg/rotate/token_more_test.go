// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rotate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMoreTokenLiveChecks(t *testing.T) {
	cases := []struct {
		provider, token, path, header, value string
		body                                 any
	}{
		{"cerebras", "csk-" + strings.Repeat("a", 48), "/v1/models", "Authorization", "Bearer csk-" + strings.Repeat("a", 48), map[string]any{"data": []any{}}},
		{"fireworks", "fw_" + strings.Repeat("b", 22), "/v1/accounts/fireworks/models", "Authorization", "Bearer fw_" + strings.Repeat("b", 22), map[string]any{"models": []any{}}},
		{"together", "tgp_v1_" + strings.Repeat("c", 43), "/v1/models", "Authorization", "Bearer tgp_v1_" + strings.Repeat("c", 43), []any{}},
		{"pinecone", "pcsk_" + strings.Repeat("d", 6) + "_" + strings.Repeat("e", 60), "/indexes", "Api-Key", "pcsk_" + strings.Repeat("d", 6) + "_" + strings.Repeat("e", 60), map[string]any{"indexes": []any{}}},
		{"langsmith", "lsv2_pt_" + strings.Repeat("f", 32) + "_" + strings.Repeat("a", 10), "/api/v1/workspaces", "X-Api-Key", "lsv2_pt_" + strings.Repeat("f", 32) + "_" + strings.Repeat("a", 10), []any{}},
		{"bitbucket", "ATCTT3xFfG" + strings.Repeat("A", 160), "/2.0/user", "Authorization", "Bearer ATCTT3xFfG" + strings.Repeat("A", 160), map[string]any{"display_name": "ada"}},
		{"resend", "re_abcd1234_" + strings.Repeat("b", 24), "/domains", "Authorization", "Bearer re_abcd1234_" + strings.Repeat("b", 24), map[string]any{"data": []any{}}},
		{"tailscale", "tskey-api-" + strings.Repeat("c", 12) + "-" + strings.Repeat("d", 24), "/api/v2/tailnet/-/devices", "Authorization", "Bearer tskey-api-" + strings.Repeat("c", 12) + "-" + strings.Repeat("d", 24), map[string]any{"devices": []any{}}},
		{"crates", "cio" + strings.Repeat("e", 32), "/api/v1/me", "Authorization", "cio" + strings.Repeat("e", 32), map[string]any{"user": map[string]any{"login": "ada"}}},
		{"rubygems", "rubygems_" + strings.Repeat("f", 48), "/api/v1/gems.json", "Authorization", "rubygems_" + strings.Repeat("f", 48), []any{}},
		{"sourcegraph", "sgp_" + strings.Repeat("a", 16) + "_" + strings.Repeat("b", 40), "/.api/graphql", "Authorization", "token sgp_" + strings.Repeat("a", 16) + "_" + strings.Repeat("b", 40), map[string]any{"data": map[string]any{"currentUser": map[string]any{"username": "ada"}}}},
		{"planetscale", "pscale_tkn_" + strings.Repeat("c", 32), "/v1/organizations", "Authorization", "Bearer pscale_tkn_" + strings.Repeat("c", 32), map[string]any{"data": []any{}}},
		{"azure-devops", strings.Repeat("A", 76) + "AZDO" + "B2c3", "/_apis/profile/profiles/me", "Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(":"+strings.Repeat("A", 76)+"AZDOB2c3")), map[string]any{"displayName": "ada"}},
		{"yandex", "AQVN" + strings.Repeat("d", 36), "/resource-manager/v1/clouds", "Authorization", "Api-Key AQVN" + strings.Repeat("d", 36), map[string]any{"clouds": []any{}}},
		{"firecrawl", "fc-" + strings.Repeat("a", 32), "/v2/team/credit-usage", "Authorization", "Bearer fc-" + strings.Repeat("a", 32), map[string]any{"success": true}},
		{"tavily", "tvly-" + strings.Repeat("b", 32), "/usage", "Authorization", "Bearer tvly-" + strings.Repeat("b", 32), map[string]any{"account": map[string]any{"current_plan": "Bootstrap"}}},
		{"llamacloud", "llx-" + strings.Repeat("c", 48), "/api/v1/projects", "Authorization", "Bearer llx-" + strings.Repeat("c", 48), []any{}},
		{"runpod", "rpa_" + strings.Repeat("A", 40) + "ab", "/v2/account", "Authorization", "Bearer rpa_" + strings.Repeat("A", 40) + "ab", map[string]any{"id": "user_1", "email": "ada@example.test"}},
		{"browserbase", "bb_live_" + strings.Repeat("d", 27), "/v1/projects", "X-BB-API-Key", "bb_live_" + strings.Repeat("d", 27), []any{}},
		{"perplexity", "pplx-" + strings.Repeat("e", 48), "/v1/models", "Authorization", "Bearer pplx-" + strings.Repeat("e", 48), map[string]any{"data": []any{}}},
		{"clickup", "pk_12345678_" + strings.Repeat("A", 32), "/api/v2/user", "Authorization", "pk_12345678_" + strings.Repeat("A", 32), map[string]any{"user": map[string]any{"email": "ada@example.test"}}},
		{"calcom", "cal_live_" + strings.Repeat("f", 32), "/v2/me", "Authorization", "Bearer cal_live_" + strings.Repeat("f", 32), map[string]any{"data": map[string]any{"email": "ada@example.test"}}},
		{"duffel", "duffel_live_" + strings.Repeat("A", 43), "/air/airlines", "Authorization", "Bearer duffel_live_" + strings.Repeat("A", 43), map[string]any{"data": []any{}}},
		{"mollie", "live_" + strings.Repeat("b", 30), "/v2/methods", "Authorization", "Bearer live_" + strings.Repeat("b", 30), map[string]any{"_embedded": map[string]any{"methods": []any{}}}},
		{"dropbox", "sl." + strings.Repeat("C", 130), "/2/users/get_current_account", "Authorization", "Bearer sl." + strings.Repeat("C", 130), map[string]any{"email": "ada@example.test"}},
		{"easypost", "EZAK" + strings.Repeat("d", 54), "/v2/users", "Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte("EZAK"+strings.Repeat("d", 54)+":")), map[string]any{"email": "ada@example.test"}},
		{"mailersend", "mlsn." + strings.Repeat("e", 64), "/v1/domains", "Authorization", "Bearer mlsn." + strings.Repeat("e", 64), map[string]any{"data": []any{}}},
	}
	for _, c := range cases {
		t.Run(c.provider, func(t *testing.T) {
			p, _, ok := Detect(c.token)
			if !ok || p != c.provider {
				t.Fatalf("Detect = %q %v", p, ok)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != c.path {
					t.Errorf("path %s", r.URL.Path)
				}
				if r.Header.Get(c.header) != c.value {
					t.Errorf("header %s = %q", c.header, r.Header.Get(c.header))
				}
				if c.provider == "resend" && r.Header.Get("User-Agent") == "" {
					t.Error("Resend needs a User-Agent")
				}
				if c.provider == "pinecone" && r.Header.Get("X-Pinecone-Api-Version") == "" {
					t.Error("Pinecone needs an API version")
				}
				if c.provider == "calcom" && r.Header.Get("cal-api-version") == "" {
					t.Error("Cal.com needs an API version")
				}
				if c.provider == "duffel" && r.Header.Get("Duffel-Version") == "" {
					t.Error("Duffel needs an API version")
				}
				if c.provider == "dropbox" && r.Method != http.MethodPost {
					t.Errorf("Dropbox who-am-I is POST, got %s", r.Method)
				}
				_ = json.NewEncoder(w).Encode(c.body)
			}))
			t.Cleanup(srv.Close)
			prov, err := NewProvider(c.provider, Options{Endpoints: Endpoints{API: map[string]string{c.provider: srv.URL}}})
			if err != nil {
				t.Fatal(err)
			}
			st, err := prov.Check(context.Background(), Credential{Provider: c.provider, Value: c.token})
			if err != nil || !st.Live {
				t.Fatalf("check: %+v %v", st, err)
			}
		})
	}
}

func TestNamedTokenLiveChecks(t *testing.T) {
	if _, _, ok := Detect(strings.Repeat("a", 64)); ok {
		t.Fatal("a hex value with no service name was treated as a known token")
	}
	cases := []struct {
		rule, provider, token, path, header, value string
		body                                       any
	}{
		{"secrets.linode-token", "linode", strings.Repeat("a", 64), "/v4/account", "Authorization", "Bearer " + strings.Repeat("a", 64), map[string]any{"email": "ada@example.test"}},
		{"secrets.hetzner-token", "hetzner", strings.Repeat("B", 64), "/v1/locations", "Authorization", "Bearer " + strings.Repeat("B", 64), map[string]any{"locations": []any{}}},
		{"secrets.vultr-key", "vultr", strings.Repeat("C", 36), "/v2/account", "Authorization", "Bearer " + strings.Repeat("C", 36), map[string]any{"account": map[string]any{"email": "ada@example.test"}}},
		{"secrets.fastly-token", "fastly", strings.Repeat("d", 32), "/current_user", "Fastly-Key", strings.Repeat("d", 32), map[string]any{"login": "ada"}},
		{"secrets.railway-token", "railway", "123e4567-e89b-12d3-a456-426614174000", "/graphql/v2", "Authorization", "Bearer 123e4567-e89b-12d3-a456-426614174000", map[string]any{"data": map[string]any{"me": map[string]any{"email": "ada@example.test"}}}},
		{"secrets.heroku-key", "heroku", "123e4567-e89b-12d3-a456-426614174000", "/account", "Authorization", "Bearer 123e4567-e89b-12d3-a456-426614174000", map[string]any{"email": "ada@example.test"}},
		{"secrets.vercel-token", "vercel", strings.Repeat("e", 24), "/v2/user", "Authorization", "Bearer " + strings.Repeat("e", 24), map[string]any{"user": map[string]any{"username": "ada"}}},
		{"secrets.mistral-key", "mistral", strings.Repeat("A", 32), "/v1/models", "Authorization", "Bearer " + strings.Repeat("A", 32), map[string]any{"data": []any{}}},
		{"secrets.cohere-key", "cohere", strings.Repeat("B", 40), "/v1/models", "Authorization", "Bearer " + strings.Repeat("B", 40), map[string]any{"models": []any{}}},
		{"secrets.deepseek-key", "deepseek", "sk-" + strings.Repeat("c", 32), "/models", "Authorization", "Bearer sk-" + strings.Repeat("c", 32), map[string]any{"data": []any{}}},
		{"secrets.deepgram-key", "deepgram", strings.Repeat("d", 40), "/v1/projects", "Authorization", "Token " + strings.Repeat("d", 40), map[string]any{"projects": []any{}}},
		{"secrets.pagerduty-key", "pagerduty", strings.Repeat("E", 20), "/abilities", "Authorization", "Token token=" + strings.Repeat("E", 20), map[string]any{"abilities": []any{}}},
		{"secrets.retell-key", "retell", "key_" + strings.Repeat("a", 32), "/v2/list-agents", "Authorization", "Bearer key_" + strings.Repeat("a", 32), map[string]any{"items": []any{}, "has_more": false}},
		{"secrets.assemblyai-key", "assemblyai", strings.Repeat("b", 32), "/v2/transcript", "Authorization", strings.Repeat("b", 32), map[string]any{"transcripts": []any{}}},
		{"secrets.wandb-key", "wandb", strings.Repeat("c", 40), "/graphql", "Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte("api:"+strings.Repeat("c", 40))), map[string]any{"data": map[string]any{"viewer": map[string]any{"username": "ada"}}}},
		{"secrets.vapi-key", "vapi", "123e4567-e89b-12d3-a456-426614174000", "/assistant", "Authorization", "Bearer 123e4567-e89b-12d3-a456-426614174000", []any{}},
		{"secrets.exa-key", "exa", "123e4567-e89b-12d3-a456-426614174000", "/monitors", "x-api-key", "123e4567-e89b-12d3-a456-426614174000", map[string]any{"data": []any{}}},
		{"secrets.together-old-key", "together-old", strings.Repeat("d", 64), "/v1/models", "Authorization", "Bearer " + strings.Repeat("d", 64), map[string]any{"data": []any{}}},
	}
	for _, c := range cases {
		t.Run(c.provider, func(t *testing.T) {
			p, _, ok := DetectRule(c.rule, c.token)
			if !ok || p != c.provider {
				t.Fatalf("DetectRule = %q %v", p, ok)
			}
			if _, _, found := Detect(c.token); found {
				t.Fatal("Detect named a service from the value alone")
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != c.path {
					t.Errorf("path %s", r.URL.Path)
				}
				if r.Header.Get(c.header) != c.value {
					t.Errorf("header %s = %q", c.header, r.Header.Get(c.header))
				}
				_ = json.NewEncoder(w).Encode(c.body)
			}))
			t.Cleanup(srv.Close)
			prov, err := NewProvider(c.provider, Options{Endpoints: Endpoints{API: map[string]string{c.provider: srv.URL}}})
			if err != nil {
				t.Fatal(err)
			}
			st, err := prov.Check(context.Background(), Credential{Provider: c.provider, Value: c.token})
			if err != nil || !st.Live {
				t.Fatalf("check: %+v %v", st, err)
			}
		})
	}
}
