// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dome

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

type fakeMore struct {
	mu        sync.Mutex
	entraOn   bool
	s1        string
	defender  string
	replicas  int
	waf       []string
	lock      string
	iamStatus string
}

func (f *fakeMore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := r.URL.Path
	switch {
	case strings.HasSuffix(p, "/oauth2/v2.0/token"):
		io.WriteString(w, `{"access_token":"entra-bearer","expires_in":3600}`)
	case strings.HasPrefix(p, "/entra/users/"):
		if r.Header.Get("Authorization") != "Bearer entra-bearer" {
			w.WriteHeader(401)
			return
		}
		rest := strings.TrimPrefix(p, "/entra/users/")
		switch {
		case strings.HasSuffix(rest, "/revokeSignInSessions"):
			io.WriteString(w, `{"value":true}`)
		case r.Method == http.MethodPatch:
			var body struct {
				AccountEnabled *bool `json:"accountEnabled"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			if body.AccountEnabled != nil {
				f.entraOn = *body.AccountEnabled
			}
			w.WriteHeader(204)
		default:
			fmt.Fprintf(w, `{"id":"user1","accountEnabled":%v}`, f.entraOn)
		}
	case strings.HasPrefix(p, "/s1/web/api/v2.1/agents"):
		if r.Header.Get("Authorization") != "ApiToken s1-token" {
			w.WriteHeader(401)
			return
		}
		switch {
		case strings.HasSuffix(p, "/disconnect"):
			f.s1 = "disconnected"
			io.WriteString(w, `{"data":{"affected":1}}`)
		case strings.HasSuffix(p, "/connect"):
			f.s1 = "connected"
			io.WriteString(w, `{"data":{"affected":1}}`)
		default:
			fmt.Fprintf(w, `{"data":[{"networkStatus":%q}]}`, f.s1)
		}
	case strings.HasPrefix(p, "/def/api/machines/"):
		if r.Header.Get("Authorization") != "Bearer entra-bearer" {
			w.WriteHeader(401)
			return
		}
		switch {
		case strings.HasSuffix(p, "/isolate"):
			f.defender = "Isolated"
			io.WriteString(w, `{}`)
		case strings.HasSuffix(p, "/unisolate"):
			f.defender = "None"
			io.WriteString(w, `{}`)
		default:
			fmt.Fprintf(w, `{"isolationState":%q}`, f.defender)
		}
	case strings.Contains(p, "/deployments/"):
		if r.Header.Get("Authorization") != "Bearer kube-token" {
			w.WriteHeader(401)
			return
		}
		if r.Method == http.MethodPatch {
			var body struct {
				Spec struct {
					Replicas int `json:"replicas"`
				} `json:"spec"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			f.replicas = body.Spec.Replicas
		}
		fmt.Fprintf(w, `{"spec":{"replicas":%d}}`, f.replicas)
	case p == "/waf/" || p == "/waf":
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		switch r.Header.Get("X-Amz-Target") {
		case "AWSWAF_20190729.GetIPSet":
			_ = json.NewEncoder(w).Encode(map[string]any{"IPSet": map[string]any{"Addresses": f.waf}, "LockToken": f.lock})
		case "AWSWAF_20190729.UpdateIPSet":
			raw, _ := json.Marshal(body["Addresses"])
			_ = json.Unmarshal(raw, &f.waf)
			f.lock = "lock2"
			io.WriteString(w, `{}`)
		}
	case p == "/iam/" || p == "/iam":
		r.ParseForm()
		switch r.Form.Get("Action") {
		case "UpdateAccessKey":
			f.iamStatus = r.Form.Get("Status")
			io.WriteString(w, `<UpdateAccessKeyResponse/>`)
		default:
			fmt.Fprintf(w, `<ListAccessKeysResponse><AccessKeyMetadata><AccessKeyId>AKIAIOSFODNN7EXAMPLE</AccessKeyId><Status>%s</Status></AccessKeyMetadata></ListAccessKeysResponse>`, f.iamStatus)
		}
	default:
		http.NotFound(w, r)
	}
}

func TestMoreAdaptersActVerifyUndoVerify(t *testing.T) {
	fv := &fakeMore{entraOn: true, s1: "connected", defender: "None", replicas: 2, lock: "lock1", iamStatus: "Active"}
	srv := httptest.NewServer(fv)
	defer srv.Close()
	c := &http.Client{Timeout: 5 * time.Second}
	entra := &Entra{BaseURL: srv.URL + "/entra", TokenURL: srv.URL + "/oauth2/v2.0/token", ClientID: "id", ClientSecret: "sec", HTTP: c}
	s1 := &SentinelOne{BaseURL: srv.URL + "/s1", Token: "s1-token", HTTP: c}
	def := &Defender{BaseURL: srv.URL + "/def", TokenURL: srv.URL + "/oauth2/v2.0/token", ClientID: "id", ClientSecret: "sec", HTTP: c}
	kube := &Kubernetes{BaseURL: srv.URL, Token: "kube-token", HTTP: c}
	waf := &AWSWAF{BaseURL: srv.URL + "/waf", Region: "us-east-1", Scope: "REGIONAL", IPSetName: "block", IPSetID: "set1", KeyID: "AKIAIOSFODNN7EXAMPLE", Secret: "secret", HTTP: c}
	iam := &AWSIAM{BaseURL: srv.URL + "/iam", KeyID: "AKIAIOSFODNN7EXAMPLE", Secret: "secret", HTTP: c}

	x := NewExecutor(openDB(t), entra, s1, def, kube, waf, iam)
	approve := &Approval{By: "Dana Lee", Reason: "Incident 4 containment"}
	ctx := context.Background()
	cases := []struct {
		adapter, kind, target string
		present               func() bool
	}{
		{"entra", "disable_account", "user1", func() bool { fv.mu.Lock(); defer fv.mu.Unlock(); return !fv.entraOn }},
		{"sentinelone", "isolate_host", "agent1", func() bool { fv.mu.Lock(); defer fv.mu.Unlock(); return fv.s1 == "disconnected" }},
		{"defender", "isolate_host", "machine1", func() bool { fv.mu.Lock(); defer fv.mu.Unlock(); return fv.defender == "Isolated" }},
		{"kubernetes", "quarantine_workload", "shop/api", func() bool { fv.mu.Lock(); defer fv.mu.Unlock(); return fv.replicas == 0 }},
		{"aws-waf", "block_ip", "203.0.113.7", func() bool { fv.mu.Lock(); defer fv.mu.Unlock(); return len(fv.waf) == 1 }},
		{"aws-iam", "disable_account", "AKIAIOSFODNN7EXAMPLE", func() bool { fv.mu.Lock(); defer fv.mu.Unlock(); return fv.iamStatus == "Inactive" }},
	}
	for _, tc := range cases {
		dec := Decide(DecisionInput{Kind: tc.kind, Requested: AskFirst, Env: "staging", TargetVerified: true})
		rec, err := x.Run(ctx, Request{Adapter: tc.adapter, Action: Action{Kind: tc.kind, Target: tc.target, Reason: "test"}, Decision: dec, Live: true, Approval: approve})
		if err != nil || rec.State != StateActive {
			t.Fatalf("%s act: %+v %v", tc.adapter, rec, err)
		}
		if !tc.present() {
			t.Fatalf("%s vendor state not applied", tc.adapter)
		}
		if _, err := x.Undo(ctx, rec.ID); err != nil {
			t.Fatalf("%s undo: %v", tc.adapter, err)
		}
		if tc.present() {
			t.Fatalf("%s vendor state still applied after undo", tc.adapter)
		}
	}
	if _, err := NewEntra("", "id", "s"); err == nil {
		t.Fatal("Entra without tenant")
	}
	if _, err := NewKubernetes("http://example.com", "t"); err == nil {
		t.Fatal("Kubernetes over plain HTTP")
	}
	_ = core.ExitOK
}
