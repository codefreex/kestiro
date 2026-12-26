// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cloudclient

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
)

// signedProof writes a finding-proof bundle signed by s and returns its folder.
func signedProof(t *testing.T, s *evidence.Signer, id, kind string) string {
	t.Helper()
	dir := t.TempDir()
	res := `{"finding":{"id":"` + id + `","rule":"r1","file":"a.py"},"outcome":"reproduced"}`
	if err := os.WriteFile(filepath.Join(dir, ProofResultFile), []byte(res), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.Bundle(dir, evidence.Predicate{Kind: kind}, s); err != nil {
		t.Fatal(err)
	}
	return dir
}

type proofFake struct {
	mu         sync.Mutex
	registered []string // machine tokens that registered a key
	keys       []string
	proofs     []ProofUpload
	uploads    int
}

func (f *proofFake) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/findings/upload"):
			if r.Header.Get("Authorization") != "Bearer kst_test_person" {
				w.WriteHeader(401)
				return
			}
			f.uploads++
			_, _ = w.Write([]byte(`{"project_id":"p-1","total":3,"created":3,"ids":["KST-1"],"url":"http://x"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent-control/evidence-key":
			if r.Header.Get("Authorization") != "" {
				t.Errorf("the person's token was sent with the machine credential")
			}
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			f.registered = append(f.registered, r.Header.Get(HeaderComponentToken))
			f.keys = append(f.keys, in["public_key"])
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"key_id":"k","algorithm":"ed25519","created":true}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/finding-proofs"):
			var in ProofUpload
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Errorf("proof body: %v", err)
			}
			f.proofs = append(f.proofs, in)
			out := ProofUploadResult{}
			for _, p := range in.Proofs {
				out.Confirmed++
				out.Results = append(out.Results, ProofOutcome{Fingerprint: p.Fingerprint, Outcome: "confirmed", Label: "verified"})
			}
			_ = json.NewEncoder(w).Encode(out)
		default:
			w.WriteHeader(404)
		}
	})
}

// TestUploadScanSendsOnlyThisMachinesProofs: after the findings, only
// bundles that verify with this machine's key are sent, the key is
// registered with the machine credential (never the person's token), and
// nothing is sent when the machine is not linked or is linked elsewhere.
func TestUploadScanSendsOnlyThisMachinesProofs(t *testing.T) {
	mine, _ := evidence.NewSigner()
	other, _ := evidence.NewSigner()
	good := signedProof(t, mine, "KST-1", "finding-proof")
	foreign := signedProof(t, other, "KST-2", "finding-proof")
	tampered := signedProof(t, mine, "KST-3", "finding-proof")
	if err := os.WriteFile(filepath.Join(tampered, ProofResultFile), []byte(`{"outcome":"reproduced","finding":{"id":"KST-9"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	wrongKind := signedProof(t, mine, "KST-4", "pentest-run")
	list := []findings.Finding{
		{Finding: core.Finding{ID: "KST-1", Fingerprint: "fp1", Label: core.LabelVerified, EvidenceRef: good, Severity: core.SevHigh}},
		{Finding: core.Finding{ID: "KST-2", Fingerprint: "fp2", Label: core.LabelVerified, EvidenceRef: foreign, Severity: core.SevHigh}},
		{Finding: core.Finding{ID: "KST-3", Fingerprint: "fp3", Label: core.LabelVerified, EvidenceRef: tampered, Severity: core.SevHigh}},
		{Finding: core.Finding{ID: "KST-4", Fingerprint: "fp4", Label: core.LabelVerified, EvidenceRef: wrongKind, Severity: core.SevHigh}},
		{Finding: core.Finding{ID: "KST-5", Fingerprint: "fp5", Label: core.LabelLikely, Severity: core.SevHigh}},
		{Finding: core.Finding{ID: "KST-6", Fingerprint: "fp6", Label: core.LabelVerified, Severity: core.SevHigh}},
	}

	proofs, skipped := BuildProofs(list, mine.Pub)
	if len(proofs) != 1 || proofs[0].Fingerprint != "fp1" || skipped != 4 {
		t.Fatalf("BuildProofs: %d proofs %+v, skipped %d", len(proofs), proofs, skipped)
	}
	res, _ := base64.StdEncoding.DecodeString(proofs[0].Result)
	if !strings.Contains(string(res), `"KST-1"`) || !json.Valid(proofs[0].Envelope) {
		t.Fatalf("proof content: %s", res)
	}

	run := func(t *testing.T, profile Profile, machineSecret string) (*proofFake, *UploadResult) {
		t.Helper()
		f := &proofFake{}
		srv := httptest.NewServer(f.handler(t))
		t.Cleanup(srv.Close)
		home := t.TempDir()
		profile.Server = srv.URL
		if err := profile.Save(home); err != nil {
			t.Fatal(err)
		}
		mem := &MemoryStore{}
		if machineSecret != "" {
			_ = mem.Set(SecretMachine, machineSecret)
		}
		env := Env(func(k string) string {
			switch k {
			case "KESTIRO_TOKEN":
				return "kst_test_person"
			case "KESTIRO_ORG":
				return "org-1"
			}
			return ""
		})
		out, err := UploadScan(context.Background(), UploadOptions{Home: home, Secrets: mem, Env: env, EvidenceKey: mine.Pub},
			&findings.Project{Name: "app"}, nil, list)
		if err != nil {
			t.Fatal(err)
		}
		return f, out
	}

	t.Run("linked", func(t *testing.T) {
		f, out := run(t, Profile{MachineID: "m-1", MachineOrgID: "org-1"}, "kcc_test_machine")
		if f.uploads != 1 || len(f.registered) != 1 || f.registered[0] != "kcc_test_machine" || len(f.proofs) != 1 {
			t.Fatalf("calls: uploads %d, registered %v, proofs %d", f.uploads, f.registered, len(f.proofs))
		}
		if pk, _ := base64.StdEncoding.DecodeString(f.keys[0]); !ed25519.PublicKey(pk).Equal(mine.Pub) {
			t.Fatal("registered a different key")
		}
		if f.proofs[0].ProjectID != "p-1" || len(f.proofs[0].Proofs) != 1 {
			t.Fatalf("proof upload: %+v", f.proofs[0])
		}
		if out.Proofs == nil || out.Proofs.Sent != 1 || out.Proofs.Confirmed != 1 || out.Proofs.Skipped != 4 || out.Proofs.Note != "" {
			t.Fatalf("summary: %+v", out.Proofs)
		}
	})
	t.Run("not linked", func(t *testing.T) {
		f, out := run(t, Profile{}, "")
		if f.uploads != 1 || len(f.registered) != 0 || len(f.proofs) != 0 {
			t.Fatalf("calls without a link: %+v", f)
		}
		if out.Proofs == nil || out.Proofs.Sent != 0 || !strings.Contains(out.Proofs.Note, "kestiro cloud link") {
			t.Fatalf("summary: %+v", out.Proofs)
		}
	})
	t.Run("linked to another organization", func(t *testing.T) {
		f, out := run(t, Profile{MachineID: "m-1", MachineOrgID: "org-2", MachineOrg: "Other Inc"}, "kcc_test_machine")
		if len(f.registered) != 0 || len(f.proofs) != 0 || !strings.Contains(out.Proofs.Note, "Other Inc") {
			t.Fatalf("other organization: %+v %+v", f, out.Proofs)
		}
	})
}
