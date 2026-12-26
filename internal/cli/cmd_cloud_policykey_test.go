// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// TestREQ_GAP081_StatusFollowsASignedPolicyKeyChange (SEC-001): the linked
// computer switches to the new key only when the key it trusts signed the
// change, remembers it, and says what to do when it cannot confirm it.
func TestREQ_GAP081_StatusFollowsASignedPolicyKeyChange(t *testing.T) {
	key := func() (cloudclient.SigningKey, ed25519.PublicKey, ed25519.PrivateKey) {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(pub)
		return cloudclient.SigningKey{Algorithm: "ed25519", KeyID: hex.EncodeToString(sum[:]), PublicKey: base64.StdEncoding.EncodeToString(pub)}, pub, priv
	}
	first, _, firstPriv := key()
	second, secondPub, _ := key()
	third, _, _ := key()
	now := time.Now()
	statement, err := policy.SignKeyChange(firstPriv, secondPub, now, now.AddDate(0, 0, 30))
	if err != nil {
		t.Fatal(err)
	}
	st := cloudclient.ControlState{ComponentID: "m1", SigningKey: first}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	}))
	defer srv.Close()
	mem := &cloudclient.MemoryStore{}
	saved := cloudSecrets
	cloudSecrets = func(context.Context, *App) (cloudclient.SecretStore, error) { return mem, nil }
	t.Cleanup(func() { cloudSecrets = saved })
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	t.Setenv(cloudclient.EnvServer, srv.URL)
	t.Setenv(cloudclient.EnvToken, "")
	_ = mem.Set(cloudclient.SecretMachine, "kcc_test_machine")
	p := cloudclient.Profile{Server: srv.URL, MachineID: "m1", MachineName: "dev", MachineOrg: "Acme", MachineOrgID: "o1", SigningKey: &first}
	if err := p.Save(home); err != nil {
		t.Fatal(err)
	}
	trusted := func() string {
		p, err := cloudclient.LoadProfile(home)
		if err != nil {
			t.Fatal(err)
		}
		return p.SigningKey.KeyID
	}
	status := func() string {
		out, errs, code := runCLI(t, "cloud", "status")
		if code != 0 {
			t.Fatalf("%d %s %s", code, out, errs)
		}
		return out
	}
	if out := status(); strings.Contains(out, "policy key") {
		t.Errorf("nothing changed: %s", out)
	}
	st.SigningKey = second
	if out := status(); !strings.Contains(out, "cannot confirm it") || !strings.Contains(out, "kestiro cloud link --force") || trusted() != first.KeyID {
		t.Errorf("a key nobody vouched for: %s", out)
	}
	st.PreviousKeys = []cloudclient.PreviousKey{{KeyID: first.KeyID, NextKeyID: second.KeyID, Statement: string(statement)}}
	if out := status(); !strings.Contains(out, "now trusts your organization's policy key "+shortKeyID(second.KeyID)) || trusted() != second.KeyID {
		t.Errorf("a signed change: %s", out)
	}
	if out := status(); strings.Contains(out, "now trusts") {
		t.Errorf("said twice: %s", out)
	}
	st.SigningKey = third
	st.PreviousKeys = append([]cloudclient.PreviousKey{{KeyID: second.KeyID, NextKeyID: third.KeyID, Exposed: true}}, st.PreviousKeys...)
	if out := status(); !strings.Contains(out, "cannot confirm it") || trusted() != second.KeyID {
		t.Errorf("an exposed key: %s", out)
	}
}
