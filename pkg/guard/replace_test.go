// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/cloudclient/cloudsig"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Kestiro Cloud, the console and the command line replace the policy files
// while agents work. A call that reads them at that moment must not fail.
func TestREQ_GRD014_PoliciesAreReadableWhileTheyAreReplaced(t *testing.T) {
	p := testPaths(t)
	signer, err := evidence.LoadOrCreateSigner(p.KeysDir)
	if err != nil {
		t.Fatal(err)
	}
	src := policy.Starter(policy.StarterOptions{Agent: "bot"})
	sig, err := policy.Sign(src, signer.Priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(src)
	sha := hex.EncodeToString(sum[:])
	statement, err := cloudsig.SignPolicySet(cloudsig.PolicySet{OrgID: "org_1", Serial: 1, IssuedAt: time.Now(),
		Policies: []cloudsig.PolicyRef{{Scope: "global", Version: 1, SHA256: sha}}}, signer.Priv)
	if err != nil {
		t.Fatal(err)
	}
	set, err := json.Marshal(CentralSet{OrgID: "org_1", Statement: statement})
	if err != nil {
		t.Fatal(err)
	}
	type file struct {
		path string
		data []byte
	}
	central := CentralFile(p.CentralDir, sha)
	files := []file{
		{filepath.Join(p.CentralDir, CentralSetFile), set}, {central, src}, {SigPath(central), sig},
		{p.Policy, src}, {p.PolicySig, sig}, {AgentModesPath(p), []byte(`{"agents":{"bot":"enforce"}}`)},
		{filepath.Join(p.KeysDir, trustedDir, "org.pub"), []byte(EncodePublicKey(signer.Pub))},
	}
	replace := func(f file) error {
		if err := os.WriteFile(f.path+".new", f.data, 0o600); err != nil {
			return err
		}
		return core.ReplaceFile(f.path+".new", f.path)
	}
	for _, f := range files {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := replace(f); err != nil {
			t.Fatal(err)
		}
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			for _, f := range files {
				select {
				case <-stop:
					return
				default:
				}
				if err := replace(f); err != nil {
					t.Error(err)
					return
				}
			}
		}
	}()
	for start := time.Now(); time.Since(start) < 2*time.Second && !t.Failed(); {
		trusted, err := TrustedKeys(p.KeysDir)
		if err != nil {
			t.Error(err)
			break
		}
		if _, layers, err := LoadPolicies(p, trusted); err != nil || len(layers) != 2 {
			t.Errorf("%d policies: %v", len(layers), err)
		}
		if modes, err := LoadAgentModes(p); err != nil || modes["bot"] != policy.Enforce {
			t.Errorf("agent modes %v: %v", modes, err)
		}
	}
	close(stop)
	<-done
}

// Windows can take the list away for some milliseconds when it is replaced.
// That must not look like a computer without central policies.
func TestREQ_GRD014_AMissingListIsLookedForAgain(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("other systems replace a file in one step")
	}
	dir := t.TempDir()
	list := filepath.Join(dir, CentralSetFile)
	trusted := policy.TrustedKeys{}
	start := time.Now()
	if cs, _, err := ReadCentralSet(dir, trusted); cs != nil || err != nil || time.Since(start) > centralWait/2 {
		t.Fatalf("without central policies: %v %v after %s", cs, err, time.Since(start))
	}
	if err := os.WriteFile(CentralFile(dir, "00"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(50*time.Millisecond, func() { _ = os.WriteFile(list, []byte(`{"statement":"x"}`), 0o600) })
	if _, _, err := ReadCentralSet(dir, trusted); err == nil {
		t.Fatal("the list that came back was not read")
	}
}
