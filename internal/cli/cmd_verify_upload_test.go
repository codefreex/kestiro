// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
)

// TestUploadUsesThisMachinesEvidenceKey: the key sent to Kestiro Cloud for
// proofs is the public half of the private key verify signs with, and
// there is none before verify ever ran.
func TestUploadUsesThisMachinesEvidenceKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	if k := vfyLocalPublicKey(); k != nil {
		t.Fatal("a key was reported before any was made")
	}
	s, err := evidence.LoadOrCreateSigner(filepath.Join(home, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if k := vfyLocalPublicKey(); !k.Equal(s.Pub) {
		t.Fatal("the upload key is not the signing key")
	}
}

// TestPrintCloudProofs: people learn which proofs Kestiro Cloud accepted,
// why others stay Likely, and what to do when the machine is not linked.
func TestPrintCloudProofs(t *testing.T) {
	var b bytes.Buffer
	printCloudProofs(&b, &cloudclient.ProofSummary{Sent: 2, Confirmed: 1, NotConfirmed: 1, Results: []cloudclient.ProofOutcome{
		{DisplayID: "KST-1", Outcome: "confirmed"},
		{DisplayID: "KST-2", Outcome: "signature_not_trusted", Reason: "The proof is not signed by a machine linked to this organization, so the finding stays Likely."},
	}})
	out := b.String()
	if !strings.Contains(out, "Sent 2 signed proofs: 1 Confirmed in Kestiro Cloud, 1 not accepted.") || !strings.Contains(out, "KST-2: The proof is not signed") || strings.Contains(out, "KST-1:") {
		t.Fatalf("output:\n%s", out)
	}
	b.Reset()
	printCloudProofs(&b, &cloudclient.ProofSummary{Skipped: 1, Note: "This machine is not linked to Kestiro Cloud. Run kestiro cloud link, then upload again."})
	if !strings.Contains(b.String(), "kestiro cloud link") {
		t.Fatalf("note: %s", b.String())
	}
	b.Reset()
	printCloudProofs(&b, nil)
	if b.Len() != 0 {
		t.Fatal("printed something without proofs")
	}
}

// TestVerifyUploadRefusedOffline: --upload with --offline is refused before
// anything runs (exit 3).
func TestVerifyUploadRefusedOffline(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	_, errs, code := runCLI(t, "--offline", "verify", "KST-1", "--upload")
	if code != core.ExitRefused || !strings.Contains(errs, "--offline") {
		t.Fatalf("code %d: %s", code, errs)
	}
}
