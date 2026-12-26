// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cloudclient

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
)

// Signed proofs in Kestiro Cloud. Cloud stores every uploaded finding as
// Likely, whatever label it claims. A finding becomes Confirmed there only
// when Cloud checks a signed proof itself: this machine registers the
// public half of its evidence key with its machine credential (kestiro
// cloud link), then sends each proof bundle's signed envelope and signed
// result file. Only bundles this machine signed are sent, and only after
// they verify locally with this machine's key.

// ProofResultFile is the file in a finding-proof bundle that states the
// outcome; the server checks it against the signed digest.
const ProofResultFile = "result.json"

// EvidenceKey is this machine's registered proof signing key.
type EvidenceKey struct {
	KeyID        string    `json:"key_id"`
	Algorithm    string    `json:"algorithm"`
	RegisteredAt time.Time `json:"registered_at"`
	Created      bool      `json:"created"`
}

// RegisterEvidenceKey records this machine's public evidence key (needs the
// machine credential). Registering the same key again changes nothing.
func (c *Client) RegisterEvidenceKey(ctx context.Context, pub ed25519.PublicKey) (*EvidenceKey, error) {
	if c.MachineToken == "" {
		return nil, core.Usage("this machine is not linked to Kestiro Cloud; run kestiro cloud link")
	}
	var out EvidenceKey
	in := map[string]string{"public_key": base64.StdEncoding.EncodeToString(pub)}
	if err := c.do(ctx, http.MethodPost, "/api/v1/agent-control/evidence-key", in, &out, noAuth(), withMachine(c.MachineToken)); err != nil {
		return nil, err
	}
	return &out, nil
}

// ProofInput is one proof sent to Cloud.
type ProofInput struct {
	Fingerprint string          `json:"fingerprint"`
	Envelope    json.RawMessage `json:"envelope"`
	Result      string          `json:"result"` // result.json, base64
}

// ProofUpload is the body of POST /orgs/{orgID}/finding-proofs.
type ProofUpload struct {
	ProjectID string       `json:"project_id"`
	Proofs    []ProofInput `json:"proofs"`
}

// ProofOutcome is Cloud's answer for one proof.
type ProofOutcome struct {
	Fingerprint string `json:"fingerprint"`
	DisplayID   string `json:"display_id,omitempty"`
	Outcome     string `json:"outcome"`
	Reason      string `json:"reason"`
	Label       string `json:"label,omitempty"`
	ProofID     string `json:"proof_id,omitempty"`
	Machine     string `json:"machine,omitempty"`
}

// ProofUploadResult is Cloud's answer for a proof upload.
type ProofUploadResult struct {
	Confirmed    int            `json:"confirmed"`
	NotConfirmed int            `json:"not_confirmed"`
	Results      []ProofOutcome `json:"results"`
}

// ProofSummary is what scan and verify report about proofs after an
// upload.
type ProofSummary struct {
	// Sent is the number of proofs sent; Confirmed of them Cloud accepted.
	Sent         int            `json:"sent"`
	Confirmed    int            `json:"confirmed"`
	NotConfirmed int            `json:"not_confirmed"`
	Results      []ProofOutcome `json:"results,omitempty"`
	// Skipped counts findings labelled Confirmed here whose proof was not
	// sent (no bundle, not signed by this machine, or changed since).
	Skipped int `json:"skipped"`
	// Note explains why proofs were not sent at all (machine not linked).
	Note string `json:"note,omitempty"`
}

// MaxProofBatch is the most proofs the server takes in one request.
const MaxProofBatch = 200

// UploadProofs sends proofs in batches.
func (c *Client) UploadProofs(ctx context.Context, orgID string, req ProofUpload) (*ProofUploadResult, error) {
	path := "/api/v1/orgs/" + url.PathEscape(orgID) + "/finding-proofs"
	total := &ProofUploadResult{Results: []ProofOutcome{}}
	for i := 0; i < len(req.Proofs); i += MaxProofBatch {
		end := min(i+MaxProofBatch, len(req.Proofs))
		part := ProofUpload{ProjectID: req.ProjectID, Proofs: req.Proofs[i:end]}
		var out ProofUploadResult
		if err := c.do(ctx, http.MethodPost, path, part, &out); err != nil {
			return nil, err
		}
		total.Confirmed += out.Confirmed
		total.NotConfirmed += out.NotConfirmed
		total.Results = append(total.Results, out.Results...)
	}
	return total, nil
}

// BuildProofs collects the proofs to send for findings labelled Confirmed
// on this machine: the bundle must still verify with key (this machine's
// evidence key) and be a finding proof. It returns the proofs and how many
// Confirmed findings had none to send.
func BuildProofs(list []findings.Finding, key ed25519.PublicKey) ([]ProofInput, int) {
	var out []ProofInput
	skipped := 0
	for _, f := range list {
		if f.Label != core.LabelVerified {
			continue
		}
		p, ok := proofFor(f, key)
		if !ok {
			skipped++
			continue
		}
		out = append(out, p)
	}
	return out, skipped
}

func proofFor(f findings.Finding, key ed25519.PublicKey) (ProofInput, bool) {
	dir := f.EvidenceRef
	if dir == "" || len(key) != ed25519.PublicKeySize {
		return ProofInput{}, false
	}
	rep := evidence.Verify(dir, []ed25519.PublicKey{key})
	if rep.Result != evidence.Valid || rep.Statement == nil || rep.Statement.Predicate.Kind != "finding-proof" {
		return ProofInput{}, false
	}
	env, err := os.ReadFile(filepath.Join(dir, evidence.EnvelopeFile))
	if err != nil || !json.Valid(env) {
		return ProofInput{}, false
	}
	res, err := os.ReadFile(filepath.Join(dir, ProofResultFile))
	if err != nil {
		return ProofInput{}, false
	}
	return ProofInput{Fingerprint: f.Fingerprint, Envelope: env, Result: base64.StdEncoding.EncodeToString(res)}, true
}

// sendProofs registers this machine's key and sends the proofs of the
// uploaded findings. Problems with proofs never fail the findings upload:
// they are reported in the summary and the findings stay Likely in Cloud.
func sendProofs(ctx context.Context, o UploadOptions, p *Profile, server, orgID string, person *Client, projectID string, list []findings.Finding) *ProofSummary {
	if len(o.EvidenceKey) != ed25519.PublicKeySize {
		return nil
	}
	proofs, skipped := BuildProofs(list, o.EvidenceKey)
	if len(proofs) == 0 && skipped == 0 {
		return nil
	}
	sum := &ProofSummary{Skipped: skipped}
	if len(proofs) == 0 {
		return sum
	}
	machineTok, err := o.Secrets.Get(SecretMachine)
	if err != nil || machineTok == "" || p.MachineID == "" {
		sum.Skipped += len(proofs)
		sum.Note = "This machine is not linked to Kestiro Cloud, so its signed proofs were not sent and those findings show as Likely there. Run kestiro cloud link, then upload again."
		return sum
	}
	if p.MachineOrgID != "" && p.MachineOrgID != orgID {
		sum.Skipped += len(proofs)
		sum.Note = fmt.Sprintf("This machine is linked to %s, not to the organization the findings went to, so its proofs cannot confirm them there.", orgName(p))
		return sum
	}
	mc, err := New(server)
	if err != nil {
		sum.Skipped += len(proofs)
		sum.Note = err.Error()
		return sum
	}
	mc.HTTP, mc.MachineToken = person.HTTP, machineTok
	if _, err := mc.RegisterEvidenceKey(ctx, o.EvidenceKey); err != nil {
		sum.Skipped += len(proofs)
		sum.Note = "Kestiro Cloud did not accept this machine's proof key (" + err.Error() + "), so the proofs were not sent."
		return sum
	}
	res, err := person.UploadProofs(ctx, orgID, ProofUpload{ProjectID: projectID, Proofs: proofs})
	if err != nil {
		sum.Skipped += len(proofs)
		sum.Note = "The proofs could not be sent: " + err.Error()
		return sum
	}
	sum.Sent, sum.Confirmed, sum.NotConfirmed, sum.Results = len(proofs), res.Confirmed, res.NotConfirmed, res.Results
	return sum
}

func orgName(p *Profile) string {
	if p.MachineOrg != "" {
		return p.MachineOrg
	}
	return "another organization"
}
