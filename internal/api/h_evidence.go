// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"crypto/ed25519"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/codefreex/kestiro/pkg/evidence"
)

// trustedProofKeys returns the keys whose signed proofs are accepted, the
// same set kestiro findings and kestiro evidence verify use: the local
// signing key and every *.pub in <home>/keys/trusted.
func trustedProofKeys(home string) ([]ed25519.PublicKey, error) {
	dir := keysDir(home)
	var keys []ed25519.PublicKey
	if k, err := evidence.LocalPublicKey(dir); err == nil && k != nil {
		keys = append(keys, k)
	} else {
		if b, err := os.ReadFile(filepath.Join(dir, "evidence_ed25519.pub")); err == nil {
			if k, err := evidence.ParsePublicKey(string(b)); err == nil {
				keys = append(keys, k)
			}
		}
	}
	if ents, err := os.ReadDir(filepath.Join(dir, "trusted")); err == nil {
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".pub") {
				continue
			}
			if b, err := os.ReadFile(filepath.Join(dir, "trusted", e.Name())); err == nil {
				if k, err := evidence.ParsePublicKey(string(b)); err == nil {
					keys = append(keys, k)
				}
			}
		}
	}
	return keys, nil
}

// evidenceReason turns an evidence check reason into customer words.
func evidenceReason(r string) string {
	switch {
	case strings.HasPrefix(r, "no "+evidence.EnvelopeFile):
		return "The folder has no signed evidence file."
	case strings.HasPrefix(r, "envelope is not valid JSON"), strings.HasPrefix(r, "payload is not base64"),
		strings.HasPrefix(r, "statement is not valid JSON"), strings.HasPrefix(r, "unexpected payload type"):
		return "The signed evidence file is damaged."
	case strings.HasPrefix(r, "not a Kestiro evidence statement"):
		return "The signed evidence file was not made by Kestiro."
	case strings.HasPrefix(r, "files match, but no trusted key"):
		return "The files match, but no trusted key is set up to check the signature."
	case strings.HasPrefix(r, "signature does not match any trusted key"):
		return "The signature does not match any trusted key."
	}
	if r == "" {
		return r
	}
	return strings.ToUpper(r[:1]) + r[1:] + "."
}

// checkEvidence verifies a signed evidence folder.
func (s *Server) checkEvidence(dir string) EvidenceVerification {
	keys, _ := trustedProofKeys(s.o.Home)
	rep := evidence.Verify(dir, keys)
	out := EvidenceVerification{Result: rep.Result.String(), Reasons: []string{}, KeyID: rep.KeyID, CheckedAt: s.now()}
	bad := map[string]bool{}
	for _, r := range rep.Reasons {
		out.Reasons = append(out.Reasons, evidenceReason(r))
		for _, pre := range []string{"missing file ", "file changed after signing: ", "subject name escapes the folder: "} {
			if strings.HasPrefix(r, pre) {
				bad[strings.TrimPrefix(r, pre)] = true
			}
		}
	}
	if st := rep.Statement; st != nil {
		out.Tool, out.ToolVersion, out.Kind, out.Commit = st.Predicate.Tool, st.Predicate.ToolVersion, st.Predicate.Kind, st.Predicate.Commit
		out.SignedAt = timePtr(st.Predicate.SignedAt)
		for _, sub := range st.Subject {
			out.Subjects = append(out.Subjects, EvidenceSubject{Name: sub.Name, SHA256: sub.Digest["sha256"], OK: !bad[sub.Name]})
		}
	}
	return out
}

// POST /evidence/verify
func (s *Server) hVerifyEvidence(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Ref  string `json:"ref"`
		Path string `json:"path"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	ref, path := strings.TrimSpace(body.Ref), strings.TrimSpace(body.Path)
	if (ref == "") == (path == "") {
		writeProblem(w, r, invalidField("ref", "Send either ref (from a finding, fix, session or recovery) or path (a folder on this machine), not both."))
		return
	}
	dir := path
	if ref != "" {
		dir = s.resolveEvidenceRef(r, ref)
		if dir == "" {
			writeProblem(w, r, invalidField("ref", "That evidence reference is not known on this machine."))
			return
		}
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		writeProblem(w, r, invalidField(map[bool]string{true: "ref", false: "path"}[ref != ""], "That folder does not exist on this machine."))
		return
	}
	res := s.checkEvidence(dir)
	s.audit(r, "evidence.verify", "Checked signed evidence: "+res.Result, nil)
	writeJSON(w, http.StatusOK, res)
}

// resolveEvidenceRef maps an evidence_ref to its folder. Findings store the
// folder path itself; anything else must be a folder under the evidence
// directory.
func (s *Server) resolveEvidenceRef(r *http.Request, ref string) string {
	if filepath.IsAbs(ref) {
		if fi, err := os.Stat(ref); err == nil && fi.IsDir() {
			return ref
		}
		return ""
	}
	clean := filepath.Clean(ref)
	if strings.HasPrefix(clean, "..") || strings.ContainsAny(clean, `:`) {
		return ""
	}
	p := filepath.Join(s.o.Home, "evidence", clean)
	if fi, err := os.Stat(p); err == nil && fi.IsDir() {
		return p
	}
	return ""
}
