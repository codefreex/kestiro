// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cloudclient

import (
	"context"
	"crypto/ed25519"
	"net/url"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/redact"
)

// UploadOptions configure UploadScan.
type UploadOptions struct {
	// Home is the Kestiro home folder (store.Home()).
	Home string
	// Secrets holds the stored session (KeyStore in the CLI).
	Secrets SecretStore
	// Env reads KESTIRO_SERVER, KESTIRO_TOKEN and KESTIRO_ORG (os.Getenv
	// when nil).
	Env Env
	// Server and OrgID override the profile when set.
	Server string
	OrgID  string
	// Complete says the scan covered the whole project for its kinds (no
	// --diff, no file list, not resumed partially). Open findings of those
	// kinds that were not reported are then marked fixed in Kestiro Cloud.
	Complete bool
	// EvidenceKey is this machine's evidence signing public key. When set,
	// the signed proofs of findings labelled Confirmed here are sent after
	// the findings (they verify with this key), so Kestiro Cloud can check
	// them and show the findings as Confirmed. Without it, or when this
	// machine is not linked, those findings show as Likely in Cloud.
	EvidenceKey ed25519.PublicKey
}

// BuildUpload turns a local scan into an upload request. Local-only fields
// (the internal key, acceptance details, history) stay on this machine.
// Text that can quote source code (title, description, remediation and the
// code snippet) is masked here, so secrets and personal data found by the
// scan never leave the machine; the server masks it again before storing.
func BuildUpload(proj *findings.Project, sc *findings.Scan, list []findings.Finding, complete bool) UploadRequest {
	req := UploadRequest{Findings: make([]UploadFinding, 0, len(list))}
	if proj != nil {
		req.Project = UploadProject{Name: proj.Name, RepoURL: cleanRepoURL(proj.RepoURL), DefaultBranch: proj.DefaultBranch}
	}
	if sc != nil {
		started := sc.StartedAt
		req.Scan = UploadScanInfo{ID: sc.ID, Commit: sc.Commit, Kinds: append([]string(nil), sc.Kinds...), Source: sc.Source, FinishedAt: sc.FinishedAt, Complete: complete}
		if !started.IsZero() {
			req.Scan.StartedAt = &started
		}
	}
	if req.Scan.Kinds == nil {
		req.Scan.Kinds = []string{}
	}
	for _, f := range list {
		refs := f.References
		if refs == nil {
			refs = []string{}
		}
		req.Findings = append(req.Findings, UploadFinding{
			Fingerprint: f.Fingerprint, LocalID: f.ID, Kind: f.Kind, RuleID: f.RuleID, CWE: f.CWE,
			Title: redact.String(f.Title), Description: redact.String(f.Description), Severity: string(f.Severity), Label: string(f.Label), Status: string(f.Status),
			Confidence: f.Confidence, ContextScore: f.ContextScore,
			Location:    UploadLocation{File: f.Location.File, StartLine: f.Location.StartLine, EndLine: f.Location.EndLine, Snippet: redact.String(f.Location.Snippet)},
			Remediation: redact.String(f.Remediation), References: refs, EvidenceRef: f.EvidenceRef, Source: f.Source,
			FirstSeen: nonZero(f.FirstSeen), LastSeen: nonZero(f.LastSeen),
		})
	}
	return req
}

// cleanRepoURL drops a user name, password or access token from a
// repository address (https://x-access-token:ghp_...@github.com/org/repo)
// and its query and fragment, so a credential stored in the local git
// remote never leaves the machine. scp-style addresses (git@host:org/repo)
// carry only a user name and are kept as they are.
func cleanRepoURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return raw
	}
	if !strings.Contains(raw, "://") {
		// scp-like "user@host:path" or "user:token@host/path": keep the
		// plain "git" user, drop any other user part.
		if i := strings.LastIndex(raw, "@"); i >= 0 {
			if user := raw[:i]; user != "git" {
				return raw[i+1:]
			}
		}
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		// Unparseable: keep only what follows the last "@" so nothing that
		// looks like a credential is sent.
		if i := strings.LastIndex(raw, "@"); i >= 0 {
			if j := strings.Index(raw, "://"); j >= 0 && j < i {
				return raw[:j+3] + raw[i+1:]
			}
		}
		return raw
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.String()
}

// CleanRepoURL removes credentials, query and fragment from a repository
// address so it can be shown, logged or sent without leaking a token.
func CleanRepoURL(raw string) string { return cleanRepoURL(raw) }

func nonZero(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t
}

// UploadScan sends one scan's findings to the signed-in organization. It is
// the function `kestiro scan --upload` calls after a scan finishes:
//
//	home, _ := store.Home()
//	ks, _ := keys.Open(ctx, keys.Options{Home: home})
//	res, err := cloudclient.UploadScan(ctx, cloudclient.UploadOptions{
//		Home: home, Secrets: cloudclient.KeyStore(ks), Complete: run.Diff == "" && run.Files == nil,
//	}, out.Project, out.Scan, out.Findings)
//
// It returns ErrNotSignedIn (exit code 2) when there is no session and no
// KESTIRO_TOKEN, and a usage error when no organization is chosen.
func UploadScan(ctx context.Context, o UploadOptions, proj *findings.Project, sc *findings.Scan, list []findings.Finding) (*UploadResult, error) {
	p, err := LoadProfile(o.Home)
	if err != nil {
		return nil, err
	}
	c, err := PersonClient(ctx, ServerFor(o.Server, p, o.Env), o.Secrets, o.Env)
	if err != nil {
		return nil, err
	}
	org := o.OrgID
	if org == "" {
		if org, err = c.Organization(ctx, p, o.Env); err != nil {
			return nil, err
		}
	}
	server := ServerFor(o.Server, p, o.Env)
	res, err := c.UploadFindings(ctx, org, BuildUpload(proj, sc, list, o.Complete))
	if err != nil {
		return nil, err
	}
	res.Proofs = sendProofs(ctx, o, p, server, org, c, res.ProjectID, list)
	return res, nil
}
