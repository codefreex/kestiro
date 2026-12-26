// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cloudclient

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Session describes the signed-in session.
type Session struct {
	User         User    `json:"user"`
	SessionID    string  `json:"session_id"`
	Kind         string  `json:"kind"`
	AuthMethod   string  `json:"auth_method"`
	CurrentOrgID *string `json:"current_org_id"`
}

// Org is an organization the person belongs to.
type Org struct {
	ID        string `json:"org_id"`
	Name      string `json:"name"`
	Slug      string `json:"slug"`
	Region    string `json:"region"`
	Status    string `json:"status"`
	Role      string `json:"role"`
	RoleLabel string `json:"role_label"`
	Current   bool   `json:"current"`
}

// Session returns the current session (for whoami).
func (c *Client) Session(ctx context.Context) (*Session, error) {
	var s Session
	if err := c.do(ctx, http.MethodGet, "/api/v1/auth/session", nil, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Orgs lists the person's organizations.
func (c *Client) Orgs(ctx context.Context) ([]Org, error) {
	var out struct {
		Organizations []Org `json:"organizations"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/orgs", nil, &out); err != nil {
		return nil, err
	}
	return out.Organizations, nil
}

// SwitchOrg makes orgID the session's current organization.
func (c *Client) SwitchOrg(ctx context.Context, orgID string) error {
	return c.do(ctx, http.MethodPost, "/api/v1/orgs/"+url.PathEscape(orgID)+"/switch", nil, nil)
}

// Logout ends the command-line session on the server.
func (c *Client) Logout(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/api/v1/auth/logout", nil, nil)
}

// EnrollmentToken is a single-use token for linking one machine.
type EnrollmentToken struct {
	ID        string    `json:"id"`
	Token     string    `json:"token"`
	Kind      string    `json:"kind"`
	ExpiresAt time.Time `json:"expires_at"`
}

// CreateEnrollmentToken asks for a token to link a machine (needs a person
// or token with the guard:write permission).
func (c *Client) CreateEnrollmentToken(ctx context.Context, orgID, name, team string) (*EnrollmentToken, error) {
	var t EnrollmentToken
	in := map[string]any{"name": name, "kind": "guard", "team": team}
	if err := c.do(ctx, http.MethodPost, "/api/v1/orgs/"+url.PathEscape(orgID)+"/components/enrollment-tokens", in, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

// EnrollRequest describes this machine.
type EnrollRequest struct {
	Token    string `json:"token"`
	Name     string `json:"name"`
	Kind     string `json:"kind,omitempty"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Version  string `json:"version"`
	Team     string `json:"team,omitempty"`
}

// Machine is an enrolled machine as the server describes it.
type Machine struct {
	ID              string     `json:"id"`
	Kind            string     `json:"kind"`
	Name            string     `json:"name"`
	Hostname        string     `json:"hostname"`
	OS              string     `json:"os"`
	Version         string     `json:"version"`
	Team            string     `json:"team"`
	Status          string     `json:"status"`
	Online          bool       `json:"online"`
	EnrolledAt      time.Time  `json:"enrolled_at"`
	LastHeartbeatAt *time.Time `json:"last_heartbeat_at"`
}

// SigningKey is the organization's public policy signing key.
type SigningKey struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
}

// Enrollment is the answer to Enroll; Credential is shown only once.
type Enrollment struct {
	Component  Machine     `json:"component"`
	Credential string      `json:"credential"`
	OrgID      string      `json:"org_id"`
	OrgName    string      `json:"org_name"`
	SigningKey *SigningKey `json:"policy_signing_key"`
}

// Enroll exchanges an enrollment token for this machine's credential. It
// needs no sign-in.
func (c *Client) Enroll(ctx context.Context, in EnrollRequest) (*Enrollment, error) {
	var out Enrollment
	if err := c.do(ctx, http.MethodPost, "/api/v1/agent-control/enroll", in, &out, noAuth()); err != nil {
		return nil, err
	}
	return &out, nil
}

// KillEntry is one active stop.
type KillEntry struct {
	Scope     string    `json:"scope"`
	Target    string    `json:"target"`
	Active    bool      `json:"active"`
	Hard      bool      `json:"hard"`
	Reason    string    `json:"reason"`
	Label     string    `json:"label"`
	Via       string    `json:"via"`
	ChangedAt time.Time `json:"changed_at"`
}

// PolicyRef is an active central policy version.
type PolicyRef struct {
	ID      string `json:"id"`
	Scope   string `json:"scope"`
	Target  string `json:"target"`
	Version int    `json:"version"`
	SHA256  string `json:"sha256"`
}

// ControlState is what the machine must enforce right now.
type ControlState struct {
	ServerTime  time.Time `json:"server_time"`
	Cursor      int64     `json:"cursor"`
	ComponentID string    `json:"component_id"`
	// Team is the team this machine belongs to ("" for none, nil when the
	// server does not say). Stopping it stops every agent on the machine.
	Team       *string     `json:"team,omitempty"`
	Kill       []KillEntry `json:"kill"`
	Policies   []PolicyRef `json:"policies"`
	SigningKey SigningKey  `json:"policy_signing_key"`
	// PreviousKeys are the policy keys the current one replaced, newest first.
	PreviousKeys []PreviousKey `json:"previous_policy_keys,omitempty"`
}

// Heartbeat reports this machine as running and returns its control state.
func (c *Client) Heartbeat(ctx context.Context, version string) (*ControlState, error) {
	var st ControlState
	if err := c.do(ctx, http.MethodPost, "/api/v1/agent-control/heartbeat", map[string]string{"version": version}, &st, noAuth(), withMachine(c.MachineToken)); err != nil {
		return nil, err
	}
	return &st, nil
}

// KillState returns the organization's active stops.
func (c *Client) KillState(ctx context.Context, orgID string) ([]KillEntry, error) {
	var out struct {
		Active []KillEntry `json:"active"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/orgs/"+url.PathEscape(orgID)+"/guard/kill", nil, &out); err != nil {
		return nil, err
	}
	return out.Active, nil
}

// UploadLocation points at code.
type UploadLocation struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line,omitempty"`
	Snippet   string `json:"snippet,omitempty"`
}

// UploadFinding is one finding in an upload.
type UploadFinding struct {
	Fingerprint  string         `json:"fingerprint"`
	LocalID      string         `json:"local_id"`
	Kind         string         `json:"kind"`
	RuleID       string         `json:"rule_id"`
	CWE          string         `json:"cwe"`
	Title        string         `json:"title"`
	Description  string         `json:"description"`
	Severity     string         `json:"severity"`
	Label        string         `json:"label"`
	Status       string         `json:"status"`
	Confidence   float64        `json:"confidence"`
	ContextScore float64        `json:"context_score"`
	Location     UploadLocation `json:"location"`
	Remediation  string         `json:"remediation"`
	References   []string       `json:"references"`
	EvidenceRef  string         `json:"evidence_ref"`
	Source       string         `json:"source"`
	FirstSeen    time.Time      `json:"first_seen"`
	LastSeen     time.Time      `json:"last_seen"`
}

// UploadProject names the project the findings belong to.
type UploadProject struct {
	Name          string `json:"name"`
	RepoURL       string `json:"repo_url"`
	DefaultBranch string `json:"default_branch"`
}

// UploadScanInfo describes the scan.
type UploadScanInfo struct {
	ID         string     `json:"id"`
	Commit     string     `json:"commit"`
	Kinds      []string   `json:"kinds"`
	Source     string     `json:"source"`
	StartedAt  *time.Time `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Complete   bool       `json:"complete"`
}

// UploadRequest is the body of a findings upload.
type UploadRequest struct {
	Project  UploadProject   `json:"project"`
	Scan     UploadScanInfo  `json:"scan"`
	Findings []UploadFinding `json:"findings"`
}

// UploadResult summarises an upload.
type UploadResult struct {
	ProjectID      string   `json:"project_id"`
	ProjectCreated bool     `json:"project_created"`
	UploadID       string   `json:"upload_id"`
	Total          int      `json:"total"`
	Created        int      `json:"created"`
	Updated        int      `json:"updated"`
	Reopened       int      `json:"reopened"`
	Resolved       int      `json:"resolved"`
	IDs            []string `json:"ids"`
	URL            string   `json:"url"`
	// Proofs reports the signed proofs sent after the findings (set by
	// UploadScan, not by the server).
	Proofs *ProofSummary `json:"proofs,omitempty"`
}

// MaxUploadBatch is the most findings the server takes in one upload.
const MaxUploadBatch = 5000

// UploadFindings sends findings, in batches when there are many. Findings
// missing from a complete scan are only resolved when everything fits in one
// upload, so a large scan never marks findings fixed by mistake.
func (c *Client) UploadFindings(ctx context.Context, orgID string, req UploadRequest) (*UploadResult, error) {
	path := "/api/v1/orgs/" + url.PathEscape(orgID) + "/findings/upload"
	if len(req.Findings) <= MaxUploadBatch {
		var out UploadResult
		if err := c.do(ctx, http.MethodPost, path, req, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	total := &UploadResult{IDs: []string{}}
	all := req.Findings
	for i := 0; i < len(all); i += MaxUploadBatch {
		end := i + MaxUploadBatch
		if end > len(all) {
			end = len(all)
		}
		part := req
		part.Findings = all[i:end]
		part.Scan.Complete = false
		var out UploadResult
		if err := c.do(ctx, http.MethodPost, path, part, &out); err != nil {
			return nil, err
		}
		total.ProjectID, total.UploadID, total.URL = out.ProjectID, out.UploadID, out.URL
		total.ProjectCreated = total.ProjectCreated || out.ProjectCreated
		total.Total += out.Total
		total.Created += out.Created
		total.Updated += out.Updated
		total.Reopened += out.Reopened
		total.IDs = append(total.IDs, out.IDs...)
	}
	return total, nil
}
