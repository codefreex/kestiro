// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/missions"
)

// Where a thread can run (ADR 0003 R9). Every place says where code goes
// before the thread starts. A place that cannot run threads yet is listed
// as unavailable with the reason; it is never faked and a thread asked to
// run there is refused, never moved somewhere else.
const (
	RunsOnThisComputer = missions.RunsOnThisComputer
	RunsOnCloud        = "kestiro_cloud"
	RunsOnRepository   = "repository"
)

// RunLocation is one place a thread can run.
type RunLocation struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Available bool   `json:"available"`
	// Reason says why the place is not available and what would change it.
	Reason string `json:"reason,omitempty"`
	// CodeGoes says, before the thread starts, where the project's code goes.
	CodeGoes string `json:"code_goes"`
	// Result says what comes back and what still needs a person.
	Result       string         `json:"result"`
	Organization string         `json:"organization,omitempty"`
	Repository   *RunRepository `json:"repository,omitempty"`
}

// RunRepository is the repository and branch a repository thread works on.
type RunRepository struct {
	URL    string `json:"url"`
	Name   string `json:"name"`
	Branch string `json:"branch,omitempty"`
}

// cloudThreadsAvailable reports whether Kestiro Cloud can take threads.
// Hosted jobs run scans, proofs and the benchmark today
// (cloud/server/internal/hosted); none of them is an agent thread, so this
// stays false until a hosted thread kind exists. Tests may change it.
var cloudThreadsAvailable = func(context.Context) bool { return false }

// runLocations lists where a thread for the project can run.
func (m *missionsAPI) runLocations(ctx context.Context, projectID string) []RunLocation {
	linked, org := false, ""
	if p, err := cloudclient.LoadProfile(m.s.o.Home); err == nil && p != nil && (p.MachineID != "" || p.OrgID != "") {
		linked = true
		org = p.OrgName
		if p.MachineOrg != "" {
			org = p.MachineOrg
		}
	}
	hosted := linked && cloudThreadsAvailable(ctx)

	local := RunLocation{
		ID: RunsOnThisComputer, Label: "This computer", Available: true,
		CodeGoes: "Your code stays on this computer. Kestiro sends the parts it reads to the model you choose, with secrets removed.",
		Result:   "Changes stay on a local branch. Nothing is pushed or opened without your click.",
	}

	cloud := RunLocation{
		ID: RunsOnCloud, Label: "Kestiro Cloud", Available: hosted, Organization: org,
		CodeGoes: "A copy of the project goes to an isolated server Kestiro runs for your organization. The copy is deleted when the thread ends.",
		Result:   "Answers and findings come back here. Changes come back as a branch you can review.",
	}
	switch {
	case !linked:
		cloud.Reason = "Link this computer to Kestiro Cloud first: kestiro cloud link."
	case !hosted:
		cloud.Reason = "Kestiro Cloud runs scans and proofs on its own isolated servers today. Threads there are not available yet."
	}

	repo := RunLocation{
		ID: RunsOnRepository, Label: "GitHub repository", Available: false, Organization: org,
		CodeGoes: "Kestiro Cloud clones the repository onto an isolated server. Your computer sends no code.",
		Result:   "Changes come back as a branch. A pull request opens only when you click Open pull request.",
	}
	var proj struct{ url, branch string }
	if projectID != "" {
		if p, err := m.s.fnd.Project(ctx, projectID); err == nil {
			proj.url, proj.branch = p.RepoURL, p.DefaultBranch
		}
	}
	name, github := repoName(proj.url)
	if proj.url != "" {
		repo.Repository = &RunRepository{URL: withoutCredentials(proj.url), Name: name, Branch: proj.branch}
		if name != "" {
			repo.Label = name
		}
	}
	switch {
	case proj.url == "":
		repo.Reason = "This project has no repository address. Add it to the project to run threads on the repository."
	case !github:
		repo.Reason = "Only GitHub repositories can run threads on a Kestiro server."
	case !linked:
		repo.Reason = "Link this computer to Kestiro Cloud first: kestiro cloud link."
	case !hosted:
		repo.Reason = "Repository threads run on Kestiro Cloud servers, which do not take threads yet."
	default:
		repo.Available = true
	}
	return []RunLocation{local, cloud, repo}
}

// repoName turns a repository address into owner/name and says whether it
// is on GitHub. Credentials in the address are never returned.
func repoName(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	host, path := "", ""
	if strings.HasPrefix(raw, "git@") {
		rest := strings.TrimPrefix(raw, "git@")
		if i := strings.Index(rest, ":"); i > 0 {
			host, path = rest[:i], rest[i+1:]
		}
	} else if u, err := url.Parse(raw); err == nil {
		host, path = u.Hostname(), u.Path
	}
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	if host == "" || path == "" {
		return "", false
	}
	return path, strings.EqualFold(host, "github.com")
}

// withoutCredentials drops a user name, password or token from an address,
// and its query and fragment, so a credential never reaches the page or a
// log. Scheme-less "user:token@host/path" forms and addresses that do not
// parse keep only what follows the last "@".
func withoutCredentials(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if strings.HasPrefix(raw, "git@") && !strings.Contains(raw, "://") {
		return raw // scp form: a user name only, no secret
	}
	scheme := ""
	rest := raw
	if j := strings.Index(raw, "://"); j >= 0 {
		scheme, rest = raw[:j+3], raw[j+3:]
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		rest = rest[at+1:]
	}
	return scheme + rest
}

// GET /threads/locations
func (m *missionsAPI) hLocations(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": m.runLocations(r.Context(), r.URL.Query().Get("project_id"))})
}

// checkRunsOn refuses a place that cannot run the thread. It returns nil
// for this computer.
func (m *missionsAPI) checkRunsOn(ctx context.Context, runsOn, projectID string) *Problem {
	switch runsOn {
	case "", RunsOnThisComputer:
		return nil
	case RunsOnCloud, RunsOnRepository:
	default:
		return invalidField("runs_on", "Choose This computer, Kestiro Cloud or GitHub repository.")
	}
	for _, l := range m.runLocations(ctx, projectID) {
		if l.ID != runsOn {
			continue
		}
		if l.Available {
			// The engine in this process runs threads here only; a hosted
			// run has no runner yet, so it is refused rather than run locally.
			p := problemf("conflict", "%s cannot take threads from this computer yet. Nothing was sent.", l.Label)
			p.Title = "This place cannot take threads"
			return p
		}
		p := problemf("conflict", "%s Nothing was sent.", l.Reason)
		p.Title = "This place cannot take threads"
		p.Errors = []FieldError{{Field: "runs_on", Message: l.Reason}}
		return p
	}
	return invalidField("runs_on", "Choose This computer, Kestiro Cloud or GitHub repository.")
}
