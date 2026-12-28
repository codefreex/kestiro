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
// before the thread starts. A thread started in this console runs on this
// computer. Threads on Kestiro's servers are started in Kestiro Cloud, so
// those places are listed with the way there; a thread asked to run there is
// refused, never moved somewhere else.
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
	// Reason says why a thread cannot be started there from here, and where
	// or how it can.
	Reason string `json:"reason,omitempty"`
	// URL is the page in Kestiro Cloud where threads there are started.
	URL string `json:"url,omitempty"`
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

// cloudApp is where people use Kestiro Cloud. Any other server has its app
// and its API at one address.
const cloudApp = "https://app.kestiro.io"

// threadsPage is the page of the linked Kestiro Cloud where threads start.
func threadsPage(server string) string {
	server = strings.TrimRight(withoutCredentials(server), "/")
	if server == "" || server == cloudclient.DefaultServer {
		server = cloudApp
	}
	return server + "/threads"
}

const howToLink = "Link this computer to Kestiro Cloud first: kestiro cloud link."

// runLocations lists where a thread for the project can run.
func (m *missionsAPI) runLocations(ctx context.Context, projectID string) []RunLocation {
	linked, org, page := false, "", ""
	if p, err := cloudclient.LoadProfile(m.s.o.Home); err == nil && p != nil && (p.MachineID != "" || p.OrgID != "") {
		linked = true
		org = p.OrgName
		if p.MachineOrg != "" {
			org = p.MachineOrg
		}
		page = threadsPage(p.Server)
	}

	local := RunLocation{
		ID: RunsOnThisComputer, Label: "This computer", Available: true,
		CodeGoes: "Your code stays on this computer. Kestiro sends the parts it reads to the model you choose, with secrets removed.",
		Result:   "Changes stay on a local branch. Nothing is pushed or opened without your click.",
	}

	cloud := RunLocation{
		ID: RunsOnCloud, Label: "Kestiro Cloud", Organization: org, URL: page, Reason: howToLink,
		CodeGoes: "Kestiro Cloud clones your repository onto an isolated server that Kestiro runs. This computer sends no code. The copy is deleted after each answer.",
		Result:   "The thread stays in Kestiro Cloud, with its answers, findings and drafted changes. A pull request opens only when you click Open pull request.",
	}
	if linked {
		cloud.Reason = "This computer is linked to Kestiro Cloud. Threads on Kestiro's servers are started there (" + page + ")."
	}

	repo := RunLocation{
		ID: RunsOnRepository, Label: "GitHub repository", Organization: org, URL: page,
		CodeGoes: "Kestiro Cloud clones the repository onto an isolated server that Kestiro runs. This computer sends no code.",
		Result:   "The change is a draft in Kestiro Cloud. A pull request opens only when you click Open pull request.",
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
		repo.Reason = "This project has no repository address. Add it to the project to see its repository here."
	case !github:
		repo.Reason = "This is not a GitHub repository. Threads that work on a repository on Kestiro's servers are started in Kestiro Cloud, which says which repositories it can use."
	case !linked:
		repo.Reason = howToLink
	default:
		repo.Reason = "Threads on this repository run on Kestiro's servers and are started in Kestiro Cloud (" + page + ")."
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

// checkRunsOn refuses every place but this computer, with the way to start a
// thread there. It returns nil for this computer.
func (m *missionsAPI) checkRunsOn(ctx context.Context, runsOn, projectID string) *Problem {
	switch runsOn {
	case "", RunsOnThisComputer:
		return nil
	case RunsOnCloud, RunsOnRepository:
	default:
		return invalidField("runs_on", "Choose This computer, Kestiro Cloud or GitHub repository.")
	}
	reason := ""
	for _, l := range m.runLocations(ctx, projectID) {
		if l.ID == runsOn {
			reason = l.Reason
		}
	}
	p := problemf("conflict", "%s Nothing was sent.", reason)
	p.Title = "This place cannot take threads from here"
	p.Errors = []FieldError{{Field: "runs_on", Message: reason}}
	return p
}
