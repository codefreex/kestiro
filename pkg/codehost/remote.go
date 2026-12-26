// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package codehost

import (
	"net/url"
	"regexp"
	"strings"
)

// Remote is where a Git remote points.
type Remote struct {
	// Host is the server's name without a port.
	Host string `json:"host"`
	// Kind is the product, "" when the server's name does not tell (a
	// self-hosted one).
	Kind Kind `json:"kind,omitempty"`
	// Path is the repository's path on the host: owner/name on GitHub and
	// Bitbucket, any depth on GitLab, organization/project/name on Azure
	// DevOps.
	Path string `json:"path"`
}

func (r Remote) String() string { return r.Host + "/" + r.Path }

// scpLike is the git@host:path form.
var scpLike = regexp.MustCompile(`^(?:[^@/\s]+@)?([A-Za-z0-9.\-]+):([^\s]+)$`)

// ParseRemote reads https, ssh and scp-style remote addresses.
func ParseRemote(raw string) (Remote, bool) {
	raw = strings.TrimSpace(raw)
	host, path := "", ""
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return Remote{}, false
		}
		switch strings.ToLower(u.Scheme) {
		case "https", "http", "ssh", "git", "git+ssh", "ssh+git":
		default:
			return Remote{}, false
		}
		host, path = u.Hostname(), u.Path
	} else if m := scpLike.FindStringSubmatch(raw); m != nil {
		if len(m[1]) == 1 {
			return Remote{}, false // C:\folder or C:/folder
		}
		host, path = m[1], m[2]
		if p, err := url.PathUnescape(path); err == nil {
			path = p
		}
	} else {
		return Remote{}, false
	}
	host = strings.ToLower(host)
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return Remote{}, false
		}
	}
	last := len(parts) - 1
	parts[last] = strings.TrimSuffix(parts[last], ".git")
	if parts[last] == "" {
		return Remote{}, false
	}
	r := Remote{Host: host}
	switch {
	case host == "github.com" || host == "www.github.com" || host == "ssh.github.com":
		r.Host, r.Kind = "github.com", GitHub
	case host == "gitlab.com" || host == "altssh.gitlab.com":
		r.Host, r.Kind = "gitlab.com", GitLab
	case host == "bitbucket.org" || host == "altssh.bitbucket.org":
		r.Host, r.Kind = "bitbucket.org", Bitbucket
	case host == "dev.azure.com" || host == "ssh.dev.azure.com" || host == "vs-ssh.visualstudio.com" || strings.HasSuffix(host, ".visualstudio.com"):
		r.Host, r.Kind = "dev.azure.com", Azure
		if org, ok := strings.CutSuffix(host, ".visualstudio.com"); ok && org != "vs-ssh" {
			if strings.EqualFold(parts[0], "DefaultCollection") {
				parts = parts[1:]
			}
			parts = append([]string{org}, parts...)
		}
		if parts[0] == "v3" { // git@ssh.dev.azure.com:v3/organization/project/name
			parts = parts[1:]
		}
	}
	if r.Kind == Azure || r.Kind == "" {
		for i, p := range parts {
			if p != "_git" || i == 0 || i != len(parts)-2 {
				continue
			}
			before, name := parts[:i], parts[i+1]
			if r.Kind == Azure && len(before) == 1 { // the project has the repository's name
				before = append(before[:1:1], name)
			}
			r.Kind = Azure
			parts = append(before[:len(before):len(before)], name)
			break
		}
	}
	want := 2
	if r.Kind == Azure {
		want = 3
	}
	if len(parts) < want || (len(parts) > want && (r.Kind == GitHub || r.Kind == Bitbucket || r.Host == "dev.azure.com")) {
		return Remote{}, false
	}
	r.Path = strings.Join(parts, "/")
	return r, true
}
