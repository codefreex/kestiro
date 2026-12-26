// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package codehost

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/github"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Account is a code host account the person connected or named.
type Account struct {
	Kind Kind
	// Base is the API address the person named, "" for the public service.
	Base string
	// Name is the account as the host calls it, when known.
	Name  string
	Token string
	// Source says where the token comes from, for people.
	Source string
}

// Accounts says which accounts there are.
type Accounts struct {
	// Getenv reads the environment (nil: it is not used).
	Getenv func(string) string
	// Connected returns the account saved for a kind of host.
	Connected func(ctx context.Context, kind Kind) (Account, bool)
	// SavedFirst uses a connected account before the environment. The
	// console does, the command line does not.
	SavedFirst bool
	HTTP       *http.Client
}

// Address variables: the person names another server with them.
var addressEnv = map[Kind]string{
	GitHub: "KESTIRO_GITHUB_API_URL", GitLab: "KESTIRO_GITLAB_URL", Bitbucket: "KESTIRO_BITBUCKET_API_URL", Azure: "KESTIRO_AZURE_DEVOPS_URL",
}

// Token variables, in order. The first ones are those of the hosts' own
// command line tools.
var tokenEnv = map[Kind][]string{
	GitHub: github.TokenEnv, GitLab: {"GITLAB_TOKEN"}, Bitbucket: {"BITBUCKET_TOKEN"}, Azure: {"AZURE_DEVOPS_EXT_PAT", "SYSTEM_ACCESSTOKEN"},
}

// AddressEnv is the variable that names another server for a kind of host.
func AddressEnv(k Kind) string { return addressEnv[k] }

// NotConnected means there is no account for the project's code host.
type NotConnected struct {
	Remote Remote
	// Kind is the product, "" when the server's name does not tell.
	Kind Kind
	why  string
}

func (e *NotConnected) Error() string { return e.why }

func notConnected(r Remote, format string, a ...any) error {
	return &core.ExitError{Code: core.ExitUsage, Err: &NotConnected{Remote: r, Kind: r.Kind, why: fmt.Sprintf(format, a...)}}
}

func (a Accounts) env(name string) string {
	if a.Getenv == nil {
		return ""
	}
	return strings.TrimSpace(a.Getenv(name))
}

func (a Accounts) fromEnv(k Kind) (Account, bool) {
	for _, n := range tokenEnv[k] {
		if v := a.env(n); v != "" {
			return Account{Kind: k, Base: a.env(addressEnv[k]), Token: v, Source: "environment variable " + n}, true
		}
	}
	return Account{}, false
}

func (a Accounts) saved(ctx context.Context, k Kind) (Account, bool) {
	if a.Connected == nil {
		return Account{}, false
	}
	acc, ok := a.Connected(ctx, k)
	if !ok || acc.Token == "" {
		return Account{}, false
	}
	acc.Kind = k
	if v := a.env(addressEnv[k]); v != "" {
		acc.Base = v
	}
	if acc.Source == "" {
		acc.Source = "your connected " + k.Name() + " account"
	}
	return acc, true
}

// all returns the accounts for a kind, the preferred one first.
func (a Accounts) all(ctx context.Context, k Kind) []Account {
	var out []Account
	e, okE := a.fromEnv(k)
	s, okS := a.saved(ctx, k)
	if okS && a.SavedFirst {
		out = append(out, s)
	}
	if okE {
		out = append(out, e)
	}
	if okS && !a.SavedFirst {
		out = append(out, s)
	}
	return out
}

// Find returns the account for a remote. A token only ever goes to the
// server the project is on: the public service, or one the person named. The
// Git remote alone is never enough, because a look-alike address in it would
// then receive the token.
func (a Accounts) Find(ctx context.Context, r Remote) (Account, error) {
	if r.Kind != "" && !(r.Kind == Azure && r.Host != "dev.azure.com") {
		accounts := a.all(ctx, r.Kind)
		for _, acc := range accounts {
			if acc.Base == "" || serves(acc, r) {
				return acc, nil
			}
		}
		if len(accounts) > 0 {
			return Account{}, notConnected(r, "this project is on %s, but %s is for %s. Connect %s for this project%s",
				r.Host, accounts[0].Source, hostOf(accounts[0].Base), r.Kind.Name(), a.orNoPR(", or"))
		}
		return Account{}, notConnected(r, "%s", a.needsToken(r.Kind))
	}
	for _, k := range Kinds {
		for _, acc := range a.all(ctx, k) {
			if acc.Base != "" && serves(acc, r) {
				return acc, nil
			}
			// The names GitLab's own tools and pipelines use for the server.
			if k == GitLab && acc.Base == "" {
				for _, n := range []string{"GITLAB_HOST", "CI_SERVER_URL"} {
					v := a.env(n)
					if v != "" && !strings.Contains(v, "://") {
						v = "https://" + v
					}
					if v != "" && strings.EqualFold(hostOf(v), r.Host) {
						acc.Base = v
						return acc, nil
					}
				}
			}
		}
	}
	how := "connect it under Extensions with its address"
	if !a.SavedFirst {
		how = fmt.Sprintf("connect it in the console under Extensions with its address, or set %s, %s or %s to it", addressEnv[GitHub], addressEnv[GitLab], addressEnv[Azure])
	}
	return Account{}, notConnected(r, "this project is on %s, which is not github.com, gitlab.com, bitbucket.org or dev.azure.com. Kestiro sends a token only to a server you name: %s%s",
		r.Host, how, a.orNoPR(". Or"))
}

// orNoPR is the other way out, which only the command line has.
func (a Accounts) orNoPR(join string) string {
	if a.SavedFirst {
		return ""
	}
	return join + " use --no-pr to keep the fix on a local branch"
}

func (a Accounts) needsToken(k Kind) string {
	if a.SavedFirst {
		return fmt.Sprintf("opening a %s needs a %s account: connect %s under Extensions", k.Request(), k.Name(), k.Name())
	}
	how := "set " + strings.Join(tokenEnv[k], " or ")
	if k == GitHub {
		how += ", or save a token with kestiro fix connect-github"
	}
	return fmt.Sprintf("opening a %s needs a %s token: %s, or connect %s in the console under Extensions%s",
		k.Request(), k.Name(), how, k.Name(), a.orNoPR(". Or"))
}

// serves reports whether an account's address is the server of a remote. An
// address on this computer stands for any server (a tunnel or a test server
// the person named).
func serves(acc Account, r Remote) bool {
	h := hostOf(acc.Base)
	if ip := net.ParseIP(h); h == "localhost" || ip != nil && ip.IsLoopback() {
		return true
	}
	switch r.Kind {
	case GitHub:
		return h == "api.github.com" || h == "github.com"
	case Bitbucket:
		return h == "api.bitbucket.org" || h == "bitbucket.org"
	case Azure:
		// The address names the organization too.
		org := strings.Trim(pathOf(acc.Base), "/")
		return strings.EqualFold(h, r.Host) && (org == "" || strings.HasPrefix(strings.ToLower(r.Path)+"/", strings.ToLower(org)+"/"))
	}
	return strings.EqualFold(h, r.Host)
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func pathOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Path
}

// apiBase is the address New needs for an account.
func apiBase(acc Account) string {
	base := strings.TrimRight(acc.Base, "/")
	if base == "" {
		return ""
	}
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	switch acc.Kind {
	case GitHub:
		// GitHub Enterprise Server: the person may name the server alone.
		if h := strings.ToLower(u.Hostname()); (u.Path == "" || u.Path == "/") && h != "api.github.com" && net.ParseIP(h) == nil && h != "localhost" {
			if h == "github.com" {
				return github.DefaultBaseURL
			}
			return base + "/api/v3"
		}
	case Azure:
		// The repository path has the organization or collection already.
		return u.Scheme + "://" + u.Host
	}
	return base
}

// Open finds the account for a Git remote and opens the repository.
func Open(ctx context.Context, remote string, a Accounts) (Host, Account, error) {
	r, ok := ParseRemote(remote)
	if !ok {
		where := "has no address"
		if remote != "" {
			where = "(" + redact.String(remote) + ") is not a repository on a code host"
		}
		return nil, Account{}, notConnected(r, "the Git remote %s%s", where, a.orNoPR(";"))
	}
	acc, err := a.Find(ctx, r)
	if err != nil {
		return nil, acc, err
	}
	h, err := New(acc.Kind, apiBase(acc), acc.Token, r.Path, a.HTTP)
	return h, acc, err
}
