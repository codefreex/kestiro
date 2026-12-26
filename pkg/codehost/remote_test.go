// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package codehost

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

func TestParseRemote(t *testing.T) {
	for _, tc := range []struct {
		in, host string
		kind     Kind
		path     string
	}{
		{"https://github.com/acme/shop.git", "github.com", GitHub, "acme/shop"},
		{"git@github.com:acme/shop.git", "github.com", GitHub, "acme/shop"},
		{"ssh://git@ssh.github.com:443/acme/shop.git", "github.com", GitHub, "acme/shop"},
		{"https://gitlab.com/acme/platform/backend/shop.git", "gitlab.com", GitLab, "acme/platform/backend/shop"},
		{"git@gitlab.com:acme/platform/shop.git", "gitlab.com", GitLab, "acme/platform/shop"},
		{"ssh://git@altssh.gitlab.com:443/acme/shop.git", "gitlab.com", GitLab, "acme/shop"},
		{"https://jane@bitbucket.org/acme/shop.git", "bitbucket.org", Bitbucket, "acme/shop"},
		{"git@bitbucket.org:acme/shop.git", "bitbucket.org", Bitbucket, "acme/shop"},
		{"https://acme@dev.azure.com/acme/Web%20Shop/_git/shop", "dev.azure.com", Azure, "acme/Web Shop/shop"},
		{"https://dev.azure.com/acme/_git/shop", "dev.azure.com", Azure, "acme/shop/shop"},
		{"git@ssh.dev.azure.com:v3/acme/Web%20Shop/shop", "dev.azure.com", Azure, "acme/Web Shop/shop"},
		{"https://acme.visualstudio.com/DefaultCollection/Web/_git/shop", "dev.azure.com", Azure, "acme/Web/shop"},
		{"https://acme.visualstudio.com/_git/shop", "dev.azure.com", Azure, "acme/shop/shop"},
		{"acme@vs-ssh.visualstudio.com:v3/acme/Web/shop", "dev.azure.com", Azure, "acme/Web/shop"},
		{"https://tfs.corp.example/tfs/Main/Web/_git/shop", "tfs.corp.example", Azure, "tfs/Main/Web/shop"},
		{"https://git.corp.example/group/sub/shop.git", "git.corp.example", "", "group/sub/shop"},
	} {
		r, ok := ParseRemote(tc.in)
		if !ok || r.Host != tc.host || r.Kind != tc.kind || r.Path != tc.path {
			t.Errorf("%s: %+v %v", tc.in, r, ok)
		}
	}
	for _, bad := range []string{"", "shop", "/srv/git/shop.git", `C:\work\shop`, "C:/work/shop", "file:///srv/shop.git", "https://github.com/acme", "https://github.com/acme/shop/tree/main",
		"https://github.com/../shop", "https://github.com//shop"} {
		if r, ok := ParseRemote(bad); ok {
			t.Errorf("%q was read as %+v", bad, r)
		}
	}
}

// TestREQ_FIX008_TokenOnlyGoesToTheNamedServer: a remote alone never decides
// where a token goes.
func TestREQ_FIX008_TokenOnlyGoesToTheNamedServer(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	saved := func(list ...Account) func(context.Context, Kind) (Account, bool) {
		return func(_ context.Context, k Kind) (Account, bool) {
			for _, a := range list {
				if a.Kind == k {
					return a, true
				}
			}
			return Account{}, false
		}
	}
	for _, tc := range []struct {
		name, remote string
		a            Accounts
		base, token  string // "" token: refused
		says         string
	}{
		{"public service, environment", "https://github.com/acme/shop", Accounts{Getenv: env("GH_TOKEN", "t1")}, "", "t1", ""},
		{"public service, connected", "https://gitlab.com/acme/shop", Accounts{Connected: saved(Account{Kind: GitLab, Token: "t2"})}, "", "t2", ""},
		{"connected before environment in the console", "https://github.com/acme/shop",
			Accounts{Getenv: env("GH_TOKEN", "t1"), Connected: saved(Account{Kind: GitHub, Token: "t2"}), SavedFirst: true}, "", "t2", ""},
		{"environment before connected on the command line", "https://github.com/acme/shop",
			Accounts{Getenv: env("GH_TOKEN", "t1"), Connected: saved(Account{Kind: GitHub, Token: "t2"})}, "", "t1", ""},
		{"no account", "https://bitbucket.org/acme/shop", Accounts{Getenv: env("GH_TOKEN", "t1")}, "", "", "BITBUCKET_TOKEN"},
		{"look-alike server", "https://github.com.evil.example/acme/shop", Accounts{Getenv: env("GH_TOKEN", "t1", "GITLAB_TOKEN", "t3")}, "", "", "only to a server you name"},
		{"self-hosted and connected", "git@git.corp.example:group/sub/shop.git", Accounts{Connected: saved(Account{Kind: GitLab, Base: "https://git.corp.example", Token: "t4"})}, "https://git.corp.example", "t4", ""},
		{"self-hosted, another server connected", "git@git.other.example:group/shop.git", Accounts{Connected: saved(Account{Kind: GitLab, Base: "https://git.corp.example", Token: "t4"})}, "", "", "git.other.example"},
		{"public remote, connection for another server", "https://gitlab.com/acme/shop", Accounts{Connected: saved(Account{Kind: GitLab, Base: "https://git.corp.example", Token: "t4"})}, "", "", "is for git.corp.example"},
		{"GitHub Enterprise named by the person", "https://ghe.corp.example/acme/shop", Accounts{Getenv: env("GH_TOKEN", "t1", "KESTIRO_GITHUB_API_URL", "https://ghe.corp.example/api/v3")}, "https://ghe.corp.example/api/v3", "t1", ""},
		{"GitLab pipeline", "https://git.corp.example/g/shop.git", Accounts{Getenv: env("GITLAB_TOKEN", "t5", "CI_SERVER_URL", "https://git.corp.example")}, "https://git.corp.example", "t5", ""},
		{"Azure DevOps, right organization", "https://dev.azure.com/acme/Web/_git/shop", Accounts{Connected: saved(Account{Kind: Azure, Base: "https://dev.azure.com/Acme", Token: "t6"})}, "https://dev.azure.com/Acme", "t6", ""},
		{"Azure DevOps, other organization", "https://dev.azure.com/acmecorp/Web/_git/shop", Accounts{Connected: saved(Account{Kind: Azure, Base: "https://dev.azure.com/acme", Token: "t6"})}, "", "", "is for dev.azure.com"},
		{"Azure DevOps Server not named", "https://tfs.corp.example/tfs/Main/Web/_git/shop", Accounts{Getenv: env("AZURE_DEVOPS_EXT_PAT", "t7")}, "", "", "only to a server you name"},
		{"Azure DevOps Server named", "https://tfs.corp.example/tfs/Main/Web/_git/shop", Accounts{Getenv: env("AZURE_DEVOPS_EXT_PAT", "t7", "KESTIRO_AZURE_DEVOPS_URL", "https://tfs.corp.example/tfs/Main")}, "https://tfs.corp.example/tfs/Main", "t7", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, ok := ParseRemote(tc.remote)
			if !ok {
				t.Fatal("remote not read")
			}
			acc, err := tc.a.Find(context.Background(), r)
			if tc.token == "" {
				var nc *NotConnected
				if !errors.As(err, &nc) || core.CodeOf(err) != core.ExitUsage || !strings.Contains(err.Error(), tc.says) {
					t.Fatalf("got %+v, %v", acc, err)
				}
				for _, tok := range []string{"t1", "t2", "t3", "t4", "t5", "t6", "t7"} {
					if strings.Contains(err.Error(), tok+" ") {
						t.Fatalf("the token is in the message: %v", err)
					}
				}
				return
			}
			if err != nil || acc.Token != tc.token || acc.Base != tc.base {
				t.Fatalf("got %+v, %v", acc, err)
			}
		})
	}
	if _, _, err := Open(context.Background(), "/srv/shop.git", Accounts{}); core.CodeOf(err) != core.ExitUsage {
		t.Errorf("local remote: %v", err)
	}
	for acc, want := range map[Account]string{
		{Kind: GitHub, Base: "https://ghe.corp.example"}:         "https://ghe.corp.example/api/v3",
		{Kind: GitHub, Base: "https://ghe.corp.example/api/v3/"}: "https://ghe.corp.example/api/v3",
		{Kind: GitHub, Base: "http://127.0.0.1:7611"}:            "http://127.0.0.1:7611",
		{Kind: Azure, Base: "https://dev.azure.com/acme"}:        "https://dev.azure.com",
		{Kind: GitLab, Base: "https://git.corp.example/gitlab"}:  "https://git.corp.example/gitlab",
	} {
		if got := apiBase(acc); got != want {
			t.Errorf("%s: %s", acc.Base, got)
		}
	}
}
